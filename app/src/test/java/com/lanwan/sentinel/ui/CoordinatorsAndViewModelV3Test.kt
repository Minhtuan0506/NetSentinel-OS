package com.lanwan.sentinel.ui

import com.lanwan.sentinel.data.CredentialVault
import com.lanwan.sentinel.data.FastPrefsSnapshot
import com.lanwan.sentinel.data.SentinelFastPrefs
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.VaultKeyProvider
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor
import com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
import com.lanwan.sentinel.engine.soc.BehavioralBaselineEngine
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.coordinators.AiCommandOsDispatcher
import com.lanwan.sentinel.ui.coordinators.AiStage3Verifier
import com.lanwan.sentinel.ui.coordinators.AutonomyCoordinator
import com.lanwan.sentinel.ui.coordinators.FleetSyncOtaController
import com.lanwan.sentinel.ui.coordinators.NetworkSweepOrchestrator
import com.lanwan.sentinel.ui.coordinators.ProfileLifecycleCoordinator
import com.lanwan.sentinel.ui.coordinators.RouterOpsController
import com.lanwan.sentinel.ui.coordinators.ToolboxDiagnosticsController
import com.lanwan.sentinel.ui.screens.ItProAutonomyStatusFormatter
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.net.InetAddress
import java.nio.file.Files
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.TrustManagerFactory

class CoordinatorsAndViewModelV3Test {

    private class FakeVaultKeyProvider : VaultKeyProvider {
        private val keys = ConcurrentHashMap<String, SecretKey>()

        private fun genAes256(): SecretKey {
            val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
            return SecretKeySpec(raw, "AES")
        }

        override fun getKey(alias: String): SecretKey? = keys[alias]

        override fun getOrCreateKey(alias: String, forceRecreate: Boolean): SecretKey {
            if (forceRecreate) {
                val fresh = genAes256()
                keys[alias] = fresh
                return fresh
            }
            return keys.computeIfAbsent(alias) { genAes256() }
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
    }

    private class InMemoryFastPrefs : SentinelFastPrefs {
        private var snap = FastPrefsSnapshot()
        private var saved = false

        @Synchronized
        override fun hasSavedValues(): Boolean = saved

        @Synchronized
        override fun read(): FastPrefsSnapshot = snap

        @Synchronized
        override fun write(snapshot: FastPrefsSnapshot) {
            snap = snapshot
            saved = true
        }
    }

    private fun withTestRepo(block: suspend (repo: SentinelRepository, dir: File) -> Unit) = runBlocking {
        val root = Files.createTempDirectory("ns_task6_test_").toFile()
        val stateDir = File(root, "state").apply { mkdirs() }
        val vaultDir = File(root, "vault").apply { mkdirs() }
        try {
            val vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider())
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = vault,
                fastPrefs = InMemoryFastPrefs()
            )
            repo.awaitHydrated()
            block(repo, root)
        } finally {
            root.deleteRecursively()
        }
    }

    companion object {
        private fun createTestSslContext(): SSLContext {
            val ksFile = Files.createTempFile("ns_t6_ks_", ".p12").toFile().apply {
                delete()
                deleteOnExit()
            }
            val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
            val keytoolBin = File(
                System.getProperty("java.home"),
                "bin/keytool" + if (isWin) ".exe" else ""
            ).absolutePath
            val password = "changeit"
            val proc = ProcessBuilder(
                keytoolBin,
                "-genkeypair",
                "-alias", "localhost",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", ksFile.absolutePath,
                "-storepass", password,
                "-keypass", password,
                "-dname", "CN=127.0.0.1",
                "-ext", "SAN=ip:127.0.0.1,dns:localhost",
                "-validity", "1"
            ).redirectErrorStream(true).start()
            val out = proc.inputStream.bufferedReader().readText()
            val code = proc.waitFor()
            check(code == 0) { "keytool failed ($code): $out" }

            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(ksFile).use { ks.load(it, password.toCharArray()) }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(ks, password.toCharArray())
            }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(ks)
            }
            return SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, tmf.trustManagers, null)
            }
        }

        private val testSslContext: SSLContext by lazy { createTestSslContext() }
    }

    private data class HttpReq(
        val method: String,
        val pathWithQuery: String,
        val headers: Map<String, String>,
        val body: String
    )

    private data class HttpResp(
        val status: Int,
        val body: String,
        val headers: Map<String, String> = emptyMap(),
        val contentType: String = "application/json; charset=utf-8"
    )

    private fun readHttpRequest(inp: BufferedInputStream): HttpReq? {
        val headerBuf = ByteArrayOutputStream()
        var state = 0
        while (true) {
            val b = inp.read()
            if (b == -1) return null
            headerBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 0
            }
            if (state == 4) break
        }
        val lines = headerBuf.toString("ISO-8859-1").split("\r\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null
        val reqParts = lines[0].split(" ")
        val method = reqParts.getOrNull(0).orEmpty()
        val pathWithQuery = reqParts.getOrNull(1).orEmpty()
        val headers = mutableMapOf<String, String>()
        for (i in 1 until lines.size) {
            val idx = lines[i].indexOf(':')
            if (idx > 0) {
                headers[lines[i].substring(0, idx).trim().lowercase()] = lines[i].substring(idx + 1).trim()
            }
        }
        val contentLen = headers["content-length"]?.toIntOrNull() ?: 0
        val bodyBytes = if (contentLen > 0) {
            val arr = ByteArray(contentLen)
            var off = 0
            while (off < contentLen) {
                val r = inp.read(arr, off, contentLen - off)
                if (r <= 0) break
                off += r
            }
            arr.copyOf(off)
        } else ByteArray(0)
        return HttpReq(method, pathWithQuery, headers, String(bodyBytes, Charsets.UTF_8))
    }

    private suspend fun withLocalHttpsServer(
        handler: (HttpReq) -> HttpResp,
        block: suspend (baseUrl: String) -> Unit
    ) {
        val serverSocket = testSslContext.serverSocketFactory.createServerSocket(
            0,
            16,
            InetAddress.getByName("127.0.0.1")
        ) as SSLServerSocket
        val executor = Executors.newCachedThreadPool()
        val running = AtomicBoolean(true)
        val acceptThread = Thread {
            while (running.get()) {
                val client = try {
                    serverSocket.accept()
                } catch (_: Exception) {
                    break
                }
                executor.execute {
                    client.use { sock ->
                        try {
                            sock.soTimeout = 10_000
                            val req = readHttpRequest(BufferedInputStream(sock.inputStream)) ?: return@execute
                            val resp = try {
                                handler(req)
                            } catch (e: Exception) {
                                HttpResp(500, """{"error":"${e.message}"}""")
                            }
                            val bodyBytes = resp.body.toByteArray(Charsets.UTF_8)
                            val sb = StringBuilder()
                            sb.append("HTTP/1.1 ").append(resp.status).append(" OK\r\n")
                            sb.append("Content-Type: ").append(resp.contentType).append("\r\n")
                            sb.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
                            sb.append("Connection: close\r\n")
                            resp.headers.forEach { (k, v) -> sb.append(k).append(": ").append(v).append("\r\n") }
                            sb.append("\r\n")
                            val out = sock.outputStream
                            out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
                            out.write(bodyBytes)
                            out.flush()
                        } catch (_: Exception) {
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        val prevFactory = HttpsURLConnection.getDefaultSSLSocketFactory()
        val prevVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        HttpsURLConnection.setDefaultSSLSocketFactory(testSslContext.socketFactory)
        HttpsURLConnection.setDefaultHostnameVerifier(HostnameVerifier { host, _ ->
            host == "127.0.0.1" || host == "localhost"
        })
        try {
            block("https://127.0.0.1:${serverSocket.localPort}")
        } finally {
            running.set(false)
            HttpsURLConnection.setDefaultSSLSocketFactory(prevFactory)
            HttpsURLConnection.setDefaultHostnameVerifier(prevVerifier)
            runCatching { serverSocket.close() }
            executor.shutdownNow()
            acceptThread.join(500)
        }
    }

    // ==================== 1. C6 & M16: SSH FACTORY RESET + IPV6-SAFE HOST ====================

    @Test
    fun routerOpsSshFactoryResetUsesNoDefaultsNoAndIpv6SafeHostExtraction() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val capturedSshCalls = mutableListOf<Triple<String, Int, String>>()
            val capturedBinaryCalls = mutableListOf<Triple<String, Int, List<String>>>()

            val sshRouter = RouterProfile(
                id = "rtr-ssh-v6",
                name = "MikroTik Core IPv6",
                vendor = "MikroTik",
                connectorType = RouterConnectorType.SSH_CLI,
                urlOrHost = "https://[fe80::1]:443",
                port = 2222,
                username = "admin",
                password = "secret",
                networkProfileId = repo.activeProfileId.value
            )
            val binRouter = RouterProfile(
                id = "rtr-bin-v6",
                name = "MikroTik Binary IPv6",
                vendor = "MikroTik",
                connectorType = RouterConnectorType.MIKROTIK_BINARY_API,
                urlOrHost = "https://[fd00:10::1]:8729",
                port = 8729,
                username = "admin",
                password = "secret",
                networkProfileId = repo.activeProfileId.value
            )
            assertTrue(repo.saveRouterProfile(sshRouter))
            assertTrue(repo.saveRouterProfile(binRouter))

            val routerOps = RouterOpsController(
                repo = repo,
                scope = scope,
                sshExecutor = { host, port, _, _, cmd, _ ->
                    capturedSshCalls += Triple(host, port, cmd)
                    Result.success("Reset scheduled")
                },
                binaryCommandExecutor = { host, port, _, _, _, words, _, _, _ ->
                    capturedBinaryCalls += Triple(host, port, words)
                    Result.success("done")
                }
            )

            val sshCmd = AiAppCommand(
                id = "cmd-reset-ssh",
                target = AiAppCommandTarget.ROUTER_FACTORY_RESET,
                action = "FACTORY_RESET",
                payload = "",
                description = "Reset MikroTik keeping safe defaults",
                riskLevel = CommandRiskLevel.HIGH_IMPACT,
                requiresExplicitConfirm = true,
                sessionId = repo.sessionId,
                profileId = repo.activeProfileId.value,
                profileEpoch = repo.currentProfileEpoch(),
                targetRouterId = sshRouter.id
            )
            val (sshOk, _) = routerOps.executeConfirmedRouterHighRisk(sshCmd, repo.currentProfileEpoch())
            assertTrue("Confirmed SSH reset must succeed", sshOk)

            val resetCall = capturedSshCalls.firstOrNull { it.third.contains("reset-configuration") }
            assertNotNull("SSH executor must receive reset command", resetCall)
            assertEquals("M16: IPv6 host extraction must yield clean 'fe80::1'", "fe80::1", resetCall!!.first)
            assertEquals(2222, resetCall.second)
            assertTrue(
                "C6: MikroTik SSH reset MUST contain no-defaults=no",
                resetCall.third.contains("no-defaults=no")
            )
            assertFalse(
                "C6: MikroTik SSH reset MUST NEVER use no-defaults=yes",
                resetCall.third.contains("no-defaults=yes")
            )

            val binCmd = sshCmd.copy(id = "cmd-reset-bin", targetRouterId = binRouter.id)
            val (binOk, _) = routerOps.executeConfirmedRouterHighRisk(binCmd, repo.currentProfileEpoch())
            assertTrue("Confirmed Binary reset must succeed", binOk)

            val binReset = capturedBinaryCalls.firstOrNull { it.third.any { w -> w.contains("reset-configuration") } }
            assertNotNull("Binary API executor must receive reset words", binReset)
            assertEquals("M16: IPv6 Binary API host extraction must yield 'fd00:10::1'", "fd00:10::1", binReset!!.first)
            assertTrue(
                "C6: Binary API reset must enforce =no-defaults=no",
                binReset.third.contains("=no-defaults=no")
            )

            // Pre/post ConfigDiffEngine + per-profile TOFU pin management check
            repo.updateAiAdvancedSettings(repo.aiAdvancedSettings.value.copy(autoBackupBeforeRouterWrite = true))
            val cfgExports = ArrayDeque(listOf("/system identity set name=Before\n/ip service disable telnet", "/system identity set name=After\n/ip service disable telnet,ftp"))
            val diffOps = RouterOpsController(
                repo = repo,
                scope = scope,
                sshExecutor = { _, _, _, _, _, _ -> Result.success(cfgExports.removeFirstOrNull().orEmpty()) },
                routerActionExecutor = { _, _, _ -> Result.success("Executed mock router mutation") }
            )
            diffOps.executeAiRouterAction(
                AiRouterAction(
                    id = "act-diff",
                    target = RouterCommandTarget.SSH_CLI,
                    action = "EXEC",
                    payload = "/ip service print",
                    description = "Check services diff",
                    sessionId = repo.sessionId,
                    profileId = repo.activeProfileId.value,
                    profileEpoch = repo.currentProfileEpoch()
                ),
                routerId = sshRouter.id
            )
            withTimeout(5_000L) {
                while (diffOps.latestConfigDiff.value == null) {
                    kotlinx.coroutines.delay(25L)
                }
            }
            assertTrue(diffOps.latestConfigDiff.value!!.addedCount + diffOps.latestConfigDiff.value!!.removedCount > 0)
            val newPin = "b".repeat(64)
            assertTrue(diffOps.retrustRouterPin(sshRouter.id, newPin, isSsh = true))
            val (sshPins, _) = diffOps.listRouterPinsForActiveProfile()
            assertTrue(sshPins.any { it.sha256Fingerprint == newPin })
            diffOps.clearRouterPin(sshPins.first { it.sha256Fingerprint == newPin }.targetKey, isSsh = true)
            assertTrue(diffOps.listRouterPinsForActiveProfile().first.none { it.sha256Fingerprint == newPin })
        } finally {
            scope.cancel()
        }
    }

    // ==================== 2. IMPORTANT #10: BROWSER AI HONORS aiAutoFixSafeEnabled ====================

    @Test
    fun browserAiAssistRespectsAiAutoFixSafeEnabledGate() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            assertTrue(repo.updateAiConfig(AiProviderConfig(baseUrl = "https://api.example.com/v1", apiKey = "sk-test-valid-key-1234", selectedModel = "gpt-test")))
            repo.updateAiAdvancedSettings(
                AiAdvancedSettings(authorityLevel = AiAuthorityLevel.FULL_AUTOPILOT)
            )
            // Important #10: User explicitly disabled aiAutoFixSafeEnabled!
            repo.updateAiAutoObserver(
                repo.aiAutoObserver.value.copy(aiAutoFixSafeEnabled = false)
            )

            val prevMode = repo.appMode.value
            val fakeAiContent = """
                Đã phân tích trang quản trị modem.
                [APP_CMD:APP_SET_EXPERIENCE_MODE|SET|${if (prevMode == AppExperienceMode.SIMPLE) "IT_PRO" else "SIMPLE"}|Chuyển chế độ giao diện|Đổi lại]
                [APP_CMD:ROUTER_REBOOT|REBOOT||Khởi động lại modem|Chờ 2 phút]
            """.trimIndent()

            val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
            val routerOps = RouterOpsController(repo = repo, scope = scope)
            val networkSweep = NetworkSweepOrchestrator(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val toolbox = ToolboxDiagnosticsController(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)

            val completed = CompletableDeferred<Unit>()
            val dispatcher = AiCommandOsDispatcher(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSweep = networkSweep,
                routerOps = routerOps,
                toolbox = toolbox,
                fleetSync = fleetSync,
                webAdminAnalyzer = { _, _, _, _, _, _ ->
                    AiNetworkAnalyzer.AiCallResult(success = true, content = fakeAiContent, modelUsed = "gpt-test", latencyMs = 15L)
                },
                onBrowserAssistFinished = { completed.complete(Unit) }
            )

            val snapshot = WebPageSnapshot(
                url = "http://192.168.1.1/admin",
                title = "Modem Admin",
                headings = listOf("Status", "Wi-Fi"),
                inputs = emptyList(),
                buttons = emptyList(),
                visibleText = "Router Admin Portal"
            )
            dispatcher.runBrowserAiAssist(snapshot, "Kiểm tra giúp tôi")
            withTimeout(5_000L) { completed.await() }

            assertEquals(
                "Important #10: When aiAutoFixSafeEnabled == false, Browser AI MUST NOT auto-execute SAFE APP_CMD",
                prevMode,
                repo.appMode.value
            )
            assertTrue(
                "Important #10: Zero auto-executed audit entries permitted when aiAutoFixSafeEnabled == false",
                repo.aiCommandAuditLogs.value.none { it.autoExecuted }
            )
            assertTrue(
                "HIGH_IMPACT commands still queue safely into pendingHighRiskCommands",
                repo.pendingHighRiskCommands.value.any { it.target == AiAppCommandTarget.ROUTER_REBOOT }
            )
        } finally {
            scope.cancel()
        }
    }

    // ==================== 3. USER DECISION & RULING 4: FLEET SYNC & ADVISORY IOCs ====================

    @Test
    fun fleetSyncReconcilesPoliciesAndKeepsFleetIocsAdvisoryByDefault() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            // Seed a LOCAL rule that MUST survive authoritative VPS reconciliation untouched
            assertTrue(repo.addFirewallRule(RuleType.BLOCK_IP, "198.51.100.77", "Local manual rule", origin = "LOCAL"))
            val pullStep = AtomicInteger(1)
            val seenEtags = mutableListOf<String>()

            withLocalHttpsServer(
                handler = { req ->
                    if (req.pathWithQuery.startsWith("/api/v1/sentinel/sync-bundle")) {
                        req.headers["if-none-match"]?.let { seenEtags += it }
                        val step = pullStep.get()
                        if (step == 2 && req.headers["if-none-match"] == "rev-10-etag") {
                            HttpResp(304, "", headers = mapOf("ETag" to "rev-10-etag"))
                        } else if (step == 1) {
                            HttpResp(
                                status = 200,
                                headers = mapOf("ETag" to "rev-10-etag"),
                                body = """
                                    {
                                      "revision": 10,
                                      "etag": "rev-10-etag",
                                      "policies": [
                                        {"id":"pol-1","type":"BLOCK_DOMAIN","value":"c2-alpha.example","reason":"CobaltStrike C2","enabled":true,"createdAt":1700000001000},
                                        {"id":"pol-2","type":"BLOCK_IP","value":"203.0.113.50","reason":"Botnet Scanner","enabled":true,"createdAt":1700000002000}
                                      ],
                                      "fleetIocs": [
                                        {"id":"ioc-1","type":"BLOCK_DOMAIN","value":"stealer-fleet.example","siteCount":3,"sites":["HN","HCM","DN"],"severity":"HIGH","lastSeenMs":1700000005000},
                                        {"id":"ioc-2","type":"BLOCK_IP","value":"198.51.100.99","siteCount":2,"sites":["HN","HCM"],"severity":"CRITICAL","lastSeenMs":1700000006000}
                                      ],
                                      "updateMeta": {
                                        "versionCode": 999,
                                        "versionName": "3.1.0",
                                        "apkUrl": "https://127.0.0.1:8443/ota.apk",
                                        "sha256": "${"a".repeat(64)}",
                                        "apkAvailable": true
                                      }
                                    }
                                """.trimIndent()
                            )
                        } else {
                            // Step 3: pol-2 deleted remotely, pol-1 disabled remotely
                            HttpResp(
                                status = 200,
                                headers = mapOf("ETag" to "rev-11-etag"),
                                body = """
                                    {
                                      "revision": 11,
                                      "etag": "rev-11-etag",
                                      "policies": [
                                        {"id":"pol-1","type":"BLOCK_DOMAIN","value":"c2-alpha.example","reason":"Disabled remote","enabled":false,"createdAt":1700000001000}
                                      ],
                                      "fleetIocs": [],
                                      "updateMeta": {
                                        "versionCode": 999,
                                        "versionName": "3.1.0",
                                        "apkUrl": "",
                                        "sha256": "",
                                        "apkAvailable": false
                                      }
                                    }
                                """.trimIndent()
                            )
                        }
                    } else {
                        HttpResp(404, """{"error":"not found"}""")
                    }
                }
            ) { baseUrl ->
                // Cleartext http:// must fail closed inside VpsSyncClient.pullSyncBundle (no bypass)
                val cleartext = VpsSyncClient.pullSyncBundle(
                    VpsSyncConfig(baseUrl = "http://127.0.0.1:8080", apiToken = "tok-valid-1234567890")
                )
                assertFalse("VpsSyncClient must reject cleartext http://", cleartext.ok)

                assertTrue(
                    repo.updateVpsConfig(
                        VpsSyncConfig(
                            baseUrl = baseUrl,
                            apiToken = "tok-valid-1234567890",
                            agentName = "Test-Agent"
                        )
                    )
                )
                assertFalse("autoBlockFleetIocs must default to false", repo.autoBlockFleetIocs.value)

                val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
                val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)

                // Step 1: Pull rev 10
                val res1 = fleetSync.pullSyncBundleInternal(repo.currentProfileEpoch())
                assertTrue(res1.ok)
                assertFalse(res1.notModified)
                assertEquals(10, res1.revision)
                assertEquals("rev-10-etag", res1.etag)

                // LOCAL rule preserved + 2 VPS rules materialized
                assertTrue(repo.rules.value.any { it.origin == "LOCAL" && it.value == "198.51.100.77" })
                assertTrue(repo.rules.value.any { it.origin == "VPS" && it.value == "c2-alpha.example" && it.enabled })
                assertTrue(repo.rules.value.any { it.origin == "VPS" && it.value == "203.0.113.50" && it.enabled })

                // User Decision: fleetIocs are ADVISORY by default (alerts emitted, NO BLOCK rules!)
                assertEquals(2, repo.fleetIocs.value.size)
                assertFalse(repo.rules.value.any { it.value == "stealer-fleet.example" || it.value == "198.51.100.99" })
                assertTrue(repo.alerts.value.any { it.title.contains("stealer-fleet.example") })
                assertTrue(repo.alerts.value.any { it.title.contains("198.51.100.99") })

                // 1-tap "Chặn ngay" approves ONLY the tapped IOC
                fleetSync.approveFleetIocBlock("ioc-1")
                assertTrue(repo.rules.value.any { it.origin == "VPS_IOC" && it.value == "stealer-fleet.example" })
                assertFalse(repo.rules.value.any { it.value == "198.51.100.99" })

                // Step 2: 304 Not Modified preserves state & sends ETag
                pullStep.set(2)
                val res304 = fleetSync.pullSyncBundleInternal(repo.currentProfileEpoch())
                assertTrue(res304.ok && res304.notModified)
                assertTrue("rev-10-etag" in seenEtags)

                // Toggling autoBlockFleetIocs=true materializes unblocked fleetIocs
                fleetSync.setAutoBlockFleetIocs(true)
                assertTrue(repo.rules.value.any { it.origin == "VPS_IOC" && it.value == "198.51.100.99" })

                // Step 3: Remote deletion removes pol-2 & disables pol-1, keeping LOCAL & VPS_IOC untouched
                pullStep.set(3)
                val res3 = fleetSync.pullSyncBundleInternal(repo.currentProfileEpoch())
                assertTrue(res3.ok)
                assertTrue(repo.rules.value.any { it.origin == "LOCAL" && it.value == "198.51.100.77" })
                val pol1Now = repo.rules.value.firstOrNull { it.origin == "VPS" && it.value == "c2-alpha.example" }
                assertNotNull(pol1Now)
                assertFalse(pol1Now!!.enabled)
                assertFalse("Deleted VPS pol-2 must be removed on reconciliation", repo.rules.value.any { it.origin == "VPS" && it.value == "203.0.113.50" })
            }
        } finally {
            scope.cancel()
        }
    }

    // ==================== 4. M21: OTA SIGNING LINEAGE VERIFICATION ====================

    @Test
    fun otaPreInstallRejectsMismatchedSigningCertificateDigest() = withTestRepo { repo, tmpRoot ->
        val matchingDigest = "0123456789abcdef".repeat(4)
        val colonFormattedMatching = matchingDigest.uppercase().chunked(2).joinToString(":")
        val attackerDigest = "fedcba9876543210".repeat(4)

        assertTrue(
            "Matching SHA-256 signing lineage must succeed",
            OtaUpdater.verifyApkSigningDigestMatchesInstalled(
                apkDigests = setOf(colonFormattedMatching),
                installedDigests = setOf(matchingDigest)
            )
        )
        assertTrue(
            "Rotated lineage containing at least one installed signer must succeed",
            OtaUpdater.verifyApkSigningDigestMatchesInstalled(
                apkDigests = setOf("11".repeat(32), matchingDigest),
                installedDigests = setOf(matchingDigest)
            )
        )
        assertFalse(
            "Mismatched APK signing digest MUST be rejected fail-closed",
            OtaUpdater.verifyApkSigningDigestMatchesInstalled(
                apkDigests = setOf(attackerDigest),
                installedDigests = setOf(matchingDigest)
            )
        )
        assertFalse(
            "Empty APK or installed digest sets MUST fail closed",
            OtaUpdater.verifyApkSigningDigestMatchesInstalled(emptySet(), setOf(matchingDigest))
        )
        assertFalse(
            "Invalid non-hex digest MUST fail closed",
            OtaUpdater.verifyApkSigningDigestMatchesInstalled(setOf("not-a-sha256"), setOf(matchingDigest))
        )

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val dummyApk = File(tmpRoot, "NetSentinelOS_v999.apk").apply { writeText("fake-apk-bytes") }
            var installerLaunched = false
            val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
            val fleetSync = FleetSyncOtaController(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                otaApkDownloader = { _, onProg ->
                    onProg(1f)
                    Result.success(dummyApk)
                },
                apkSigningVerifier = {
                    Result.failure(SecurityException("Chữ ký APK OTA không khớp chứng chỉ gốc!"))
                }
            )
            fleetSync.setOtaUpdateInfoForTest(
                OtaUpdateInfo(
                    versionCode = 999,
                    versionName = "3.9.9",
                    apkUrl = "https://soc.tuannguyenminh.com/ota.apk",
                    sha256 = matchingDigest
                )
            )
            val otaCompleted = CompletableDeferred<Unit>()
            fleetSync.downloadAndInstallOta(
                onReadyToInstall = { installerLaunched = true },
                onCompletedForTest = { otaCompleted.complete(Unit) }
            )
            withTimeout(5_000L) { otaCompleted.await() }
            assertFalse("Installer callback MUST NOT fire when signing verification fails", installerLaunched)
            assertTrue(fleetSync.otaStatus.value.contains("không khớp", ignoreCase = true) || fleetSync.otaStatus.value.contains("Lỗi", ignoreCase = true))
        } finally {
            scope.cancel()
        }
    }

    // ==================== 5. PCAP PRUNING CAP (20 FILES & 100 MB) ====================

    @Test
    fun pcapPruningKeepsNewest20AndUnder100Mb() {
        val dir = Files.createTempDirectory("ns_pcap_prune_").toFile()
        try {
            val baseTime = 1_700_000_000_000L
            for (i in 1..25) {
                val f = File(dir, "capture_${"%02d".format(i)}.pcap")
                f.writeBytes(ByteArray(128))
                f.setLastModified(baseTime + i * 1_000L)
            }
            val remaining = ToolboxDiagnosticsController.prunePcapFiles(
                dir = dir,
                maxFiles = 20,
                maxTotalBytes = 100L * 1024L * 1024L
            )
            assertEquals("Must retain exactly 20 newest .pcap files", 20, remaining.size)
            val remainingNames = remaining.map { it.name }.toSet()
            for (i in 1..5) {
                assertFalse("Oldest capture_${"%02d".format(i)}.pcap must be pruned", "capture_${"%02d".format(i)}.pcap" in remainingNames)
            }
            for (i in 6..25) {
                assertTrue("capture_${"%02d".format(i)}.pcap must be kept", "capture_${"%02d".format(i)}.pcap" in remainingNames)
            }

            // Active capture path protection + size cap check
            val activeOldFile = File(dir, "capture_06.pcap")
            val tinyRemain = ToolboxDiagnosticsController.prunePcapFiles(
                dir = dir,
                maxFiles = 20,
                maxTotalBytes = 512L,
                activeCapturePath = activeOldFile.absolutePath
            )
            assertTrue("Active recording PCAP must NEVER be pruned", tinyRemain.any { it.absolutePath == activeOldFile.absolutePath })
            assertTrue("Total remaining bytes must respect cap", tinyRemain.sumOf { it.length() } <= 512L)
        } finally {
            dir.deleteRecursively()
        }
    }

    // ==================== 6. M19: PARALLEL SLA PING EXECUTION ====================

    @Test
    fun parallelSlaPingRunsConcurrently() = runBlocking {
        val targets = listOf(
            PingTargetStats("GW", "192.168.1.1"),
            PingTargetStats("DNS", "1.1.1.1"),
            PingTargetStats("CF", "8.8.8.8"),
            PingTargetStats("VPS", "9.9.9.9")
        )
        val barrier = CountDownLatch(targets.size)
        val updated = ToolboxDiagnosticsController.measureSlaTargetsBatch(
            targets = targets,
            pingFn = { _ ->
                barrier.countDown()
                val allEnteredTogether = barrier.await(2, TimeUnit.SECONDS)
                assertTrue(
                    "M19: SLA pings must execute concurrently so all 4 reach barrier simultaneously",
                    allEnteredTogether
                )
                12L
            }
        )
        assertEquals(4, updated.size)
        assertTrue(updated.all { it.lastRttMs == 12L && it.sent == 1 && it.lost == 0 })
    }

    // ==================== 7. IMPORTANT #9 & RULE #11: E2E DEEP AUDIT, FINGERPRINT & CORRELATION ====================

    @Test
    fun networkSweepWiresSnmpOntDeepAuditFingerprintMeshAndForensicsRule11() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val snap = LocalNetworkSnapshot(
                isConnected = true,
                transportType = "WI-FI",
                localIp = "192.168.1.50",
                prefixLength = 24,
                subnetCidr = "192.168.1.0/24",
                gatewayIp = "192.168.1.1",
                wifiSsid = "OfficeMesh"
            )
            repo.updateLocalNetwork(snap)
            val snmpCalled = AtomicBoolean(false)
            val upstreamCalled = AtomicBoolean(false)

            val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
            val orchestrator = NetworkSweepOrchestrator(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSnapshotProvider = { snap },
                kernelProbe = { PrivilegedKernelReport(privilegeLevel = "Non-Root") },
                upnpAuditor = { UpnpIgdAuditReport(gatewayIp = it) },
                gatewayHostAuditor = { GatewayHardwareSignature(gatewayIp = it) },
                hostPortScanner = { _, _ -> emptyList() },
                snmpHarvester = { gw ->
                    snmpCalled.set(true)
                    ActiveServiceExploitAuditor.SnmpHarvestResult(
                        hostIp = gw,
                        matchedCommunity = "public",
                        sysDescr = "MikroTik RB5009",
                        sysName = "CoreGW",
                        arpMacs = mapOf("192.168.1.99" to "AA:BB:CC:DD:EE:99"),
                        routes = listOf("0.0.0.0/0"),
                        findings = listOf(
                            ExploitFinding(
                                id = "snmp-public",
                                targetIp = gw,
                                targetName = "CoreGW",
                                port = 161,
                                protocol = "UDP",
                                title = "SNMP public",
                                severity = RiskLevel.HIGH,
                                cvssScore = 7.5,
                                category = "SNMP Default Community",
                                wireProof = "sysDescr=MikroTik",
                                remediation = "Disable SNMPv2 public"
                            )
                        )
                    )
                },
                upstreamModemProber = { _, _ ->
                    upstreamCalled.set(true)
                    listOf(
                        UpstreamModemFinding(
                            hopNumber = 2,
                            ip = "192.168.100.1",
                            reachableVia = "HTTP",
                            notes = "ISP GPON ONT",
                            signature = GatewayHardwareSignature(gatewayIp = "192.168.100.1")
                        )
                    )
                }
            )

            val deepAudit = orchestrator.runDefensivePostureAuditInternal(snap, emptyList()) {}
            assertTrue("SNMP table harvest must be wired into deep audit", snmpCalled.get())
            assertTrue("Upstream modem probe must be wired into deep audit", upstreamCalled.get())
            assertEquals("AA:BB:CC:DD:EE:99", deepAudit.snmpHarvestedMacs["192.168.1.99"])
            assertEquals(1, deepAudit.upstreamModems.size)
            assertTrue(deepAudit.exploitFindings.any { it.id == "snmp-public" })

            // Important #9: meshReport & deepAudit passed into fingerprint change the hash vs passing null!
            val mesh = MeshTopologyReport(ssid = "OfficeMesh", isMeshDetected = true, nodeCount = 3, rogueMeshCount = 1, meshHealthScore = 60)
            val fpWithoutMeshAndAudit = com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine.computePostureFingerprint(
                localNet = snap,
                devices = emptyList(),
                alerts = emptyList(),
                correlation = repo.correlationReport.value,
                dlpStats = emptyList(),
                wan = repo.wanTelemetry.value,
                forensics = null,
                meshReport = null,
                deepAudit = null
            )
            val fpWithMeshAndAudit = com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine.computePostureFingerprint(
                localNet = snap,
                devices = emptyList(),
                alerts = emptyList(),
                correlation = repo.correlationReport.value,
                dlpStats = emptyList(),
                wan = repo.wanTelemetry.value,
                forensics = null,
                meshReport = mesh,
                deepAudit = deepAudit
            )
            assertNotEquals("Posture fingerprint must incorporate mesh & deepAudit", fpWithoutMeshAndAudit, fpWithMeshAndAudit)

            // Rule #11 E2E: SentinelRepository.recomputeCorrelation must wire lastForensicsReport into ThreatCorrelationEngine.correlate
            repo.updateForensicsReport(
                DeepForensicsReport(
                    capturedAtMs = System.currentTimeMillis(),
                    cgnatDetected = true,
                    doubleNatDetected = true,
                    natPathSummary = "192.168.1.1 -> 100.64.0.1"
                )
            )
            val corr = repo.recomputeCorrelation()
            assertTrue(
                "Rule #11: CGNAT/Double-NAT from DeepForensicsReport must fire corr-cgnat via SentinelRepository.recomputeCorrelation",
                corr.findings.any { it.id == "corr-cgnat" }
            )
        } finally {
            scope.cancel()
        }
    }

    // ==================== 8. M20 & M19 & PLAYBOOK / SHIELD PACK / STREAMING WIRES ====================

    @Test
    fun m20GatewayHttpsFirstProbeAndV3ShieldPackPlaybookStreamingE2e() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            // M20: probes 443 BEFORE 80
            val probedPorts = mutableListOf<Int>()
            val httpsUrl = ToolboxDiagnosticsController.probeGatewayDefaultUrl("192.168.1.1") { _, port ->
                probedPorts += port
                port == 443
            }
            assertEquals(listOf(443), probedPorts)
            assertEquals("https://192.168.1.1", httpsUrl)

            val httpFallbackUrl = ToolboxDiagnosticsController.probeGatewayDefaultUrl("fe80::1") { _, port ->
                port == 80
            }
            assertEquals("http://[fe80::1]", httpFallbackUrl)

            // Playbooks + Shield Packs + UPnP confirmation gate
            val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
            val networkSweep = NetworkSweepOrchestrator(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                shieldPackManager = ShieldPackManager { null }
            )
            val routerOps = RouterOpsController(repo = repo, scope = scope)
            val deletedUpnp = AtomicBoolean(false)
            val toolbox = ToolboxDiagnosticsController(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                upnpDeleteFn = { _, _, _, _ ->
                    deletedUpnp.set(true)
                    Result.success("Deleted")
                }
            )
            val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val dispatcher = AiCommandOsDispatcher(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSweep = networkSweep,
                routerOps = routerOps,
                toolbox = toolbox,
                fleetSync = fleetSync
            )

            // UPnP confirmation gate
            val unconfirmed = toolbox.deleteUpnpMappingConfirmed("http://192.168.1.1:5000/ctl", "urn:schemas-upnp-org:service:WANIPConnection:1", 23, "TCP", confirmedByUser = false)
            assertFalse(unconfirmed.isSuccess)
            assertFalse("Unconfirmed UPnP DeletePortMapping must fail closed", deletedUpnp.get())

            val confirmed = toolbox.deleteUpnpMappingConfirmed("http://192.168.1.1:5000/ctl", "urn:schemas-upnp-org:service:WANIPConnection:1", 23, "TCP", confirmedByUser = true)
            assertTrue(confirmed.isSuccess)
            assertTrue(deletedUpnp.get())

            // Shield Pack toggle
            networkSweep.toggleShieldPack(ShieldPackId.MALWARE_C2, true)
            assertTrue(ShieldPackId.MALWARE_C2 in repo.activeShieldPacks.value)

            // Playbook toggle & undo (bind a live network profile first so default presets seed for the active profile)
            repo.updateLocalNetwork(
                LocalNetworkSnapshot(
                    isConnected = true,
                    transportType = "WI-FI",
                    localIp = "192.168.1.50",
                    prefixLength = 24,
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    wifiSsid = "LabNet"
                )
            )
            val firstPb = repo.playbooks.value.first()
            dispatcher.togglePlaybook(firstPb.id, !firstPb.enabled)
            assertEquals(!firstPb.enabled, repo.playbooks.value.first { it.id == firstPb.id }.enabled)

            assertTrue(repo.addFirewallRule(RuleType.BLOCK_IP, "203.0.113.88", "Playbook temp", origin = "PLAYBOOK"))
            val addedRuleId = repo.rules.value.first { it.value == "203.0.113.88" }.id
            val pbRun = PlaybookRunRecord(
                id = "pbrun-1",
                playbookId = firstPb.id,
                profileId = repo.activeProfileId.value,
                timestampMs = System.currentTimeMillis(),
                triggerSummary = "High burst",
                actionTaken = "Blocked 203.0.113.88",
                undoPayload = "RULE:$addedRuleId"
            )
            repo.recordPlaybookRun(pbRun)
            assertTrue(dispatcher.undoPlaybookRun("pbrun-1"))
            assertFalse("Undone playbook rule must be deleted", repo.rules.value.any { it.id == addedRuleId })
            assertTrue(repo.playbookRuns.value.first { it.id == "pbrun-1" }.undone)

            // Live SSE streaming through AiCommandOsDispatcher over SSLServerSocket
            withLocalHttpsServer(
                handler = { _ ->
                    HttpResp(
                        status = 200,
                        contentType = "text/event-stream",
                        body = "data: {\"model\":\"stream-m\",\"choices\":[{\"delta\":{\"content\":\"Xin \"}}]}\n\n" +
                            "data: {\"model\":\"stream-m\",\"choices\":[{\"delta\":{\"content\":\"chào SOC\"}}]}\n\n" +
                            "data: [DONE]\n\n"
                    )
                }
            ) { baseUrl ->
                val hub = AiHubConfig(
                    slots = listOf(
                        AiProviderSlot(
                            id = "slot-local",
                            displayName = "Local SSE",
                            dialect = AiDialect.OPENAI_COMPAT,
                            baseUrl = "$baseUrl/v1",
                            apiKey = "sk-stream-1234567890",
                            model = "stream-m",
                            enabled = true,
                            priority = 0
                        )
                    ),
                    activeSlotId = "slot-local",
                    autoFailoverEnabled = true
                )
                dispatcher.saveAiHubConfig(hub)
                val outcome = dispatcher.streamAiAnalysis("Tóm tắt an ninh mạng")
                assertTrue(outcome.success)
                assertEquals("Xin chào SOC", dispatcher.streamingAiText.value)
            }

            // ONVIF snapshot persistence, WoL, Camera WAN isolation, and MainViewModel static helpers
            var isolatedCameraIp: String? = null
            var wolCall: Triple<String, String, String>? = null
            val tmpExportDir = Files.createTempDirectory("ns_onvif_out_").toFile()
            try {
                val hwToolbox = ToolboxDiagnosticsController(
                    repo = repo,
                    scope = scope,
                    profileCoordinator = profileCoord,
                    exportDirProvider = { tmpExportDir },
                    onvifProbeFn = { ip, port, _, _, _ ->
                        OnvifProbeResult(ip = ip, port = port, manufacturer = "Hikvision", snapshotBytes = byteArrayOf(1, 2, 3, 4))
                    },
                    wolSendAndVerifyFn = { mac, cidr, ip ->
                        wolCall = Triple(mac, cidr, ip)
                        Result.success("WoL OK")
                    },
                    onIsolateCameraRouterAction = { ip, _ ->
                        isolatedCameraIp = ip
                    }
                )
                hwToolbox.probeOnvifCamera("192.168.1.120", 80, "admin", "pass")
                withTimeout(3_000L) {
                    while (hwToolbox.onvifResult.value == null) kotlinx.coroutines.delay(20L)
                }
                val snapFile = hwToolbox.saveOnvifSnapshotFile("192.168.1.120")
                assertNotNull(snapFile)
                assertTrue(snapFile!!.exists() && snapFile.length() == 4L)
                hwToolbox.isolateCameraFromWan("192.168.1.120")
                assertEquals("192.168.1.120", isolatedCameraIp)
                hwToolbox.sendWakeOnLan("AA:BB:CC:DD:EE:FF", "192.168.1.120")
                withTimeout(3_000L) {
                    while (wolCall == null) kotlinx.coroutines.delay(20L)
                }
                assertEquals("AA:BB:CC:DD:EE:FF", wolCall!!.first)
                assertTrue(MainViewModel.isSafeReadOnlyRouterCommand("/ip arp print"))
                assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("/system reboot"))
            } finally {
                tmpExportDir.deleteRecursively()
            }
        } finally {
            scope.cancel()
        }
    }

    // ==================== 9. IMPORTANT #1: PER-PROFILE TOFU & PIN PORT RESOLUTION ====================

    @Test
    fun perProfileTofuIsolationAndRetrustRouterPinPortResolution() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val profHome = repo.createNewProfile("Home Profile", bindCurrentNetwork = false)
            val profOffice = repo.createNewProfile("Office Profile", bindCurrentNetwork = false)
            assertNotEquals(profHome.id, profOffice.id)

            val restRouter = RouterProfile(
                id = "rtr-rest",
                name = "Office MikroTik REST",
                vendor = "MikroTik",
                connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
                urlOrHost = "https://192.168.10.1:443",
                port = 443,
                username = "admin",
                password = "pw",
                networkProfileId = profOffice.id
            )
            val binRouter = RouterProfile(
                id = "rtr-bin",
                name = "Office Binary",
                vendor = "MikroTik",
                connectorType = RouterConnectorType.MIKROTIK_BINARY_API,
                urlOrHost = "192.168.10.2",
                port = 8728,
                username = "admin",
                password = "pw",
                networkProfileId = profOffice.id
            )
            val unifiRouter = RouterProfile(
                id = "rtr-unifi",
                name = "Office UniFi",
                vendor = "Ubiquiti",
                connectorType = RouterConnectorType.UNIFI_REST_HTTPS,
                urlOrHost = "192.168.10.3",
                port = 0,
                username = "admin",
                password = "pw",
                networkProfileId = profOffice.id
            )
            val sshRouter = RouterProfile(
                id = "rtr-ssh",
                name = "Office SSH",
                vendor = "OpenWrt",
                connectorType = RouterConnectorType.OPENWRT_SSH,
                urlOrHost = "192.168.10.4",
                port = 2222,
                username = "root",
                password = "pw",
                networkProfileId = profOffice.id
            )
            assertTrue(repo.saveRouterProfile(restRouter))
            assertTrue(repo.saveRouterProfile(binRouter))
            assertTrue(repo.saveRouterProfile(unifiRouter))
            assertTrue(repo.saveRouterProfile(sshRouter))

            val seenProfileIds = mutableListOf<Pair<String, String>>()
            val restDone = CompletableDeferred<Unit>()
            val unifiDone = CompletableDeferred<Unit>()
            val binaryDone = CompletableDeferred<Unit>()

            val routerOps = RouterOpsController(
                repo = repo,
                scope = scope,
                restSnapshotFetcher = { _, pid ->
                    seenProfileIds += "REST" to pid
                    restDone.complete(Unit)
                    MikroTikRestSnapshot(url = "https://192.168.10.1:443", identity = "RB5009")
                },
                unifiSnapshotFetcher = { _, pid ->
                    seenProfileIds += "UNIFI" to pid
                    unifiDone.complete(Unit)
                    EnterpriseConnectorSnapshot("UniFi", "192.168.10.3", "U6") to emptyList()
                },
                binaryDashboardFetcher = { _, _, _, _, _, _, pid ->
                    seenProfileIds += "BIN" to pid
                    binaryDone.complete(Unit)
                    MikroTikResourceInfo(boardName = "hAP")
                },
                binaryBlockIpExecutor = { _, _, _, _, _, _, _, pid ->
                    seenProfileIds += "BIN_BLOCK" to pid
                    Result.success("blocked")
                }
            )

            routerOps.fetchMikroTikRest(restRouter)
            withTimeout(3_000L) { restDone.await() }
            routerOps.fetchEnterpriseConnector(unifiRouter)
            withTimeout(3_000L) { unifiDone.await() }
            routerOps.queryMikroTik("192.168.10.2", 8729, "admin", "pw", true)
            withTimeout(3_000L) { binaryDone.await() }

            assertTrue("REST fetcher must receive Office profileId (not 'default')", ("REST" to profOffice.id) in seenProfileIds)
            assertTrue("UniFi fetcher must receive Office profileId (not 'default')", ("UNIFI" to profOffice.id) in seenProfileIds)
            assertTrue("Binary API must receive active Office profileId (not 'default')", ("BIN" to profOffice.id) in seenProfileIds)

            // retrustRouterPin port resolution checks
            val pinA = "a".repeat(64)
            val pinB = "b".repeat(64)
            val pinC = "c".repeat(64)
            val pinD = "d".repeat(64)

            assertTrue(routerOps.retrustRouterPin(restRouter.id, pinA, isSsh = true))
            assertTrue(routerOps.retrustRouterPin(binRouter.id, pinB, isSsh = false))
            assertTrue(routerOps.retrustRouterPin(unifiRouter.id, pinC, isSsh = false))
            assertTrue(routerOps.retrustRouterPin(sshRouter.id, pinD, isSsh = false))

            val (officeSshPins, officeTlsPins) = routerOps.listRouterPinsForActiveProfile()
            assertTrue("REST router with isSsh=true must pin under :22, not :443", officeSshPins.any { it.targetKey == "192.168.10.1:22" && it.sha256Fingerprint == pinA })
            assertTrue("Binary router with port=8728 & isSsh=false must pin TLS under :8729", officeTlsPins.any { it.targetKey == "192.168.10.2:8729" && it.sha256Fingerprint == pinB })
            assertTrue("UniFi router with urlPort=-1 must pin TLS under :8443", officeTlsPins.any { it.targetKey == "192.168.10.3:8443" && it.sha256Fingerprint == pinC })
            assertTrue("SSH router with port=2222 & isSsh=false must pin TLS under :443, not :2222", officeTlsPins.any { it.targetKey == "192.168.10.4:443" && it.sha256Fingerprint == pinD })

            // Cross-profile pin isolation check: switching to profHome must yield empty pins!
            repo.switchToProfile(profHome.id)
            val (homeSshPins, homeTlsPins) = routerOps.listRouterPinsForActiveProfile()
            assertTrue("Office SSH pins must never leak into Home profile", homeSshPins.isEmpty())
            assertTrue("Office TLS pins must never leak into Home profile", homeTlsPins.isEmpty())
        } finally {
            scope.cancel()
        }
    }

    // ==================== 10. IMPORTANT #2: STREAMING PROMPT FRAMING & ERROR RESET ====================

    @Test
    fun streamingRunAiNetworkAnalysisUsesFullPromptFramingHistorySettingsAndResetsOnError() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            assertTrue(
                repo.updateAiConfig(
                    AiProviderConfig(
                        baseUrl = "https://api.example.com/v1",
                        apiKey = "sk-stream-key-12345",
                        selectedModel = "gpt-test",
                        availableModels = listOf("gpt-test")
                    )
                )
            )
            repo.updateAiAdvancedSettings(
                AiAdvancedSettings(
                    temperature = 0.35f,
                    maxTokens = 2048,
                    historyTurns = 4,
                    customSystemPrompt = "CHÍNH SÁCH RIÊNG: Luôn kiểm tra VLAN"
                )
            )
            repo.appendAiMessage("user", "Tin nhắn lịch sử trước đó")
            repo.appendAiMessage("assistant", "Đã ghi nhận lịch sử")

            var capturedSysPrompt = ""
            var capturedUserPrompt = ""
            var capturedHistory: List<Pair<String, String>> = emptyList()
            var capturedTemp = 0.0
            var capturedMaxTok = 0
            val streamShouldFail = AtomicBoolean(false)
            var streamAttempt = CompletableDeferred<Unit>()

            val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
            val networkSweep = NetworkSweepOrchestrator(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val routerOps = RouterOpsController(repo = repo, scope = scope)
            val toolbox = ToolboxDiagnosticsController(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)

            val dispatcher = AiCommandOsDispatcher(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSweep = networkSweep,
                routerOps = routerOps,
                toolbox = toolbox,
                fleetSync = fleetSync,
                streamAnalyzer = { _, sys, usr, hist, temp, maxTok, onTok, _ ->
                    capturedSysPrompt = sys
                    capturedUserPrompt = usr
                    capturedHistory = hist
                    capturedTemp = temp
                    capturedMaxTok = maxTok
                    onTok("Partial token chunk ")
                    if (streamShouldFail.get()) {
                        streamAttempt.complete(Unit)
                        AiNetworkAnalyzer.AiStreamOutcome(success = false, content = "", error = "502 Bad Gateway")
                    } else {
                        onTok("done.")
                        streamAttempt.complete(Unit)
                        AiNetworkAnalyzer.AiStreamOutcome(success = true, content = "Partial token chunk done.", usedModel = "gpt-test", latencyMs = 12L)
                    }
                }
            )

            dispatcher.runAiNetworkAnalysis(AiAnalysisMode.SOC_DIAGNOSIS, "Kiểm tra an ninh VLAN")
            withTimeout(5_000L) {
                streamAttempt.await()
                while (dispatcher.aiBusy.value) kotlinx.coroutines.delay(15L)
            }

            assertTrue("System prompt must include ANTI_PROMPT_INJECTION_RULE", capturedSysPrompt.contains("CHỐNG PROMPT INJECTION"))
            assertTrue("System prompt must include customSystemPrompt", capturedSysPrompt.contains("CHÍNH SÁCH RIÊNG: Luôn kiểm tra VLAN"))
            assertTrue("System prompt must include RULE directive schema", capturedSysPrompt.contains("[RULE:BLOCK_IP"))
            assertTrue("System prompt must include ROUTER_CMD directive schema", capturedSysPrompt.contains("[ROUTER_CMD:"))
            assertTrue("System prompt must include APP_CMD directive schema", capturedSysPrompt.contains("[APP_CMD:"))
            assertTrue("User prompt must wrap telemetry in <untrusted_telemetry>", capturedUserPrompt.contains("<untrusted_telemetry>"))
            assertTrue("User prompt must close </untrusted_telemetry>", capturedUserPrompt.contains("</untrusted_telemetry>"))
            assertTrue("Streaming must preserve prior chat history", capturedHistory.any { it.second.contains("Tin nhắn lịch sử trước đó") })
            assertEquals(0.35, capturedTemp, 0.001)
            assertEquals(2048, capturedMaxTok)
            assertEquals("streamingAiText buffer must be cleared after runAiNetworkAnalysis commits", "", dispatcher.streamingAiText.value)

            // Now test stream failure: partial tokens emitted BEFORE failure MUST be cleared!
            streamShouldFail.set(true)
            streamAttempt = CompletableDeferred()
            dispatcher.runAiNetworkAnalysis(AiAnalysisMode.SOC_DIAGNOSIS, "Trigger failure")
            withTimeout(5_000L) {
                streamAttempt.await()
                while (dispatcher.aiBusy.value) kotlinx.coroutines.delay(15L)
            }
            assertEquals("Failed stream MUST clear streamingAiText", "", dispatcher.streamingAiText.value)
            assertTrue(repo.aiMessages.value.last().content.contains("502 Bad Gateway"))
        } finally {
            scope.cancel()
        }
    }

    // ==================== 11. IMPORTANT #3: COMMAND OS HANDLERS, STAGE 3 & AUDIT/ROLLBACK ====================

    @Test
    fun restoredCommandOsHandlersVerifyPostStateAndAuditRollbackRegression() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            repo.updateLocalNetwork(
                LocalNetworkSnapshot(
                    isConnected = true,
                    transportType = "WI-FI",
                    localIp = "192.168.1.50",
                    prefixLength = 24,
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    wifiSsid = "OfficeWiFi"
                )
            )
            assertTrue(
                repo.updateAiConfig(
                    AiProviderConfig(
                        baseUrl = "https://api.example.com/v1",
                        apiKey = "sk-cmd-test-123456",
                        selectedModel = "model-a",
                        availableModels = listOf("model-a", "model-b")
                    )
                )
            )
            repo.updateAiAdvancedSettings(AiAdvancedSettings(authorityLevel = AiAuthorityLevel.SAFE_AUTO))

            val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
            val networkSweep = NetworkSweepOrchestrator(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                shieldPackManager = ShieldPackManager { null }
            )
            val routerOps = RouterOpsController(repo = repo, scope = scope)
            val toolbox = ToolboxDiagnosticsController(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)

            val testerCalls = AtomicInteger(0)
            val testerShouldSucceed = AtomicBoolean(true)
            val vpnNotifyCount = AtomicInteger(0)

            val dispatcher = AiCommandOsDispatcher(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSweep = networkSweep,
                routerOps = routerOps,
                toolbox = toolbox,
                fleetSync = fleetSync,
                onNotifyVpnRulesChanged = { vpnNotifyCount.incrementAndGet() },
                aiProviderTester = { cfg ->
                    testerCalls.incrementAndGet()
                    if (testerShouldSucceed.get()) AiNetworkAnalyzer.AiCallResult(true, "OK", cfg.selectedModel, 10L)
                    else AiNetworkAnalyzer.AiCallResult(false, "", error = "Model broken")
                }
            )

            // 1. Toolbox verifyServiceControlPostState: STOP CONTROL must fail closed when VPN still running!
            repo.setVpnRunning(true)
            val stopCtrlCmd = AiAppCommand(target = AiAppCommandTarget.APP_VPN_CONTROL, action = "CONTROL", payload = "STOP CONTROL", description = "Stop VPN")
            assertFalse("STOP CONTROL must NOT return true while vpnRunning == true", toolbox.verifyServiceControlPostState(stopCtrlCmd))
            repo.setVpnRunning(false)
            assertTrue(toolbox.verifyServiceControlPostState(stopCtrlCmd))

            // APP_SLA_TARGET post-state verification
            toolbox.addCustomSlaTarget("CorpDNS", "9.9.9.9")
            assertTrue(toolbox.verifyServiceControlPostState(AiAppCommand(target = AiAppCommandTarget.APP_SLA_TARGET, action = "UPDATE", payload = "ADD:CorpDNS:9.9.9.9", description = "Add")))
            assertFalse(toolbox.verifyServiceControlPostState(AiAppCommand(target = AiAppCommandTarget.APP_SLA_TARGET, action = "UPDATE", payload = "ADD:Missing:4.2.2.1", description = "Missing")))

            // 2. executeAiAppCommandInternal handles AI_MODEL_TEST & rejects blank/invalid AI_MODEL_SELECT
            val ep = repo.currentProfileEpoch()
            val testCmd = AiAppCommand("c-test", AiAppCommandTarget.AI_MODEL_TEST, "TEST", "current", "Test AI", sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = ep)
            val (tOk, _, _) = dispatcher.executeAiAppCommandInternal(testCmd, ep, autoExecuted = false)
            assertTrue("AI_MODEL_TEST must route cleanly", tOk)
            assertTrue(repo.aiConfig.value.lastTestStatus.contains("OK"))

            val badSelect = dispatcher.executeAiAppCommandInternal(
                AiAppCommand("c-bad-sel", AiAppCommandTarget.AI_MODEL_SELECT, "SELECT", "   ", "Blank", sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = ep),
                ep, autoExecuted = false
            )
            assertFalse("Blank AI_MODEL_SELECT must fail", badSelect.first)

            val unknownSelect = dispatcher.executeAiAppCommandInternal(
                AiAppCommand("c-unk-sel", AiAppCommandTarget.AI_MODEL_SELECT, "SELECT", "nonexistent-model", "Unknown", sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = ep),
                ep, autoExecuted = false
            )
            assertFalse("Unknown model outside availableModels must fail", unknownSelect.first)

            // 3. TRUST_DEVICE rejects non-boolean arg2 & APP_SET_MODE records audit entry
            repo.upsertDevices(listOf(NetworkDevice(ip = "192.168.1.1", hostname = "gw", isGateway = true)), markMissingOffline = false)
            repo.upsertDevices(listOf(NetworkDevice(ip = "192.168.1.44", hostname = "cam1", isTrusted = false)), markMissingOffline = false)
            assertFalse(repo.devices.value.first { it.ip == "192.168.1.44" }.isTrusted)
            val invalidTrust = dispatcher.executeAiLiveToolForTest(AiToolCall("TRUST_DEVICE", "192.168.1.44", "maybe"))
            assertFalse("TRUST_DEVICE with non-boolean arg2 MUST fail", invalidTrust.first)
            assertFalse(repo.devices.value.first { it.ip == "192.168.1.44" }.isTrusted)

            val modeRes = dispatcher.executeAiLiveToolForTest(AiToolCall("APP_SET_MODE", "IT_PRO"))
            assertTrue(modeRes.first)
            assertTrue("APP_SET_MODE live tool must emit audit entry", repo.aiCommandAuditLogs.value.any { it.commandName == "APP_SET_MODE" })

            // 4. APP_FIREWALL_TOGGLE requires confirmation when unconfirmed, and its rollback restores enabled state cleanly
            assertTrue(repo.addFirewallRule(RuleType.BLOCK_IP, "198.51.100.42", "Toggle test rule"))
            val rId = repo.rules.value.first { it.value == "198.51.100.42" }.id
            val togCmd = AiAppCommand("c-tog", AiAppCommandTarget.APP_FIREWALL_RULE, "TOGGLE", rId, "Toggle rule", sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = repo.currentProfileEpoch())
            val unconfirmedTog = dispatcher.executeAiAppCommandInternal(togCmd, repo.currentProfileEpoch(), autoExecuted = false)
            assertFalse("Degrading TOGGLE rule without explicit confirmation must gate to HIGH_IMPACT queue", unconfirmedTog.first)
            assertTrue(repo.pendingHighRiskCommands.value.any { it.id == "c-tog" })
            val (togOk, _, togUndo) = dispatcher.executeAiAppCommandInternal(togCmd, repo.currentProfileEpoch(), autoExecuted = false, confirmedByUser = true)
            assertTrue(togOk)
            assertEquals("APP_FIREWALL_TOGGLE:$rId", togUndo)
            assertFalse(repo.rules.value.first { it.id == rId }.enabled)
            val (rbTogOk, _) = dispatcher.performRollbackByUndoToken(togUndo)
            assertTrue(rbTogOk)
            assertTrue("APP_FIREWALL_TOGGLE rollback must re-enable rule", repo.rules.value.first { it.id == rId }.enabled)

            // 5. Stage 3 verifier: read-only AI_MODEL_TEST does NOT trigger tester; mutating AI_MODEL_SELECT triggers & auto-rolls back on failure
            val sweepSnap = NetworkSweepOrchestrator.UnifiedSweepResult(
                snap = repo.localNetwork.value, epoch = repo.currentProfileEpoch(),
                forensicsReport = DeepForensicsReport(), meshReport = MeshTopologyReport(),
                deepAuditReport = null, correlation = repo.correlationReport.value, primaryRouter = null
            )
            val verifier = AiStage3Verifier(
                repo = repo, routerOps = routerOps, toolbox = toolbox,
                recordAiAudit = { sub, nm, lbl, sum, ok, rsk, autoE, reqC, rb, ut, dur, e ->
                    repo.addAiCommandAuditEntry(AiCommandAuditEntry("aud-s3-${System.nanoTime()}", profileId = repo.activeProfileId.value, subsystem = sub, commandName = nm, targetLabel = lbl, summary = sum, success = ok, riskLevel = rsk, autoExecuted = autoE, requiresConfirm = reqC, rollbackHint = rb, undoToken = ut, durationMs = dur), expectedEpoch = e)
                },
                performRollbackByUndoToken = { tok, lbl -> dispatcher.performRollbackByUndoToken(tok, lbl) },
                aiProviderTester = { cfg ->
                    testerCalls.incrementAndGet()
                    if (testerShouldSucceed.get()) AiNetworkAnalyzer.AiCallResult(true, "OK", cfg.selectedModel, 5L)
                    else AiNetworkAnalyzer.AiCallResult(false, "", error = "Health check fail")
                }
            )

            val callsBeforeReadOnly = testerCalls.get()
            verifier.verifyPostFix(
                sweep = sweepSnap, appliedRules = emptyList(), succeededActions = emptyList(),
                succeededAppCmds = emptyList(),
                toolsLog = listOf(AiToolExecutionRecord(step = 1, toolName = "AI_MODEL_TEST", target = "current", summary = "OK")),
                prevRouterDnsServers = null, startedAtMs = System.currentTimeMillis() - 1_000L, autoFixedLog = emptyList()
            )
            assertEquals("Read-only AI_MODEL_TEST must NOT trigger Stage 3 aiProviderTester", callsBeforeReadOnly, testerCalls.get())

            // Now mutate model-a -> model-b via live tool, make tester fail, and verify AUTO_ROLLBACK_AI_MODEL restores model-a!
            val startedMs = System.currentTimeMillis()
            val selRes = dispatcher.executeAiLiveToolForTest(AiToolCall("AI_MODEL_SELECT", "model-b"))
            assertTrue(selRes.first)
            assertEquals("model-b", repo.aiConfig.value.selectedModel)

            testerShouldSucceed.set(false)
            val items = verifier.verifyPostFix(
                sweep = sweepSnap, appliedRules = emptyList(), succeededActions = emptyList(),
                succeededAppCmds = emptyList(),
                toolsLog = listOf(AiToolExecutionRecord(step = 1, toolName = "AI_MODEL_SELECT", target = "model-b", summary = "Switched")),
                prevRouterDnsServers = null, startedAtMs = startedMs, autoFixedLog = listOf("Switched model")
            )
            assertEquals("Stage 3 MUST automatically roll back broken AI model to model-a", "model-a", repo.aiConfig.value.selectedModel)
            assertTrue(items.any { it.contains("Tự động hoàn tác") })
            assertTrue(repo.aiCommandAuditLogs.value.any { it.commandName == "AUTO_ROLLBACK_AI_MODEL" && it.success })

            // 6. AI_MODEL_SCAN & AI_MODEL_AUTO_FALLBACK routing over ephemeral HTTPS + undoPlaybookRun shield pack cleanup
            withLocalHttpsServer(
                handler = { req ->
                    when {
                        req.pathWithQuery.endsWith("/models") -> HttpResp(200, """{"data":[{"id":"aaa-primary-broken"},{"id":"zzz-fallback-ok"}]}""")
                        req.body.contains("aaa-primary-broken") -> HttpResp(500, """{"error":"primary overloaded"}""")
                        else -> HttpResp(200, """{"model":"zzz-fallback-ok","choices":[{"message":{"content":"OK"}}]}""")
                    }
                }
            ) { baseUrl ->
                assertTrue(
                    repo.updateAiConfig(
                        AiProviderConfig(
                            baseUrl = "$baseUrl/v1",
                            apiKey = "sk-local-scan-123456",
                            selectedModel = "stale-model",
                            availableModels = listOf("stale-model")
                        )
                    )
                )
                val scanEp = repo.currentProfileEpoch()
                val (scanOk, _, _) = dispatcher.executeAiAppCommandInternal(
                    AiAppCommand("c-scan", AiAppCommandTarget.AI_MODEL_SCAN, "SCAN", "", "Scan models", sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = scanEp),
                    scanEp, autoExecuted = false
                )
                assertTrue("AI_MODEL_SCAN must route & discover models", scanOk)
                assertTrue("zzz-fallback-ok" in repo.aiConfig.value.availableModels)
                assertEquals("aaa-primary-broken", repo.aiConfig.value.selectedModel)

                val (fbOk, _, fbUndo) = dispatcher.executeAiAppCommandInternal(
                    AiAppCommand("c-fb", AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK, "AUTO_FALLBACK", "", "Fallback", sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = scanEp),
                    scanEp, autoExecuted = false
                )
                assertTrue("AI_MODEL_AUTO_FALLBACK must route & fail over to healthy model", fbOk)
                assertEquals("zzz-fallback-ok", repo.aiConfig.value.selectedModel)
                assertEquals("AI_MODEL_SELECT:aaa-primary-broken", fbUndo)
            }

            networkSweep.toggleShieldPack(ShieldPackId.MALWARE_C2, true)
            assertTrue(ShieldPackId.MALWARE_C2 in repo.activeShieldPacks.value)
            val notifyBeforeUndo = vpnNotifyCount.get()
            repo.recordPlaybookRun(
                PlaybookRunRecord(
                    id = "pbrun-pack-undo",
                    playbookId = repo.playbooks.value.firstOrNull()?.id ?: "pb-1",
                    profileId = repo.activeProfileId.value,
                    timestampMs = System.currentTimeMillis(),
                    triggerSummary = "Pack enabled",
                    actionTaken = "Enabled MALWARE_C2",
                    undoPayload = "PACK:${ShieldPackId.MALWARE_C2.name}"
                )
            )
            assertTrue(dispatcher.undoPlaybookRun("pbrun-pack-undo"))
            assertFalse("Undone shield pack MUST be disabled", ShieldPackId.MALWARE_C2 in repo.activeShieldPacks.value)
            assertTrue("Undoing pack must notify VPN rules changed after index rebuild", vpnNotifyCount.get() > notifyBeforeUndo)
        } finally {
            scope.cancel()
        }
    }

    // ==================== 8. C1 & I9 REGRESSIONS (ALL AI HUB PATHS + UNIFIED VPS SYNC) ====================

    @Test
    fun allAiExecutionPathsAndIsConfiguredHonorGeminiAndAnthropicHubSlots() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            AiNetworkAnalyzer.resetSlotCircuitBreaker()
            val hitEndpoints = Collections.synchronizedList(mutableListOf<String>())
            withLocalHttpsServer(
                handler = { req ->
                    hitEndpoints += req.pathWithQuery
                    when {
                        req.pathWithQuery.startsWith("/gem/v1beta/models/gemini-2.5-flash:streamGenerateContent") -> {
                            HttpResp(
                                status = 200,
                                contentType = "text/event-stream; charset=utf-8",
                                body = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini Stream Chat OK\"}]}}]}\n\n"
                            )
                        }
                        req.pathWithQuery == "/gem/v1beta/models/gemini-2.5-flash:generateContent" -> {
                            // Fail primary Gemini generateContent once when testing failover or succeed depending on header
                            val apiKeyHdr = req.headers["x-goog-api-key"].orEmpty()
                            if (apiKeyHdr == "AIza-fail-to-anthropic") {
                                HttpResp(503, """{"error":{"message":"gemini busy"}}""")
                            } else {
                                HttpResp(
                                    status = 200,
                                    body = """{"candidates":[{"content":{"parts":[{"text":"[STATUS:AN_TOAN]\n[CONFIDENCE:94]\n[HEADLINE:Gemini Hub All Paths OK]\n[SUMMARY:Đã chạy qua Gemini Native thành công.]\n[ISSUE:SAFE|NONE|LOW|Không có|none|none|0]\n[ADVICE:Ổn định.]"}]}}]}"""
                                )
                            }
                        }
                        req.pathWithQuery == "/ant/v1/messages" -> {
                            HttpResp(
                                status = 200,
                                body = """{"content":[{"type":"text","text":"Anthropic Failover OK — đã kiểm tra trang quản trị thành công.\n[STATUS:AN_TOAN]\n[CONFIDENCE:92]\n[HEADLINE:Anthropic Failover OK]\n[SUMMARY:Đã chuyển dự phòng sang Anthropic Claude Native.]\n[ISSUE:SAFE|NONE|LOW|Không có|none|none|0]\n[ADVICE:Theo dõi.]\n[WEB_ACTION:CLICK|#apply||Áp dụng]"}]}"""
                            )
                        }
                        else -> HttpResp(404, """{"error":"unexpected ${req.pathWithQuery}"}""")
                    }
                }
            ) { baseUrl ->
                // Blank inactive primary slot + configured Gemini Native secondary slot (with "models/" prefix!)
                val blankDefaultSlot = AiProviderSlot(
                    id = "preset-nobihome",
                    displayName = "Empty Default",
                    dialect = AiDialect.OPENAI_COMPAT,
                    baseUrl = "https://9r.nobihome.vn/v1",
                    apiKey = "",
                    model = "",
                    enabled = true,
                    priority = 0
                )
                val geminiSlot = AiProviderSlot(
                    id = "preset-gemini",
                    displayName = "Gemini 2.5 Flash",
                    dialect = AiDialect.GEMINI_NATIVE,
                    baseUrl = "$baseUrl/gem/v1beta",
                    apiKey = "AIza-gem-live-key",
                    model = "models/gemini-2.5-flash",
                    enabled = true,
                    priority = 1
                )
                val anthropicSlot = AiProviderSlot(
                    id = "preset-anthropic",
                    displayName = "Claude Native",
                    dialect = AiDialect.ANTHROPIC_NATIVE,
                    baseUrl = "$baseUrl/ant/v1",
                    apiKey = "sk-ant-live-key",
                    model = "claude-sonnet-4-20250514",
                    enabled = true,
                    priority = 2
                )
                val hub = AiHubConfig(
                    slots = listOf(blankDefaultSlot, geminiSlot, anthropicSlot),
                    activeSlotId = "preset-nobihome",
                    autoFailoverEnabled = true
                )
                assertTrue(hub.isConfigured)
                assertEquals("preset-gemini", hub.effectiveActiveSlot()?.id)
                assertTrue(repo.updateAiHubConfig(hub))
                assertTrue("repo.isAiConfigured() must be true for Gemini Hub slot", repo.isAiConfigured())
                assertTrue(
                    "AutoSentinel trigger gate must recognize configured AiHubConfig even if legacy AiProviderConfig passed is empty",
                    AiAutoSentinelEngine.shouldTriggerAutoAnalysis(
                        observerCfg = AiAutoObserverConfig(enabled = true),
                        aiCfg = AiProviderConfig(apiKey = ""),
                        currentFingerprint = "fp-1",
                        correlation = CorrelationReport(),
                        aiHub = hub
                    )
                )

                val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
                val networkSweep = NetworkSweepOrchestrator(
                    repo = repo, scope = scope, profileCoordinator = profileCoord,
                    networkSnapshotProvider = { LocalNetworkSnapshot(isConnected = true, gatewayIp = "192.168.1.1", localIp = "192.168.1.10", subnetCidr = "192.168.1.0/24") },
                    discoverLan = { _, _ -> emptyList() },
                    scanWifi = { WifiScanSnapshot() },
                    kernelProbe = { PrivilegedKernelReport() },
                    upnpAuditor = { UpnpIgdAuditReport(gatewayIp = it) },
                    gatewayHostAuditor = { GatewayHardwareSignature(gatewayIp = it) },
                    hostPortScanner = { _, _ -> emptyList() },
                    snmpHarvester = { ActiveServiceExploitAuditor.SnmpHarvestResult(hostIp = it) },
                    upstreamModemProber = { _, _ -> emptyList() }
                )
                val routerOps = RouterOpsController(repo = repo, scope = scope)
                val toolbox = ToolboxDiagnosticsController(repo = repo, scope = scope, profileCoordinator = profileCoord)
                val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)
                val browserDone = CompletableDeferred<Unit>()
                val dispatcher = AiCommandOsDispatcher(
                    repo = repo,
                    scope = scope,
                    profileCoordinator = profileCoord,
                    networkSweep = networkSweep,
                    routerOps = routerOps,
                    toolbox = toolbox,
                    fleetSync = fleetSync,
                    onBrowserAssistFinished = { browserDone.complete(Unit) }
                )

                // 1) runAiNetworkAnalysis -> streaming Gemini
                dispatcher.runAiNetworkAnalysis(AiAnalysisMode.SOC_DIAGNOSIS, "Check hub")
                withTimeout(5_000L) {
                    while (dispatcher.aiBusy.value || repo.aiMessages.value.none { it.role == "assistant" }) {
                        kotlinx.coroutines.delay(25L)
                    }
                }
                assertTrue(repo.aiMessages.value.any { it.role == "assistant" && it.content.contains("Gemini Stream Chat OK") })

                // 2) runBrowserAiAssist -> non-streaming Gemini Native (with failover to Anthropic if Gemini fails!)
                repo.updateAiHubConfig(
                    hub.copy(
                        activeSlotId = "preset-gemini",
                        slots = listOf(
                            geminiSlot.copy(apiKey = "AIza-fail-to-anthropic"),
                            anthropicSlot
                        )
                    )
                )
                dispatcher.runBrowserAiAssist(WebPageSnapshot(url = "http://192.168.1.1/wan", title = "WAN"), "Apply")
                withTimeout(5_000L) { browserDone.await() }
                assertTrue(
                    "Browser AI assist must use Hub failover Gemini->Anthropic: ${dispatcher.browserAiReply.value}",
                    dispatcher.browserAiReply.value.contains("Anthropic Failover OK")
                )
                assertTrue(dispatcher.browserWebActions.value.any { it.selectorOrTarget == "#apply" })
                // Regression check: cross-slot failover MUST NOT overwrite primary Gemini slot model/dialect in Keystore!
                val geminiAfterFailover = repo.aiHubConfig.value.slots.first { it.id == "preset-gemini" }
                assertEquals("models/gemini-2.5-flash", geminiAfterFailover.model)
                assertEquals(AiDialect.GEMINI_NATIVE, geminiAfterFailover.dialect)
                assertEquals("$baseUrl/gem/v1beta", geminiAfterFailover.baseUrl)

                // Regression check: updateAiConfig with unconfigured activeSlotId must target effectiveActiveSlot (Gemini) & preserve dialect
                repo.updateAiHubConfig(hub)
                assertTrue(repo.updateAiConfig(repo.aiConfig.value.copy(selectedModel = "gemini-2.5-pro")))
                val hubAfterLegacyUpdate = repo.aiHubConfig.value
                val nobiAfter = hubAfterLegacyUpdate.slots.first { it.id == "preset-nobihome" }
                val gemAfter = hubAfterLegacyUpdate.slots.first { it.id == "preset-gemini" }
                assertEquals("", nobiAfter.apiKey)
                assertEquals("", nobiAfter.model)
                assertEquals("gemini-2.5-pro", gemAfter.model)
                assertEquals(AiDialect.GEMINI_NATIVE, gemAfter.dialect)

                // 3) runAiAutopilotRequest -> Gemini Native (FAST depth over Hub)
                repo.updateAiAdvancedSettings(repo.aiAdvancedSettings.value.copy(reasoningDepth = AiReasoningDepth.FAST))
                repo.updateAiHubConfig(
                    hub.copy(
                        activeSlotId = "preset-gemini",
                        slots = listOf(geminiSlot, anthropicSlot)
                    )
                )
                dispatcher.runAiAutopilotRequest("Check whole home network")
                withTimeout(8_000L) {
                    while (networkSweep.fullSweepBusy.value || dispatcher.aiBusy.value || repo.lastFinalUserReport.value == null) {
                        kotlinx.coroutines.delay(25L)
                    }
                }
                assertTrue(
                    "Autopilot must succeed via Gemini Hub: ${repo.lastFinalUserReport.value?.headline}",
                    repo.lastFinalUserReport.value!!.headline.contains("Gemini Hub All Paths OK")
                )

                // 4) runFull360SweepAndAiObserve -> Gemini Native
                repo.updateAiExecutiveVerdict(AiExecutiveVerdict())
                dispatcher.runFull360SweepAndAiObserve(triggerAi = true)
                withTimeout(8_000L) {
                    while (networkSweep.fullSweepBusy.value || dispatcher.aiBusy.value || repo.aiExecutiveVerdict.value?.headline.orEmpty().isBlank()) {
                        kotlinx.coroutines.delay(25L)
                    }
                }
                assertTrue(
                    "360° AI Observe must succeed via Gemini Hub: ${repo.aiExecutiveVerdict.value?.headline}",
                    repo.aiExecutiveVerdict.value!!.headline.contains("Gemini Hub All Paths OK")
                )

                // 5) BackgroundWatchdogService AI path -> analyzeSnapshot(hubConfig = repo.resolveEffectiveAiHubConfig())
                val wdRes = AiNetworkAnalyzer.analyzeSnapshot(
                    hubConfig = repo.resolveEffectiveAiHubConfig(),
                    mode = AiAnalysisMode.SOC_DIAGNOSIS,
                    snapshotText = "LAN=192.168.1.0/24",
                    history = emptyList(),
                    customQuestion = AiAutoSentinelEngine.buildAutonomousObserverPrompt("Watchdog check")
                )
                assertTrue("Watchdog analyzeSnapshot(hubConfig) must succeed: ${wdRes.error}", wdRes.success)
                assertTrue(wdRes.content.contains("Gemini Hub All Paths OK"))
            }
        } finally {
            AiNetworkAnalyzer.resetSlotCircuitBreaker()
            scope.cancel()
        }
    }

    @Test
    fun vpsSyncClearsEtagOnUrlChangeFallsBackToLegacyPolicyAllowRulesAndUnifiesWatchdog() = withTestRepo { repo, _ ->
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val srv2SeenEtags = Collections.synchronizedList(mutableListOf<String>())
            withLocalHttpsServer(
                handler = { req ->
                    when (req.pathWithQuery.substringBefore('?')) {
                        "/s1/api/v1/sentinel/sync-bundle" -> HttpResp(
                            status = 200,
                            headers = mapOf("ETag" to "etag-srv1-rev5"),
                            body = """
                                {
                                  "revision": 5,
                                  "etag": "etag-srv1-rev5",
                                  "policies": [
                                    {"id":"p-allow-1","type":"ALLOW_DOMAIN","value":"corp.safe.example","reason":"Trusted","enabled":true}
                                  ],
                                  "fleetIocs": []
                                }
                            """.trimIndent()
                        )
                        "/s2/api/v1/sentinel/sync-bundle" -> {
                            req.headers["if-none-match"]?.let { srv2SeenEtags += it }
                            HttpResp(404, """{"detail":"legacy server"}""")
                        }
                        "/s2/api/v1/sentinel/policy" -> HttpResp(
                            status = 200,
                            body = """
                                {
                                  "rules": [
                                    {"type":"ALLOW_DOMAIN","value":"partner.allow.example","reason":"Allow partner"},
                                    {"type":"ALLOW_IP","value":"198.51.100.2","reason":"Allow VPN peer"},
                                    {"type":"BLOCK_PORT","value":"23","reason":"Drop Telnet"}
                                  ]
                                }
                            """.trimIndent()
                        )
                        "/s3/api/v1/sentinel/sync-bundle" -> HttpResp(
                            status = 200,
                            headers = mapOf("ETag" to "etag-srv3-rev9"),
                            body = """
                                {
                                  "revision": 9,
                                  "etag": "etag-srv3-rev9",
                                  "policies": [
                                    {"id":"p-s3-1","type":"ALLOW_DOMAIN","value":"allow.s3.example","reason":"Allow S3","enabled":true}
                                  ],
                                  "fleetIocs": [
                                    {"id":"ioc-already","type":"BLOCK_DOMAIN","value":"existing-blocked.example","siteCount":2,"sites":["HN","HCM"],"severity":"HIGH"},
                                    {"id":"ioc-new","type":"BLOCK_DOMAIN","value":"unblocked-ioc.example","siteCount":3,"sites":["HN","HCM","DN"],"severity":"CRITICAL"}
                                  ],
                                  "updateMeta": {
                                    "versionCode": 999,
                                    "versionName": "3.2.0",
                                    "apkUrl": "https://127.0.0.1:8443/ota.apk",
                                    "sha256": "${"a".repeat(64)}",
                                    "apkAvailable": true
                                  }
                                }
                            """.trimIndent()
                        )
                        else -> HttpResp(404, "{}")
                    }
                }
            ) { baseUrl ->
                val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
                val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)

                // 1) Sync with Server 1 -> acquires ETag + rev 5
                assertTrue(fleetSync.saveVpsSettings("$baseUrl/s1", "tok-valid-1234567890", "Agent1", true))
                val r1 = fleetSync.pullSyncBundleInternal(repo.currentProfileEpoch())
                assertTrue(r1.ok)
                assertEquals("etag-srv1-rev5", fleetSync.lastSyncEtag.value)
                assertEquals(5L, repo.currentVpsSyncRevision())

                // 2) Changing baseUrl clears _lastSyncEtag AND cached revision!
                assertTrue(fleetSync.saveVpsSettings("$baseUrl/s2", "tok-valid-1234567890", "Agent1", true))
                assertEquals("Changing VPS baseUrl MUST clear cached ETag", "", fleetSync.lastSyncEtag.value)
                assertEquals("Changing VPS baseUrl MUST reset sync revision to 0", 0L, repo.currentVpsSyncRevision())

                // Server 2 returns 404 for /sync-bundle -> graceful fallback to /policy supporting ALLOW_DOMAIN + ALLOW_IP
                val r2 = fleetSync.pullSyncBundleInternal(repo.currentProfileEpoch())
                assertTrue("404 /sync-bundle must fall back gracefully to legacy /policy: ${r2.message}", r2.ok)
                assertTrue("Old ETag MUST NOT be sent to new VPS server", srv2SeenEtags.isEmpty())
                assertTrue(repo.rules.value.any { it.origin == "VPS" && it.type == RuleType.ALLOW_DOMAIN && it.value == "partner.allow.example" })
                assertTrue(repo.rules.value.any { it.origin == "VPS" && it.type == RuleType.ALLOW_IP && it.value == "198.51.100.2" })
                assertTrue(repo.rules.value.any { it.origin == "VPS" && it.type == RuleType.BLOCK_PORT && it.value == "23" })

                // 3) Unified BackgroundWatchdogService.pullVpsSyncBundleForWatchdog matches FleetSyncOtaController behavior
                assertTrue(repo.addFirewallRule(RuleType.BLOCK_DOMAIN, "existing-blocked.example", "Local manual block"))
                repo.setAutoBlockFleetIocs(false)
                var observedOta: OtaUpdateInfo? = null
                val nextEtag = BackgroundWatchdogService.pullVpsSyncBundleForWatchdog(
                    repo = repo,
                    vpsCfg = VpsSyncConfig(baseUrl = "$baseUrl/s3", apiToken = "tok-valid-1234567890"),
                    currentEtag = "",
                    expectedEpoch = repo.currentProfileEpoch(),
                    onOtaUpdate = { observedOta = it }
                )
                assertEquals("etag-srv3-rev9", nextEtag)
                val alreadyIoc = repo.fleetIocs.value.first { it.id == "ioc-already" }
                val newIoc = repo.fleetIocs.value.first { it.id == "ioc-new" }
                assertTrue("Watchdog must mark IOC already blocked locally as blockedLocally=true", alreadyIoc.blockedLocally)
                assertFalse("Watchdog must mark unblocked advisory IOC as blockedLocally=false", newIoc.blockedLocally)
                assertNotNull("Watchdog must surface updateMeta OTA info consistently", observedOta)
                assertEquals(999, observedOta!!.versionCode)

                // When autoBlockFleetIocs == true, Watchdog stamps remotePolicyId = "ioc-${ioc.id}"
                repo.setAutoBlockFleetIocs(true)
                BackgroundWatchdogService.pullVpsSyncBundleForWatchdog(
                    repo = repo,
                    vpsCfg = VpsSyncConfig(baseUrl = "$baseUrl/s3", apiToken = "tok-valid-1234567890"),
                    currentEtag = "",
                    expectedEpoch = repo.currentProfileEpoch()
                )
                val autoRule = repo.rules.value.firstOrNull { it.origin == "VPS_IOC" && it.value == "unblocked-ioc.example" }
                assertNotNull("Watchdog autoBlockFleetIocs must create VPS_IOC rule", autoRule)
                assertEquals("Watchdog auto-blocked IOC must stamp remotePolicyId", "ioc-ioc-new", autoRule!!.remotePolicyId)
            }
        } finally {
            scope.cancel()
        }
    }

    // ==================== 9. TASK 5: IT PRO AUTONOMY VISIBILITY & KEYLESS OBSERVER ====================

    @Test
    fun itProAutonomyControlsSupportKeylessObserverAndProposalLifecycle() = withTestRepo { repo, _ ->
        // 1. Verify ItProAutonomyStatusFormatter across all 4 states + proposalSummaryBadge
        assertEquals(
            "AI Tự trị: Đang tắt",
            ItProAutonomyStatusFormatter.engineModeLabel(
                runtime = AiAutonomyRuntimeStatus(active = true, engineMode = "CLOUD_HUB"),
                aiConfigured = true,
                observerEnabled = false
            )
        )
        assertEquals(
            "Tự trị Offline (không cần API Key)",
            ItProAutonomyStatusFormatter.engineModeLabel(
                runtime = AiAutonomyRuntimeStatus(active = true, engineMode = "OFFLINE_BRAIN"),
                aiConfigured = false,
                observerEnabled = true
            )
        )
        assertEquals(
            "AI Tự trị 24/7 (Cloud Hub + Offline)",
            ItProAutonomyStatusFormatter.engineModeLabel(
                runtime = AiAutonomyRuntimeStatus(active = true, engineMode = "CLOUD_HUB"),
                aiConfigured = true,
                observerEnabled = true
            )
        )
        assertEquals(
            "AI Tự trị 24/7 (Sẵn sàng Cloud + Offline)",
            ItProAutonomyStatusFormatter.engineModeLabel(
                runtime = AiAutonomyRuntimeStatus(active = true, engineMode = "OFFLINE_BRAIN"),
                aiConfigured = true,
                observerEnabled = true
            )
        )
        assertEquals("Ổn định • 4 tự xử lý/24h", ItProAutonomyStatusFormatter.proposalSummaryBadge(0, 4))
        assertEquals("3 đề xuất • 2 tự xử lý/24h", ItProAutonomyStatusFormatter.proposalSummaryBadge(3, 2))

        // 2. Keyless AI Auto-Observer toggle + autonomous cycle -> proposals & auto-actions -> approve/secondary/dismiss/undo
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            assertFalse("Precondition: no API key configured", repo.isAiConfigured())
            repo.updateLocalNetwork(
                LocalNetworkSnapshot(
                    isConnected = true,
                    localIp = "192.168.1.10",
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    gatewayMac = "AA:BB:CC:00:00:01",
                    wifiSsid = "IT_PRO_SOC_WIFI",
                    transportType = "WI-FI"
                )
            )
            repo.upsertDevices(
                listOf(
                    NetworkDevice(
                        ip = "192.168.1.1",
                        mac = "AA:BB:CC:00:00:01",
                        hostname = "gw-router",
                        vendor = "MikroTik",
                        category = DeviceCategory.ROUTER,
                        isGateway = true,
                        isOnline = true,
                        isTrusted = true
                    )
                )
            )
            // Upsert after baseline exists so 192.168.1.77 is genuinely untrusted
            repo.upsertDevices(
                listOf(
                    NetworkDevice(
                        ip = "192.168.1.77",
                        mac = "DE:AD:BE:EF:00:77",
                        hostname = "stranger-cam",
                        vendor = "Unknown",
                        category = DeviceCategory.CAMERA_NVR,
                        isOnline = true,
                        isTrusted = false,
                        riskLevel = RiskLevel.HIGH
                    )
                )
            )
            assertFalse(
                "Precondition: stranger-cam must be untrusted before autonomous cycle",
                repo.devices.value.first { it.ip == "192.168.1.77" }.isTrusted
            )
            repo.addAlert(
                severity = AlertSeverity.HIGH,
                category = AlertCategory.EXFILTRATION_DLP,
                title = "Phát hiện kết nối C2 độc hại",
                detail = "Outbound tới máy chủ mã độc 198.51.100.77",
                sourceIp = "192.168.1.77",
                targetIp = "198.51.100.77"
            )
            repo.updateDlpStats(
                listOf(
                    DlpDestinationStat(
                        destination = "198.51.100.77",
                        ip = "198.51.100.77",
                        bytesOut = 25_000_000L,
                        bytesIn = 128_000L,
                        packetCount = 1200L,
                        flaggedExfil = true,
                        lastSeenMs = System.currentTimeMillis()
                    )
                )
            )

            val profileCoord = ProfileLifecycleCoordinator(repo = repo, scope = scope)
            val networkSweep = NetworkSweepOrchestrator(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSnapshotProvider = { repo.localNetwork.value },
                discoverLan = { _, _ -> emptyList() },
                scanWifi = { WifiScanSnapshot() },
                kernelProbe = { PrivilegedKernelReport() },
                upnpAuditor = { UpnpIgdAuditReport(gatewayIp = it) },
                gatewayHostAuditor = { GatewayHardwareSignature(gatewayIp = it) },
                hostPortScanner = { _, _ -> emptyList() },
                snmpHarvester = { ActiveServiceExploitAuditor.SnmpHarvestResult(hostIp = it) },
                upstreamModemProber = { _, _ -> emptyList() }
            )
            val routerOps = RouterOpsController(repo = repo, scope = scope)
            val toolbox = ToolboxDiagnosticsController(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val fleetSync = FleetSyncOtaController(repo = repo, scope = scope, profileCoordinator = profileCoord)
            val dispatcher = AiCommandOsDispatcher(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSweep = networkSweep,
                routerOps = routerOps,
                toolbox = toolbox,
                fleetSync = fleetSync
            )
            val fakeNowMs = java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis())
            val autonomy = AutonomyCoordinator(
                repo = repo,
                scope = scope,
                profileCoordinator = profileCoord,
                networkSweep = networkSweep,
                routerOps = routerOps,
                toolbox = toolbox,
                fleetSync = fleetSync,
                verifyDnsHealthy = { true },
                nowMsProvider = { fakeNowMs.get() }
            )
            dispatcher.onStartWatchdogIfDesired = { autonomy.startWatchdogIfDesiredAndEnabled() }
            dispatcher.onTriggerStartupCycle = {
                autonomy.scheduleAutonomousCycle(AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP, forceRun = false)
            }

            // Start OFF, then toggle ON without any API key
            dispatcher.toggleAiAutoObserver(false)
            assertFalse(repo.aiAutoObserver.value.enabled)
            assertEquals("PAUSED", repo.autonomyRuntimeStatus.value.engineMode)
            assertEquals(
                "AI Tự trị: Đang tắt",
                ItProAutonomyStatusFormatter.engineModeLabel(
                    repo.autonomyRuntimeStatus.value,
                    aiConfigured = repo.isAiConfigured(),
                    observerEnabled = repo.aiAutoObserver.value.enabled
                )
            )

            dispatcher.toggleAiAutoObserver(true)
            assertTrue("toggleAiAutoObserver(true) must succeed with blank API key", repo.aiAutoObserver.value.enabled)
            assertTrue(repo.aiAutoObserver.value.userCustomizedAutonomy)

            // Wait for the keyless startup cycle triggered by toggleAiAutoObserver(true) to finish cleanly
            withTimeout(5_000L) {
                while ((repo.activeProfile()?.lastAutonomousCycleMs ?: 0L) == 0L ||
                    repo.autonomyRuntimeStatus.value.runningCycle
                ) {
                    delay(20L)
                }
            }

            // Also verify manual "Chạy chu kỳ AI" (runAutonomousCycleNow) completes cleanly after startup cycle
            val manualCycleTs = fakeNowMs.addAndGet(1_000L)
            autonomy.runAutonomousCycleNow()
            withTimeout(5_000L) {
                while (repo.autonomyRuntimeStatus.value.lastCycleAtMs < manualCycleTs ||
                    repo.autonomyRuntimeStatus.value.runningCycle
                ) {
                    delay(20L)
                }
            }

            val runtimeAfterCycle = repo.autonomyRuntimeStatus.value
            assertEquals("OFFLINE_BRAIN", runtimeAfterCycle.engineMode)
            assertEquals(
                "Tự trị Offline (không cần API Key)",
                ItProAutonomyStatusFormatter.engineModeLabel(
                    runtimeAfterCycle,
                    aiConfigured = repo.isAiConfigured(),
                    observerEnabled = repo.aiAutoObserver.value.enabled
                )
            )
            assertTrue("Expected pending proposals after cycle", repo.aiProposals.value.isNotEmpty())
            assertTrue("Expected auto actions after cycle", repo.aiAutoActions.value.isNotEmpty())
            assertEquals(
                "${repo.aiProposals.value.size} đề xuất • ${runtimeAfterCycle.autoFixedCount24h} tự xử lý/24h",
                ItProAutonomyStatusFormatter.proposalSummaryBadge(
                    repo.aiProposals.value.size,
                    runtimeAfterCycle.autoFixedCount24h
                )
            )

            // Test secondary action on QUARANTINE_STRANGER ("Là máy nhà mình")
            val strangerProposal = repo.aiProposals.value.firstOrNull {
                it.kind == AiProposalKind.QUARANTINE_STRANGER && it.targetDeviceIp == "192.168.1.77"
            }
            assertNotNull("Expected QUARANTINE_STRANGER proposal for 192.168.1.77", strangerProposal)
            autonomy.secondaryActionRepairProposal(strangerProposal!!)
            assertTrue(
                "Secondary action must trust stranger device",
                repo.devices.value.first { it.ip == "192.168.1.77" }.isTrusted
            )
            assertFalse(
                "Resolved proposal must leave pending queue",
                repo.aiProposals.value.any { it.id == strangerProposal.id }
            )

            // Test approveRepairProposal on ENABLE_VPN_SHIELD + dismissRepairProposal on OPEN_MODEM_BROWSER
            val vpnProposal = repo.aiProposals.value.firstOrNull { it.kind == AiProposalKind.ENABLE_VPN_SHIELD }
            assertNotNull("Expected ENABLE_VPN_SHIELD proposal when VPN is off", vpnProposal)
            var requestedVpnMode: VpnInspectionMode? = null
            autonomy.approveRepairProposal(
                proposal = vpnProposal!!,
                onRequestVpn = { requestedVpnMode = it }
            )
            assertNotNull("Approving ENABLE_VPN_SHIELD must invoke onRequestVpn callback", requestedVpnMode)
            assertTrue(
                "Wave 5 keeps ENABLE_VPN_SHIELD PENDING until VPN is confirmed running",
                repo.aiProposals.value.any { it.id == vpnProposal.id && it.status == AiProposalStatus.PENDING }
            )
            repo.setVpnMode(requestedVpnMode!!)
            repo.setVpnRunning(true)
            assertFalse(
                "Approved VPN proposal must be removed from pending queue once VPN is confirmed running",
                repo.aiProposals.value.any { it.id == vpnProposal.id }
            )

            // Verify fail-closed biometric confirmation helper for high-impact / biometric proposals
            val highImpactProposal = AiRepairProposal(
                id = "prop-hi-1",
                dedupKey = "TEST:HI",
                profileId = repo.activeProfileId.value,
                kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                severity = AlertSeverity.CRITICAL,
                titleVi = "Cô lập thiết bị trên Router",
                reasonVi = "Yêu cầu xác nhận",
                actionLabelVi = "Xác nhận chạy",
                requiresBiometric = true,
                isHighImpact = true
            )
            assertTrue(ItProAutonomyStatusFormatter.requiresBiometricConfirmation(highImpactProposal, bioLock = true))
            assertTrue(
                ItProAutonomyStatusFormatter.requiresBiometricConfirmation(
                    highImpactProposal.copy(requiresBiometric = false, isHighImpact = true),
                    bioLock = true
                )
            )
            assertTrue(
                ItProAutonomyStatusFormatter.requiresBiometricConfirmation(
                    highImpactProposal.copy(requiresBiometric = true, isHighImpact = false),
                    bioLock = true
                )
            )
            assertFalse(ItProAutonomyStatusFormatter.requiresBiometricConfirmation(highImpactProposal, bioLock = false))
            assertFalse(ItProAutonomyStatusFormatter.requiresBiometricConfirmation(vpnProposal, bioLock = true))

            // Upsert two modem/rule proposals: verify approve (OPEN_MODEM_BROWSER) & dismiss lifecycle
            val ep = repo.currentProfileEpoch()
            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "",
                        dedupKey = "TEST:MODEM_BROWSER",
                        profileId = repo.activeProfileId.value,
                        kind = AiProposalKind.OPEN_MODEM_BROWSER,
                        severity = AlertSeverity.WARNING,
                        titleVi = "Mở trang quản trị Modem",
                        reasonVi = "Kiểm tra mật khẩu Wi-Fi",
                        actionLabelVi = "Mở trình duyệt",
                        targetUrl = "http://192.168.1.1"
                    ),
                    expectedEpoch = ep
                )
            )
            val modemProposal = repo.aiProposals.value.first { it.dedupKey == "TEST:MODEM_BROWSER" }
            var openedModemUrl = ""
            autonomy.approveRepairProposal(
                proposal = modemProposal,
                onOpenModemBrowser = { openedModemUrl = it }
            )
            assertEquals("http://192.168.1.1", openedModemUrl)
            assertFalse(repo.aiProposals.value.any { it.id == modemProposal.id })

            assertTrue(
                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "",
                        dedupKey = "TEST:DISMISS_RULE",
                        profileId = repo.activeProfileId.value,
                        kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                        severity = AlertSeverity.INFO,
                        titleVi = "Đề xuất chặn domain thử nghiệm",
                        reasonVi = "Kiểm tra bỏ qua đề xuất",
                        actionLabelVi = "Chặn",
                        suggestedRule = AiSuggestedRule(RuleType.BLOCK_DOMAIN, "ads.example.net", "Test")
                    ),
                    expectedEpoch = ep
                )
            )
            val dismissTarget = repo.aiProposals.value.first { it.dedupKey == "TEST:DISMISS_RULE" }
            assertTrue(autonomy.dismissRepairProposal(dismissTarget.id))
            assertFalse(repo.aiProposals.value.any { it.id == dismissTarget.id })

            // Test undoAutoAction on a supported 5-token autonomous action (e.g. PACK_ENABLE or APP_FIREWALL_RULE_ID)
            assertFalse(
                "Unsupported APP_CMD token must not surface Undo button",
                ItProAutonomyStatusFormatter.isUndoableAction(
                    AiAutoActionRecord(
                        id = "x",
                        profileId = repo.activeProfileId.value,
                        titleVi = "Dummy",
                        undoToken = "APP_CMD:PLAYBOOK_MANAGE"
                    )
                )
            )
            val undoableAction = repo.aiAutoActions.value.firstOrNull {
                ItProAutonomyStatusFormatter.isUndoableAction(it)
            }
            assertNotNull("Expected at least one undoable auto action", undoableAction)
            assertTrue("undoAutoAction must succeed", autonomy.undoAutoAction(undoableAction!!.id))
            val undoneRecord = repo.aiAutoActions.value.first { it.id == undoableAction.id }
            assertTrue("Undone action must be marked undone=true", undoneRecord.undone)
            assertFalse("Undone action must no longer report undoable", ItProAutonomyStatusFormatter.isUndoableAction(undoneRecord))
        } finally {
            scope.cancel()
        }
    }
}
