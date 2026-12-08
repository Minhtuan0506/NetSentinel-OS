package com.lanwan.sentinel.ui

import com.lanwan.sentinel.data.CredentialVault
import com.lanwan.sentinel.data.FastPrefsSnapshot
import com.lanwan.sentinel.data.SentinelFastPrefs
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.VaultKeyProvider
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor
import com.lanwan.sentinel.engine.soc.BehavioralBaselineEngine
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.coordinators.AiCommandOsDispatcher
import com.lanwan.sentinel.ui.coordinators.FleetSyncOtaController
import com.lanwan.sentinel.ui.coordinators.NetworkSweepOrchestrator
import com.lanwan.sentinel.ui.coordinators.ProfileLifecycleCoordinator
import com.lanwan.sentinel.ui.coordinators.RouterOpsController
import com.lanwan.sentinel.ui.coordinators.ToolboxDiagnosticsController
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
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
                sshExecutor = { host, port, _, _, cmd ->
                    capturedSshCalls += Triple(host, port, cmd)
                    Result.success("Reset scheduled")
                },
                binaryCommandExecutor = { host, port, _, _, _, words, _, _ ->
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
                sshExecutor = { _, _, _, _, _ -> Result.success(cfgExports.removeFirstOrNull().orEmpty()) },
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
}
