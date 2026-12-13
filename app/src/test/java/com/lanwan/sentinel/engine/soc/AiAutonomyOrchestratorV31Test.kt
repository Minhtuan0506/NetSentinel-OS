package com.lanwan.sentinel.engine.soc

import com.lanwan.sentinel.data.CredentialVault
import com.lanwan.sentinel.data.FastPrefsSnapshot
import com.lanwan.sentinel.data.InMemorySentinelStateStore
import com.lanwan.sentinel.data.InMemoryTofuPinStore
import com.lanwan.sentinel.data.SentinelFastPrefs
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.VaultKeyProvider
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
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
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.TrustManagerFactory

class AiAutonomyOrchestratorV31Test {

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

    private class InMemoryFastPrefs(
        private var current: FastPrefsSnapshot = FastPrefsSnapshot()
    ) : SentinelFastPrefs {
        @Synchronized override fun hasSavedValues(): Boolean = true
        @Synchronized override fun read(): FastPrefsSnapshot = current
        @Synchronized override fun write(snapshot: FastPrefsSnapshot) { current = snapshot }
    }

    private data class RecordedHttpReq(
        val method: String,
        val path: String,
        val body: String,
        val headers: Map<String, String>
    )

    private data class HttpStubResp(
        val status: Int = 200,
        val contentType: String = "application/json",
        val body: String = "{}"
    )

    companion object {
        private val testSslContext: SSLContext by lazy {
            val keystoreFile = File.createTempFile("netsentinel-v31-task2-tls-", ".p12").apply {
                delete()
                deleteOnExit()
            }
            val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")
            val keytoolBin = File(
                System.getProperty("java.home"),
                "bin/keytool" + if (isWindows) ".exe" else ""
            ).absolutePath
            val password = "changeit"
            val proc = ProcessBuilder(
                keytoolBin,
                "-genkeypair",
                "-alias", "localhost",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", keystoreFile.absolutePath,
                "-storepass", password,
                "-keypass", password,
                "-dname", "CN=127.0.0.1",
                "-ext", "SAN=ip:127.0.0.1,dns:localhost",
                "-validity", "1"
            ).redirectErrorStream(true).start()
            val output = proc.inputStream.bufferedReader().readText()
            val exit = proc.waitFor()
            check(exit == 0) { "keytool failed ($exit): $output" }

            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(keystoreFile).use { ks.load(it, password.toCharArray()) }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(ks, password.toCharArray())
            }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(ks)
            }
            SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, tmf.trustManagers, null)
            }
        }
    }

    private inline fun withTestRepo(block: (SentinelRepository) -> Unit) {
        val stateDir = Files.createTempDirectory("ns_v31_orch_state_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v31_orch_vault_").toFile()
        try {
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = InMemorySentinelStateStore(),
                fastPrefs = InMemoryFastPrefs()
            ).also { it.awaitHydratedSync() }
            block(repo)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    private inline fun withLocalTlsServer(
        crossinline handler: (RecordedHttpReq) -> HttpStubResp,
        block: (port: Int, requests: List<RecordedHttpReq>) -> Unit
    ) {
        val requests = Collections.synchronizedList(mutableListOf<RecordedHttpReq>())
        val executor = Executors.newCachedThreadPool()
        val server = testSslContext.serverSocketFactory.createServerSocket(
            0,
            32,
            InetAddress.getByName("127.0.0.1")
        ) as SSLServerSocket
        val running = AtomicBoolean(true)
        val prevFactory = HttpsURLConnection.getDefaultSSLSocketFactory()
        val prevVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        HttpsURLConnection.setDefaultSSLSocketFactory(testSslContext.socketFactory)
        HttpsURLConnection.setDefaultHostnameVerifier(HostnameVerifier { host, _ ->
            host == "127.0.0.1" || host == "localhost"
        })

        val acceptThread = Thread {
            while (running.get()) {
                val sock = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                executor.execute {
                    sock.use { client ->
                        try {
                            client.soTimeout = 5_000
                            val inp = BufferedInputStream(client.inputStream)
                            val hdrBuf = ByteArrayOutputStream()
                            var state = 0
                            while (true) {
                                val b = inp.read()
                                if (b == -1) return@execute
                                hdrBuf.write(b)
                                state = when (state) {
                                    0 -> if (b == '\r'.code) 1 else 0
                                    1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                                    2 -> if (b == '\r'.code) 3 else 0
                                    3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                                    else -> 0
                                }
                                if (state == 4) break
                            }
                            val rawHeaders = hdrBuf.toString("ISO-8859-1")
                            val lines = rawHeaders.split("\r\n").filter { it.isNotEmpty() }
                            val startParts = lines.firstOrNull()?.split(" ").orEmpty()
                            val method = startParts.getOrNull(0).orEmpty().uppercase()
                            val path = startParts.getOrNull(1).orEmpty().substringBefore('?')
                            val headers = LinkedHashMap<String, String>()
                            for (i in 1 until lines.size) {
                                val idx = lines[i].indexOf(':')
                                if (idx > 0) {
                                    headers[lines[i].substring(0, idx).trim().lowercase()] =
                                        lines[i].substring(idx + 1).trim()
                                }
                            }
                            val contentLen = headers["content-length"]?.toIntOrNull() ?: 0
                            val body = if (contentLen > 0) {
                                val buf = ByteArray(contentLen)
                                var off = 0
                                while (off < contentLen) {
                                    val r = inp.read(buf, off, contentLen - off)
                                    if (r <= 0) break
                                    off += r
                                }
                                String(buf, 0, off, Charsets.UTF_8)
                            } else ""

                            val req = RecordedHttpReq(method, path, body, headers)
                            requests += req
                            val resp = handler(req)
                            val respBytes = resp.body.toByteArray(Charsets.UTF_8)
                            val reason = when (resp.status) {
                                200 -> "OK"
                                201 -> "Created"
                                404 -> "Not Found"
                                503 -> "Service Unavailable"
                                else -> "Status"
                            }
                            val head = "HTTP/1.1 ${resp.status} $reason\r\n" +
                                "Content-Type: ${resp.contentType}; charset=utf-8\r\n" +
                                "Content-Length: ${respBytes.size}\r\n" +
                                "Connection: close\r\n\r\n"
                            val out = client.outputStream
                            out.write(head.toByteArray(Charsets.ISO_8859_1))
                            out.write(respBytes)
                            out.flush()
                        } catch (_: Exception) {
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            block(server.localPort, requests)
        } finally {
            running.set(false)
            runCatching { server.close() }
            executor.shutdownNow()
            acceptThread.join(1_000)
            HttpsURLConnection.setDefaultSSLSocketFactory(prevFactory)
            HttpsURLConnection.setDefaultHostnameVerifier(prevVerifier)
        }
    }

    private fun openAiChatResponse(contentText: String, model: String = "gpt-4o-mini"): String =
        buildJsonObject {
            put("id", "chatcmpl-test")
            put("model", model)
            put(
                "choices",
                buildJsonArray {
                    add(
                        buildJsonObject {
                            put("index", 0)
                            put(
                                "message",
                                buildJsonObject {
                                    put("role", "assistant")
                                    put("content", contentText)
                                }
                            )
                            put("finish_reason", "stop")
                        }
                    )
                }
            )
        }.toString()

    @Test
    fun lanStrangersAndCameraIsolationAreInterceptedIntoProposalsNeverAutoBlocked() = runTest {
        withLocalTlsServer(
            handler = { req ->
                when (req.path) {
                    "/ai/v1/chat/completions" -> {
                        val aiText = """
                            [SEVERITY:HIGH]
                            [HEADLINE:Phát hiện tên miền lừa đảo và thiết bị lạ]
                            [ACTION:Đã chặn mối nguy bên ngoài và đề xuất xử lý thiết bị nội bộ]
                            [RULE:BLOCK_DOMAIN|evil-phish.example|Tên miền lừa đảo giả mạo]
                            [RULE:BLOCK_IP|198.51.100.77|Máy chủ C2 tấn công từ Internet]
                            [RULE:BLOCK_IP|192.168.1.44|Thiết bị lạ mới vào mạng LAN]
                            [RULE:BLOCK_IP|192.0.0.0/8|Dải siêu mạng chứa 192.168]
                            [RULE:BLOCK_IP|172.0.0.0/8|Dải siêu mạng chứa 172.16]
                            [RULE:BLOCK_IP|100.0.0.0/8|Dải siêu mạng chứa CGNAT]
                            [RULE:BLOCK_IP|169.0.0.0/8|Dải siêu mạng chứa Link-Local]
                            [RULE:BLOCK_IP|45.0.0.0/8|Dải siêu mạng ngoài quá rộng]
                            [RULE:BLOCK_PORT|80|UPnP WAN->LAN port 80]
                            [ROUTER_CMD:MIKROTIK_ISOLATE_WAN|ADD|192.168.1.50|Cô lập Internet cho Camera|Gỡ rule cô lập]
                        """.trimIndent()
                        HttpStubResp(200, body = openAiChatResponse(aiText))
                    }
                    else -> HttpStubResp(200, body = "{}")
                }
            }
        ) { port, requests ->
            withTestRepo { repo ->
                val localNet = LocalNetworkSnapshot(
                    isConnected = true,
                    localIp = "192.168.1.10",
                    prefixLength = 24,
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    gatewayMac = "AA:BB:CC:00:00:01",
                    wifiSsid = "Home_WiFi",
                    transportType = "WI-FI"
                )
                repo.updateLocalNetwork(localNet)
                val prof = repo.activeProfile()!!
                val epoch = repo.currentProfileEpoch()
                val pinStore = InMemoryTofuPinStore()

                repo.updateWanTelemetry(
                    WanTelemetry(publicIp = "203.0.113.10", isp = "VNPT", dnsIntegrityOk = true),
                    expectedEpoch = epoch
                )
                repo.upsertDevices(
                    listOf(
                        NetworkDevice(
                            ip = "192.168.1.1",
                            mac = "AA:BB:CC:00:00:01",
                            hostname = "MikroTik",
                            category = DeviceCategory.ROUTER,
                            isOnline = true,
                            isTrusted = true,
                            isGateway = true
                        ),
                        NetworkDevice(
                            ip = "192.168.1.50",
                            mac = "00:11:22:33:44:50",
                            hostname = "EzvizCam",
                            category = DeviceCategory.CAMERA_NVR,
                            isOnline = true,
                            isTrusted = true,
                            openPorts = listOf(
                                PortFinding(80, "TCP", "HTTP"),
                                PortFinding(554, "TCP", "RTSP")
                            )
                        )
                    ),
                    expectedEpoch = epoch
                )
                repo.upsertDevices(
                    listOf(
                        NetworkDevice(
                            ip = "192.168.1.44",
                            mac = "DE:AD:BE:EF:00:44",
                            hostname = "StrangerPhone",
                            category = DeviceCategory.MOBILE,
                            isOnline = true,
                            isTrusted = false
                        )
                    ),
                    expectedEpoch = epoch
                )
                assertFalse(repo.devices.value.first { it.ip == "192.168.1.44" }.isTrusted)

                val router = RouterProfile(
                    id = "rtr-mk-1",
                    name = "MikroTik Main",
                    connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
                    urlOrHost = "https://127.0.0.1:$port",
                    port = port,
                    username = "admin",
                    password = "secret",
                    allowSelfSignedLan = true,
                    networkProfileId = prof.id
                )
                assertTrue(repo.saveRouterProfile(router, expectedEpoch = epoch))

                assertTrue(
                    repo.updateAiHubConfig(
                        AiHubConfig(
                            slots = listOf(
                                AiProviderSlot(
                                    id = "cloud-test",
                                    displayName = "Test Cloud",
                                    dialect = AiDialect.OPENAI_COMPAT,
                                    baseUrl = "https://127.0.0.1:$port/ai/v1",
                                    apiKey = "sk-test",
                                    model = "gpt-4o-mini",
                                    enabled = true,
                                    priority = 0
                                )
                            ),
                            activeSlotId = "cloud-test"
                        )
                    )
                )

                // Direct LAN-vs-WAN safety filter verification
                val devicesNow = repo.devices.value
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("192.168.1.44", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("10.0.0.8/32", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("169.254.12.3", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("fd00::12", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("fe80::1", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("StrangerPhone", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("192.0.0.0/8", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("172.0.0.0/8", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("100.0.0.0/8", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("169.0.0.0/8", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("f000::/4", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("fe00::/7", devicesNow, localNet))
                assertTrue(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("::ffff:192.0.0.0/104", devicesNow, localNet))
                assertFalse(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("172.15.0.0/16", devicesNow, localNet))
                assertFalse(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("198.51.100.77", devicesNow, localNet))
                assertFalse(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("45.0.0.0/8", devicesNow, localNet))
                assertFalse(AiAutonomyOrchestrator.isLocalLanOrDeviceTarget("evil-phish.example", devicesNow, localNet))

                val rebuiltCount = AtomicInteger(0)
                val outcome = AiAutonomyOrchestrator.executeCycle(
                    repo = repo,
                    ctx = AiAutonomyOrchestrator.CycleContext(
                        trigger = AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
                        profileId = prof.id,
                        profileEpoch = epoch,
                        sessionId = repo.sessionId,
                        allowCloudLlm = true,
                        allowAct = true
                    ),
                    deps = AiAutonomyOrchestrator.Dependencies(
                        rebuildShieldIndex = { _, _ -> rebuiltCount.incrementAndGet() },
                        pinStore = pinStore
                    )
                )

                assertTrue(outcome.executed)
                assertEquals("CLOUD_HUB", outcome.engineMode)
                assertTrue(rebuiltCount.get() >= 1)

                // External domain & C2 IP ARE auto-blocked with undo tokens
                assertTrue(
                    "External malicious domain must be auto-blocked",
                    repo.rules.value.any { it.type == RuleType.BLOCK_DOMAIN && it.value == "evil-phish.example" && it.enabled }
                )
                assertTrue(
                    "External C2 IP must be auto-blocked",
                    repo.rules.value.any { it.type == RuleType.BLOCK_IP && it.value == "198.51.100.77" && it.enabled }
                )
                assertTrue(
                    "Auto-blocked rules must emit AiAutoActionRecord with APP_FIREWALL_RULE_ID undo token",
                    repo.aiAutoActions.value.any { it.undoToken.startsWith("APP_FIREWALL_RULE_ID:") }
                )

                // LAN stranger & supernet CIDRs MUST NEVER be auto-blocked
                assertFalse(
                    "Untrusted LAN stranger 192.168.1.44 MUST NEVER be auto-blocked",
                    repo.rules.value.any { it.type == RuleType.BLOCK_IP && it.value.startsWith("192.168.1.44") }
                )
                for (blockedSupernet in listOf("192.0.0.0/8", "172.0.0.0/8", "100.0.0.0/8", "169.0.0.0/8", "45.0.0.0/8")) {
                    assertFalse(
                        "Broad/supernet CIDR '$blockedSupernet' MUST NEVER be auto-blocked in Stage 4A",
                        repo.rules.value.any { it.type == RuleType.BLOCK_IP && it.value == blockedSupernet }
                    )
                }
                assertTrue(
                    "External broad CIDR 45.0.0.0/8 should be downgraded to manual confirmation proposal",
                    repo.aiProposals.value.any {
                        it.kind == AiProposalKind.SUGGESTED_FIREWALL_RULE &&
                            it.suggestedRule?.value == "45.0.0.0/8"
                    }
                )
                assertFalse(
                    "LAN-overlapping supernet CIDRs must never appear even as rule proposals",
                    repo.aiProposals.value.any {
                        it.kind == AiProposalKind.SUGGESTED_FIREWALL_RULE &&
                            it.suggestedRule?.value in setOf("192.0.0.0/8", "172.0.0.0/8", "100.0.0.0/8", "169.0.0.0/8")
                    }
                )
                val strangerProp = repo.aiProposals.value.firstOrNull {
                    it.kind == AiProposalKind.QUARANTINE_STRANGER && it.targetDeviceIp == "192.168.1.44"
                }
                assertNotNull("Untrusted LAN stranger MUST produce QUARANTINE_STRANGER proposal", strangerProp)
                assertEquals("Là máy nhà mình", strangerProp!!.secondaryLabelVi)
                assertFalse(strangerProp.isHighImpact)

                // Camera WAN isolation MUST NOT auto-execute on MikroTik REST and MUST become HIGH_RISK_ROUTER_ACTION proposal
                assertTrue(
                    "Camera WAN isolation MUST NOT touch /rest/ip/firewall/filter automatically",
                    requests.none { it.path.startsWith("/rest/ip/firewall") }
                )
                val camProp = repo.aiProposals.value.firstOrNull {
                    it.kind == AiProposalKind.HIGH_RISK_ROUTER_ACTION &&
                        it.routerAction?.target == RouterCommandTarget.MIKROTIK_ISOLATE_WAN
                }
                assertNotNull("Camera WAN isolation MUST produce HIGH_RISK_ROUTER_ACTION proposal", camProp)
                assertTrue(camProp!!.isHighImpact)
                assertEquals("192.168.1.50", camProp.routerAction?.payload)
                assertEquals(repo.sessionId, camProp.sessionId)
                assertEquals(epoch, camProp.profileEpoch)

                // Phone-local BLOCK_PORT 80 MUST NEVER be created
                assertFalse(
                    "Phone-local RuleType.BLOCK_PORT for port 80 must never be created",
                    repo.rules.value.any { it.type == RuleType.BLOCK_PORT && it.value == "80" }
                )

                // Autonomous cycle MUST NEVER overwrite lastFinalUserReport
                assertNull(repo.lastFinalUserReport.value)
            }
        }
    }

    @Test
    fun highImpactAndSshCliAndVpnOffProduceProposalsNeverAutoExecute() = runTest {
        withLocalTlsServer(
            handler = { req ->
                when (req.path) {
                    "/ai/v1/chat/completions" -> {
                        val aiText = """
                            [SEVERITY:CRITICAL]
                            [HEADLINE:Cần xác nhận thao tác rủi ro cao và bật lá chắn VPN]
                            [ACTION:Duyệt các đề xuất quan trọng]
                            [RULE:BLOCK_IP|198.51.100.88|IP tấn công từ ngoài]
                            [ROUTER_CMD:SSH_CLI|EXEC|uci set firewall.@defaults[0].input='REJECT' && uci commit|Siết tường lửa OpenWrt|uci set firewall.@defaults[0].input='ACCEPT']
                            [APP_CMD:ROUTER_REBOOT|REBOOT|gateway|Khởi động lại Router|Chờ 2 phút]
                            [APP_CMD:WIPE_CREDENTIALS|WIPE|all|Xóa sạch mật khẩu Keystore|Nhập lại]
                            [APP_CMD:PROFILE_DELETE|DELETE|prof-1|Xóa hồ sơ mạng|Không hoàn tác]
                            [PROPOSAL:OPEN_MODEM_BROWSER|WARNING|Kiểm tra trang Modem|Modem mở cổng quản trị cũ|Mở Modem|https://192.168.1.1]
                            [PROPOSAL:SUGGESTED_FIREWALL_RULE|HIGH|Chặn port 80|Chặn HTTP cục bộ|Chặn|BLOCK_PORT::80]
                            [PROPOSAL:SUGGESTED_FIREWALL_RULE|HIGH|Chặn Google|Nhầm lõi Google|Chặn|BLOCK_DOMAIN::google.com]
                            [PROPOSAL:SUGGESTED_FIREWALL_RULE|HIGH|Chặn máy LAN 44|Thiết bị nghi lạ trong LAN|Chặn|BLOCK_IP::192.168.1.44]
                            [PROPOSAL:SUGGESTED_FIREWALL_RULE|HIGH|Chặn IP C2 ngoài|C2 ngoài Internet|Chặn|BLOCK_IP::203.0.113.50]
                        """.trimIndent()
                        HttpStubResp(200, body = openAiChatResponse(aiText))
                    }
                    else -> HttpStubResp(200, body = "{}")
                }
            }
        ) { port, _ ->
            withTestRepo { repo ->
                val localNet = LocalNetworkSnapshot(
                    isConnected = true,
                    localIp = "192.168.1.10",
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    gatewayMac = "AA:BB:CC:00:00:02",
                    wifiSsid = "Office_WiFi",
                    transportType = "WI-FI"
                )
                repo.updateLocalNetwork(localNet)
                val prof = repo.activeProfile()!!
                val epoch = repo.currentProfileEpoch()
                repo.setVpnRunning(false)
                repo.setBiometricLock(true)

                // Match an SSH router so SSH_CLI becomes HIGH_RISK_ROUTER_ACTION instead of unmatched browser guidance
                assertTrue(
                    repo.saveRouterProfile(
                        RouterProfile(
                            id = "rtr-ssh-openwrt",
                            name = "OpenWrt Edge",
                            connectorType = RouterConnectorType.OPENWRT_SSH,
                            urlOrHost = "192.168.1.1",
                            port = 22,
                            username = "root",
                            password = "pw",
                            networkProfileId = prof.id
                        ),
                        expectedEpoch = epoch
                    )
                )

                assertTrue(
                    repo.updateAiHubConfig(
                        AiHubConfig(
                            slots = listOf(
                                AiProviderSlot(
                                    id = "cloud-2",
                                    displayName = "Test Cloud 2",
                                    dialect = AiDialect.OPENAI_COMPAT,
                                    baseUrl = "https://127.0.0.1:$port/ai/v1",
                                    apiKey = "sk-test-2",
                                    model = "gpt-4o-mini",
                                    enabled = true
                                )
                            ),
                            activeSlotId = "cloud-2"
                        )
                    )
                )

                // Direct allowlist & prompt/offline gate checks
                assertTrue(
                    AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                        AiAppCommand(target = AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK, action = "PROBE", payload = "probe", description = "Fallback")
                    )
                )
                assertTrue(
                    AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                        AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "ADD", payload = "BLOCK_IP::198.51.100.55", description = "External")
                    )
                )
                assertFalse(
                    AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                        AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "ADD", payload = "BLOCK_IP::192.168.1.55", description = "LAN peer")
                    )
                )
                for (broadPayload in listOf("BLOCK_IP::192.0.0.0/8", "BLOCK_IP::172.0.0.0/8", "BLOCK_IP::100.0.0.0/8", "BLOCK_IP::169.0.0.0/8", "BLOCK_IP::45.0.0.0/8")) {
                    assertFalse(
                        "AutonomyAct must reject broad/supernet CIDR $broadPayload",
                        AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                            AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "ADD", payload = broadPayload, description = "Supernet")
                        )
                    )
                }
                assertFalse(
                    AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                        AiAppCommand(target = AiAppCommandTarget.ROUTER_REBOOT, action = "REBOOT", payload = "gw", description = "Reboot")
                    )
                )
                assertFalse(
                    AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                        AiAppCommand(target = AiAppCommandTarget.WIPE_CREDENTIALS, action = "WIPE", payload = "all", description = "Wipe")
                    )
                )
                assertFalse(
                    AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                        AiAppCommand(target = AiAppCommandTarget.APP_VPN_CONTROL, action = "SET", payload = "START", description = "Start VPN")
                    )
                )
                assertTrue(
                    "Keyless Offline Brain trigger gate must allow enabled observer when allowOfflineBrain=true",
                    AiAutoSentinelEngine.shouldTriggerAutoAnalysis(
                        observerCfg = AiAutoObserverConfig(enabled = true),
                        aiCfg = AiProviderConfig(apiKey = ""),
                        currentFingerprint = "fp-offline",
                        correlation = CorrelationReport(),
                        allowOfflineBrain = true
                    )
                )
                assertFalse(
                    "When allowOfflineBrain=false, missing AI key must still block trigger",
                    AiAutoSentinelEngine.shouldTriggerAutoAnalysis(
                        observerCfg = AiAutoObserverConfig(enabled = true),
                        aiCfg = AiProviderConfig(apiKey = ""),
                        currentFingerprint = "fp-offline",
                        correlation = CorrelationReport(),
                        allowOfflineBrain = false
                    )
                )

                val executedSafeAppCount = AtomicInteger(0)
                val outcome = AiAutonomyOrchestrator.executeCycle(
                    repo = repo,
                    ctx = AiAutonomyOrchestrator.CycleContext(
                        trigger = AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                        profileId = prof.id,
                        profileEpoch = epoch,
                        sessionId = repo.sessionId,
                        allowCloudLlm = true,
                        allowAct = true
                    ),
                    deps = AiAutonomyOrchestrator.Dependencies(
                        onExecuteSafeAppCommand = { _, _ ->
                            executedSafeAppCount.incrementAndGet()
                            Triple(true, "OK", "")
                        }
                    )
                )

                assertTrue(outcome.executed)
                assertEquals(0, executedSafeAppCount.get())
                assertFalse("VPN must NEVER silently start", repo.vpnRunning.value)

                // External rule persisted AND single ENABLE_VPN_SHIELD proposal created
                assertTrue(repo.rules.value.any { it.type == RuleType.BLOCK_IP && it.value == "198.51.100.88" })
                val vpnProps = repo.aiProposals.value.filter { it.kind == AiProposalKind.ENABLE_VPN_SHIELD }
                assertEquals(1, vpnProps.size)
                assertEquals(VpnInspectionMode.FULL_DPI, vpnProps.single().targetMode)

                // High-impact commands MUST NEVER auto-execute and MUST be session-bound proposals + pending queue
                val hiAppProposals = repo.aiProposals.value.filter { it.kind == AiProposalKind.HIGH_RISK_APP_COMMAND }
                assertEquals(3, hiAppProposals.size)
                assertTrue(hiAppProposals.all { it.isHighImpact && it.requiresBiometric && it.sessionId == repo.sessionId && it.profileEpoch == epoch })
                assertEquals(3, repo.pendingHighRiskCommands.value.size)

                // SSH_CLI MUST become HIGH_RISK_ROUTER_ACTION proposal
                val sshProp = repo.aiProposals.value.firstOrNull {
                    it.kind == AiProposalKind.HIGH_RISK_ROUTER_ACTION &&
                        it.routerAction?.target == RouterCommandTarget.SSH_CLI
                }
                assertNotNull(sshProp)
                assertTrue(sshProp!!.isHighImpact)
                assertTrue(sshProp.requiresBiometric)

                // [PROPOSAL:OPEN_MODEM_BROWSER|...] parsed cleanly and stripped from verdict.summary
                assertTrue(repo.aiProposals.value.any { it.kind == AiProposalKind.OPEN_MODEM_BROWSER && it.targetUrl == "https://192.168.1.1" })
                // Stage 5A explicit [PROPOSAL:SUGGESTED_FIREWALL_RULE] guardrails
                assertFalse(
                    "Protected phone port 80 proposal MUST be dropped in Stage 5A",
                    repo.aiProposals.value.any { it.suggestedRule?.type == RuleType.BLOCK_PORT && it.suggestedRule?.value == "80" }
                )
                assertFalse(
                    "Protected core domain google.com proposal MUST be dropped in Stage 5A",
                    repo.aiProposals.value.any { it.suggestedRule?.type == RuleType.BLOCK_DOMAIN && it.suggestedRule?.value == "google.com" }
                )
                assertFalse(
                    "LAN target in [PROPOSAL:SUGGESTED_FIREWALL_RULE] MUST NOT stay as raw SUGGESTED_FIREWALL_RULE",
                    repo.aiProposals.value.any { it.kind == AiProposalKind.SUGGESTED_FIREWALL_RULE && it.suggestedRule?.value == "192.168.1.44" }
                )
                val convertedLan = repo.aiProposals.value.firstOrNull {
                    it.kind == AiProposalKind.QUARANTINE_STRANGER && it.targetDeviceIp == "192.168.1.44"
                }
                assertNotNull("LAN target in [PROPOSAL:SUGGESTED_FIREWALL_RULE] MUST convert to QUARANTINE_STRANGER", convertedLan)
                assertEquals("Là máy nhà mình", convertedLan!!.secondaryLabelVi)
                assertTrue(
                    "Valid external SUGGESTED_FIREWALL_RULE proposal must be preserved",
                    repo.aiProposals.value.any {
                        it.kind == AiProposalKind.SUGGESTED_FIREWALL_RULE &&
                            it.suggestedRule?.type == RuleType.BLOCK_IP &&
                            it.suggestedRule?.value == "203.0.113.50"
                    }
                )
                assertNotNull(outcome.verdict)
                assertFalse(outcome.verdict!!.summary.contains("[PROPOSAL:"))
            }
        }
    }

    @Test
    fun cloudHubFailureFallsBackToOfflineBrainAndSelfHealsReversibleMikroTikDnsOnDnsFailure() = runTest {
        val dnsHistory = Collections.synchronizedList(mutableListOf<String>())
        val currentDns = AtomicReference("192.168.1.1")
        val jsonParser = Json { ignoreUnknownKeys = true }

        withLocalTlsServer(
            handler = { req ->
                when {
                    req.path == "/ai/v1/chat/completions" -> {
                        HttpStubResp(503, body = """{"error":{"message":"upstream temporarily unavailable"}}""")
                    }
                    req.method == "GET" && req.path == "/rest/ip/dns" -> {
                        HttpStubResp(200, body = """{"servers":"${currentDns.get()}","allow-remote-requests":"false"}""")
                    }
                    req.method == "POST" && req.path == "/rest/ip/dns/set" -> {
                        val obj = jsonParser.parseToJsonElement(req.body) as? JsonObject
                        val servers = (obj?.get("servers") as? JsonPrimitive)?.contentOrNull.orEmpty()
                        currentDns.set(servers)
                        dnsHistory += servers
                        HttpStubResp(200, body = """{"servers":"$servers"}""")
                    }
                    else -> HttpStubResp(404, body = "{}")
                }
            }
        ) { port, _ ->
            withTestRepo { repo ->
                repo.updateLocalNetwork(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        localIp = "192.168.1.10",
                        subnetCidr = "192.168.1.0/24",
                        gatewayIp = "192.168.1.1",
                        gatewayMac = "AA:BB:CC:00:00:03",
                        wifiSsid = "Home_DNS_Test",
                        transportType = "WI-FI"
                    )
                )
                val prof = repo.activeProfile()!!
                val epoch = repo.currentProfileEpoch()
                val pinStore = InMemoryTofuPinStore()

                repo.updateWanTelemetry(
                    WanTelemetry(
                        publicIp = "203.0.113.55",
                        isp = "FPT",
                        dnsIntegrityOk = false,
                        dnsIntegrityNote = "DNS phản hồi sai địa chỉ"
                    ),
                    expectedEpoch = epoch
                )
                assertTrue(
                    repo.saveRouterProfile(
                        RouterProfile(
                            id = "rtr-mk-dns",
                            name = "MikroTik DNS Lab",
                            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
                            urlOrHost = "https://127.0.0.1:$port",
                            port = port,
                            username = "admin",
                            password = "pw",
                            allowSelfSignedLan = true,
                            networkProfileId = prof.id
                        ),
                        expectedEpoch = epoch
                    )
                )
                assertTrue(
                    repo.updateAiHubConfig(
                        AiHubConfig(
                            slots = listOf(
                                AiProviderSlot(
                                    id = "cloud-fail",
                                    displayName = "Failing Cloud",
                                    dialect = AiDialect.OPENAI_COMPAT,
                                    baseUrl = "https://127.0.0.1:$port/ai/v1",
                                    apiKey = "sk-fail",
                                    model = "gpt-4o-mini",
                                    enabled = true
                                )
                            ),
                            activeSlotId = "cloud-fail"
                        )
                    )
                )

                val backupCalls = AtomicInteger(0)
                val outcomeFail = AiAutonomyOrchestrator.executeCycle(
                    repo = repo,
                    ctx = AiAutonomyOrchestrator.CycleContext(
                        trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                        profileId = prof.id,
                        profileEpoch = epoch,
                        sessionId = repo.sessionId,
                        allowCloudLlm = true,
                        allowAct = true
                    ),
                    deps = AiAutonomyOrchestrator.Dependencies(
                        onCaptureAutoBackup = { _, _, _ -> backupCalls.incrementAndGet() },
                        verifyDnsHealthy = { false },
                        pinStore = pinStore
                    )
                )

                assertTrue(outcomeFail.executed)
                assertEquals("OFFLINE_BRAIN", outcomeFail.engineMode)
                assertTrue("Cloud failure must increment backoff counter", repo.aiAutoObserver.value.consecutiveFailures >= 1)
                assertTrue("CaptureAutoBackup must run before DNS write", backupCalls.get() >= 1)
                assertEquals(listOf("1.1.1.1,8.8.8.8", "192.168.1.1"), dnsHistory)
                assertEquals("192.168.1.1", currentDns.get())

                val selfHealAction = repo.aiAutoActions.value.firstOrNull { it.source == "SELF_HEAL" }
                assertNotNull("Failed DNS verify MUST emit SELF_HEAL AiAutoActionRecord", selfHealAction)
                assertFalse("SELF_HEAL rollback record must have verifiedOk = false", selfHealAction!!.verifiedOk)

                // Now verify healthy DNS records ROUTER_ROLLBACK undo token + structured undoPayload
                dnsHistory.clear()
                val outcomeOk = AiAutonomyOrchestrator.executeCycle(
                    repo = repo,
                    ctx = AiAutonomyOrchestrator.CycleContext(
                        trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                        profileId = prof.id,
                        profileEpoch = epoch,
                        sessionId = repo.sessionId,
                        allowCloudLlm = false,
                        allowAct = true,
                        forceRun = true
                    ),
                    deps = AiAutonomyOrchestrator.Dependencies(
                        onCaptureAutoBackup = { _, _, _ -> backupCalls.incrementAndGet() },
                        verifyDnsHealthy = { true },
                        pinStore = pinStore
                    )
                )
                assertTrue(outcomeOk.executed)
                assertEquals(listOf("1.1.1.1,8.8.8.8"), dnsHistory)
                val dnsAction = repo.aiAutoActions.value.firstOrNull {
                    it.verifiedOk && it.undoToken.startsWith("ROUTER_ROLLBACK:") && it.undoPayload.startsWith("DNS::")
                }
                assertNotNull(dnsAction)
                assertEquals("DNS::rtr-mk-dns::192.168.1.1", dnsAction!!.undoPayload)
            }
        }
    }

    @Test
    fun mikroTikTaggedDropPortAndRemoveByCommentWorkEndToEndOverHttps() = runTest {
        val rulesDb = Collections.synchronizedList(
            mutableListOf(
                mutableMapOf(
                    ".id" to "*99",
                    "chain" to "input",
                    "protocol" to "tcp",
                    "dst-port" to "8291",
                    "action" to "accept",
                    "comment" to "user-manual-rule"
                )
            )
        )
        val seqId = AtomicInteger(10)
        val deletedIds = Collections.synchronizedList(mutableListOf<String>())
        val deleteHadContentTypeOrBody = AtomicBoolean(false)
        val jsonParser = Json { ignoreUnknownKeys = true }

        withLocalTlsServer(
            handler = { req ->
                when {
                    req.method == "GET" && req.path == "/rest/ip/firewall/filter" -> {
                        val arr = buildJsonArray {
                            synchronized(rulesDb) {
                                for (r in rulesDb) {
                                    add(
                                        buildJsonObject {
                                            for ((k, v) in r) put(k, v)
                                        }
                                    )
                                }
                            }
                        }.toString()
                        HttpStubResp(200, body = arr)
                    }
                    req.method == "PUT" && req.path == "/rest/ip/firewall/filter" -> {
                        val obj = jsonParser.parseToJsonElement(req.body) as JsonObject
                        val id = "*${seqId.getAndIncrement()}"
                        val entry = linkedMapOf(
                            ".id" to id,
                            "chain" to (obj["chain"] as JsonPrimitive).content,
                            "protocol" to (obj["protocol"] as JsonPrimitive).content,
                            "dst-port" to (obj["dst-port"] as JsonPrimitive).content,
                            "action" to (obj["action"] as JsonPrimitive).content,
                            "comment" to (obj["comment"] as JsonPrimitive).content
                        )
                        rulesDb += entry
                        val respJson = buildJsonObject {
                            for ((k, v) in entry) put(k, v)
                        }.toString()
                        HttpStubResp(201, body = respJson)
                    }
                    req.method == "DELETE" && req.path.startsWith("/rest/ip/firewall/filter/") -> {
                        if (req.body.isNotEmpty() || req.headers.containsKey("content-type")) {
                            deleteHadContentTypeOrBody.set(true)
                        }
                        val id = req.path.removePrefix("/rest/ip/firewall/filter/")
                        deletedIds += id
                        val removed = synchronized(rulesDb) {
                            rulesDb.removeIf { it[".id"] == id }
                        }
                        if (removed) HttpStubResp(200, body = "") else HttpStubResp(404, body = "{}")
                    }
                    else -> HttpStubResp(404, body = "{}")
                }
            }
        ) { port, _ ->
            // Allowlist checks
            assertTrue(RouterAutomationEngine.isAllowlistedMikroTikRestWrite("/rest/ip/firewall/filter"))
            assertTrue(RouterAutomationEngine.isAllowlistedMikroTikRestWrite("/rest/ip/firewall/filter/*1A"))
            assertFalse(RouterAutomationEngine.isAllowlistedMikroTikRestWrite("/rest/ip/firewall/filter/"))

            val pinStore = InMemoryTofuPinStore()
            val baseUrl = "https://127.0.0.1:$port"

            // Cleartext HTTP & invalid inputs must fail closed
            assertTrue(
                MikroTikRestClient.addFirewallDropPortTagged(
                    baseUrl = "http://127.0.0.1:$port",
                    username = "admin",
                    password = "pw",
                    port = 23,
                    commentTag = "netsentinel-auto-1",
                    allowSelfSignedLan = true,
                    pinStore = pinStore
                ).isFailure
            )
            assertTrue(
                MikroTikRestClient.addFirewallDropPortTagged(
                    baseUrl = baseUrl,
                    username = "admin",
                    password = "pw",
                    port = 70000,
                    commentTag = "netsentinel-auto-1",
                    allowSelfSignedLan = true,
                    pinStore = pinStore
                ).isFailure
            )
            assertTrue(
                MikroTikRestClient.addFirewallDropPortTagged(
                    baseUrl = baseUrl,
                    username = "admin",
                    password = "pw",
                    port = 23,
                    commentTag = "bad tag with spaces!",
                    allowSelfSignedLan = true,
                    pinStore = pinStore
                ).isFailure
            )

            val addRes = MikroTikRestClient.addFirewallDropPortTagged(
                baseUrl = baseUrl,
                username = "admin",
                password = "pw",
                port = 23,
                commentTag = "netsentinel-auto-t1",
                protocol = "tcp",
                chain = "input",
                allowSelfSignedLan = true,
                networkProfileId = "prof-test",
                pinStore = pinStore
            )
            assertTrue("addFirewallDropPortTagged must succeed over TLS: $addRes", addRes.isSuccess)
            assertEquals("*10", addRes.getOrNull())
            assertEquals(2, rulesDb.size)

            val rmRes = MikroTikRestClient.removeFirewallFilterByComment(
                baseUrl = baseUrl,
                username = "admin",
                password = "pw",
                commentTag = "netsentinel-auto-t1",
                allowSelfSignedLan = true,
                networkProfileId = "prof-test",
                pinStore = pinStore
            )
            assertTrue("removeFirewallFilterByComment must succeed: $rmRes", rmRes.isSuccess)
            assertEquals(1, rmRes.getOrNull())
            assertEquals(listOf("*10"), deletedIds)
            assertFalse("DELETE request must not send body or content-type", deleteHadContentTypeOrBody.get())
            assertEquals(listOf("*99"), rulesDb.map { it[".id"] })

            // End-to-end orchestrator reversible DROP_PORT + cleanup via removeFirewallFilterByComment
            withTestRepo { repo ->
                repo.updateLocalNetwork(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        localIp = "192.168.1.10",
                        subnetCidr = "192.168.1.0/24",
                        gatewayIp = "192.168.1.1",
                        gatewayMac = "AA:BB:CC:00:00:04",
                        wifiSsid = "DropPort_WiFi",
                        transportType = "WI-FI"
                    )
                )
                val prof = repo.activeProfile()!!
                val epoch = repo.currentProfileEpoch()
                repo.updateWanTelemetry(WanTelemetry(publicIp = "203.0.113.80", dnsIntegrityOk = true), expectedEpoch = epoch)
                repo.updateDeepAuditReport(
                    DeepSystemAuditReport(
                        auditedAtMs = System.currentTimeMillis(),
                        upnpIgdReport = UpnpIgdAuditReport(
                            gatewayIp = "192.168.1.1",
                            portMappings = listOf(UpnpPortMapping(3389, "TCP", "192.168.1.25", 3389, true, "RDP")),
                            riskyMappingsCount = 1,
                            auditedAtMs = System.currentTimeMillis()
                        )
                    ),
                    expectedEpoch = epoch
                )
                val mkRestRouter = RouterProfile(
                    id = "rtr-mk-drop",
                    name = "MikroTik DropPort",
                    connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
                    urlOrHost = baseUrl,
                    port = port,
                    username = "admin",
                    password = "pw",
                    allowSelfSignedLan = true,
                    networkProfileId = prof.id
                )
                assertFalse(
                    "Untrusted third-party DNS must NOT be auto-executed",
                    AiAutonomyOrchestrator.isReversibleAutonomousRouterAction(
                        AiRouterAction("a1", RouterCommandTarget.MIKROTIK_DNS_HARDEN, "SET", "1.1.1.1,45.33.32.156", "Untrusted DNS"),
                        mkRestRouter
                    )
                )
                assertFalse(
                    "Dropping router's own HTTPS management port on input must NOT be auto-executed",
                    AiAutonomyOrchestrator.isReversibleAutonomousRouterAction(
                        AiRouterAction("a2", RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT, "ADD", "tcp:$port:input", "Self lockout"),
                        mkRestRouter
                    )
                )
                assertTrue(
                    "Single-port forward drop on MikroTik REST must be allowed as reversible",
                    AiAutonomyOrchestrator.isReversibleAutonomousRouterAction(
                        AiRouterAction("a3", RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT, "ADD", "tcp:3389:forward", "Block UPnP RDP"),
                        mkRestRouter
                    )
                )
                assertTrue(
                    repo.saveRouterProfile(mkRestRouter, expectedEpoch = epoch)
                )

                val outcome = AiAutonomyOrchestrator.executeCycle(
                    repo = repo,
                    ctx = AiAutonomyOrchestrator.CycleContext(
                        trigger = AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                        profileId = prof.id,
                        profileEpoch = epoch,
                        sessionId = repo.sessionId,
                        allowCloudLlm = false,
                        allowAct = true
                    ),
                    deps = AiAutonomyOrchestrator.Dependencies(pinStore = pinStore)
                )
                assertTrue(outcome.executed)
                val dropAct = repo.aiAutoActions.value.firstOrNull {
                    it.undoToken.startsWith("ROUTER_ROLLBACK:") && it.undoPayload.startsWith("DROP_PORT::rtr-mk-drop::netsentinel-auto-")
                }
                assertNotNull("Reversible DROP_PORT must record structured ROUTER_ROLLBACK undoPayload", dropAct)
                val tag = dropAct!!.undoPayload.substringAfterLast("::")
                val rollbackRes = MikroTikRestClient.removeFirewallFilterByComment(
                    baseUrl = baseUrl,
                    username = "admin",
                    password = "pw",
                    commentTag = tag,
                    allowSelfSignedLan = true,
                    networkProfileId = prof.id,
                    pinStore = pinStore
                )
                assertEquals(Result.success(1), rollbackRes)
                assertEquals(listOf("*99"), rulesDb.map { it[".id"] })
            }
        }
    }

    @Test
    fun subsumedPlaybookExecutionEmitsAutoActionsAndVpnProposalWithoutDuplicates() = runTest {
        withTestRepo { repo ->
            val localNet = LocalNetworkSnapshot(
                isConnected = true,
                localIp = "192.168.1.10",
                subnetCidr = "192.168.1.0/24",
                gatewayIp = "192.168.1.1",
                gatewayMac = "AA:BB:CC:00:00:05",
                wifiSsid = "Playbook_WiFi",
                transportType = "WI-FI"
            )
            repo.updateLocalNetwork(localNet)
            val prof = repo.activeProfile()!!
            val epoch = repo.currentProfileEpoch()
            repo.setVpnRunning(false)
            repo.setVpnMode(VpnInspectionMode.DNS_GUARD)
            repo.updateWanTelemetry(WanTelemetry(publicIp = "203.0.113.99", dnsIntegrityOk = true), expectedEpoch = epoch)

            // Enable all 5 playbooks for this profile
            repo.playbooks.value.forEach { pb ->
                assertTrue(repo.setPlaybookEnabled(pb.id, true, expectedEpoch = epoch))
            }

            val rebuiltCount = AtomicInteger(0)
            val deepAuditCount = AtomicInteger(0)
            val pcapCount = AtomicInteger(0)

            val outcome1 = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    allowCloudLlm = false,
                    allowAct = true,
                    playbookEvents = listOf(
                        AutomationPlaybookEngine.PlaybookEvent(
                            profileId = prof.id,
                            triggerType = PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS,
                            targetIp = "192.168.1.44",
                            summary = "Máy lạ vào lúc 02:30"
                        ),
                        AutomationPlaybookEngine.PlaybookEvent(
                            profileId = prof.id,
                            triggerType = PlaybookTriggerType.MESH_OR_AUDIT_CRITICAL,
                            summary = "Lỗ hổng Critical"
                        ),
                        AutomationPlaybookEngine.PlaybookEvent(
                            profileId = prof.id,
                            triggerType = PlaybookTriggerType.DNS_OR_PROXY_HIJACK,
                            summary = "Nghi DNS hijack"
                        ),
                        AutomationPlaybookEngine.PlaybookEvent(
                            profileId = prof.id,
                            triggerType = PlaybookTriggerType.C2_OR_SCAN_BURST,
                            targetIp = "198.51.100.77",
                            summary = "C2 scan burst"
                        )
                    )
                ),
                deps = AiAutonomyOrchestrator.Dependencies(
                    rebuildShieldIndex = { _, _ -> rebuiltCount.incrementAndGet() },
                    onStartTimedPcap60s = { pcapCount.incrementAndGet(); true },
                    onRunTargetedDeepAudit = { deepAuditCount.incrementAndGet() }
                )
            )

            assertTrue(outcome1.executed)
            assertTrue("Shield Pack MALWARE_C2 must be enabled by Playbook", ShieldPackId.MALWARE_C2 in repo.activeShieldPacks.value)
            assertTrue(rebuiltCount.get() >= 1)
            assertEquals(1, deepAuditCount.get())
            assertEquals("PCAP must NOT start when VPN is OFF", 0, pcapCount.get())

            // LAN stranger from off-hours playbook MUST NOT be auto-blocked; must become QUARANTINE_STRANGER
            assertFalse(repo.rules.value.any { it.type == RuleType.BLOCK_IP && it.value == "192.168.1.44" })
            assertTrue(repo.aiProposals.value.any { it.kind == AiProposalKind.QUARANTINE_STRANGER && it.targetDeviceIp == "192.168.1.44" })

            // Single deduplicated ENABLE_VPN_SHIELD proposal
            val vpnProps = repo.aiProposals.value.filter { it.kind == AiProposalKind.ENABLE_VPN_SHIELD }
            assertEquals("Must emit exactly ONE deduplicated ENABLE_VPN_SHIELD proposal", 1, vpnProps.size)
            assertEquals(VpnInspectionMode.FULL_DPI, vpnProps.single().targetMode)

            // Playbook runs & auto actions with PACK_ENABLE and PLAYBOOK_RUN tokens
            assertTrue(repo.aiAutoActions.value.any { it.source == "PLAYBOOK" && it.undoToken == "PACK_ENABLE:MALWARE_C2" })
            assertTrue(repo.aiAutoActions.value.any { it.source == "PLAYBOOK" && it.undoToken.startsWith("PLAYBOOK_RUN:") })
            assertTrue(repo.playbookRuns.value.isNotEmpty())

            // Now turn VPN ON in FULL_DPI -> ENABLE_VPN_SHIELD auto-reconciles & TIMED_PCAP_60S executes
            repo.setVpnMode(VpnInspectionMode.FULL_DPI)
            repo.setVpnRunning(true)
            assertTrue(repo.aiProposals.value.none { it.kind == AiProposalKind.ENABLE_VPN_SHIELD })

            // Reset cooldown on C2 playbook and re-trigger with VPN ON
            val c2Pb = repo.playbooks.value.first { it.triggerType == PlaybookTriggerType.C2_OR_SCAN_BURST }
            repo.updatePlaybook(c2Pb.copy(lastTriggeredMs = 0L), expectedEpoch = epoch)

            val outcome2 = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    allowCloudLlm = false,
                    allowAct = true,
                    playbookEvents = listOf(
                        AutomationPlaybookEngine.PlaybookEvent(
                            profileId = prof.id,
                            triggerType = PlaybookTriggerType.C2_OR_SCAN_BURST,
                            targetIp = "198.51.100.77",
                            summary = "C2 scan burst"
                        )
                    )
                ),
                deps = AiAutonomyOrchestrator.Dependencies(
                    onStartTimedPcap60s = { pcapCount.incrementAndGet(); true }
                )
            )
            assertTrue(outcome2.executed)
            assertEquals(1, pcapCount.get())
            assertTrue(repo.playbookRuns.value.any { it.undoPayload.contains("PCAP:STOP") })
        }
    }

    @Test
    fun sharedProfileMutexSkipsOverlappingCycleAndDozeSkipsHeavyWork() = runTest {
        withTestRepo { repo ->
            repo.updateLocalNetwork(
                LocalNetworkSnapshot(
                    isConnected = true,
                    localIp = "192.168.1.10",
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    gatewayMac = "AA:BB:CC:00:00:06",
                    wifiSsid = "Mutex_WiFi",
                    transportType = "WI-FI"
                )
            )
            val prof = repo.activeProfile()!!
            val epoch = repo.currentProfileEpoch()
            val preservedReport = AiFinalUserReport(
                generatedAtMs = 1_765_000_000_000L,
                userRequest = "Hỏi thủ công",
                headline = "Trả lời riêng của người dùng"
            )
            repo.updateFinalUserReport(preservedReport, expectedEpoch = epoch)

            // 1. Doze idle skips heavy work without invoking cloud observer
            val cloudCalls = AtomicInteger(0)
            val dozeOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    inDoze = true
                ),
                deps = AiAutonomyOrchestrator.Dependencies(
                    callCloudObserver = { _, _, _, _ ->
                        cloudCalls.incrementAndGet()
                        AiNetworkAnalyzer.AiCallResult(true, "[HEADLINE:OK]")
                    }
                )
            )
            assertFalse(dozeOutcome.executed)
            assertEquals("DOZE_IDLE", dozeOutcome.skippedReason)
            assertEquals(0, cloudCalls.get())

            // 2. Epoch drift skips safely
            val epochOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                    profileId = prof.id,
                    profileEpoch = epoch + 42L,
                    sessionId = repo.sessionId
                )
            )
            assertFalse(epochOutcome.executed)
            assertEquals("EPOCH_DRIFT", epochOutcome.skippedReason)

            // 3. Direct tryAcquireProfileCycle / releaseProfileCycle + concurrent async overlap
            assertTrue(AiAutonomyOrchestrator.tryAcquireProfileCycle(prof.id))
            assertFalse(AiAutonomyOrchestrator.tryAcquireProfileCycle(prof.id))
            val blockedOverlap = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId
                )
            )
            assertFalse(blockedOverlap.executed)
            assertEquals("IN_FLIGHT", blockedOverlap.skippedReason)
            AiAutonomyOrchestrator.releaseProfileCycle(prof.id)

            // Concurrent coroutine overlap using suspending cloud gate
            assertTrue(
                repo.updateAiHubConfig(
                    AiHubConfig(
                        slots = listOf(
                            AiProviderSlot(
                                id = "cloud-gate",
                                displayName = "Gate",
                                baseUrl = "https://9r.nobihome.vn/v1",
                                apiKey = "sk-gate",
                                model = "gpt-4o-mini",
                                enabled = true
                            )
                        ),
                        activeSlotId = "cloud-gate"
                    )
                )
            )
            val enteredCloud = CompletableDeferred<Unit>()
            val releaseCloud = CompletableDeferred<Unit>()
            val depsGated = AiAutonomyOrchestrator.Dependencies(
                callCloudObserver = { _, _, _, _ ->
                    cloudCalls.incrementAndGet()
                    enteredCloud.complete(Unit)
                    releaseCloud.await()
                    AiNetworkAnalyzer.AiCallResult(true, "[SEVERITY:INFO]\n[HEADLINE:Mạng ổn định]\n[ACTION:Tiếp tục theo dõi]")
                }
            )
            val firstJob = async {
                AiAutonomyOrchestrator.executeCycle(
                    repo = repo,
                    ctx = AiAutonomyOrchestrator.CycleContext(
                        trigger = AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
                        profileId = prof.id,
                        profileEpoch = epoch,
                        sessionId = repo.sessionId,
                        forceRun = true
                    ),
                    deps = depsGated
                )
            }
            enteredCloud.await()
            val secondOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    forceRun = true
                ),
                deps = depsGated
            )
            assertFalse(secondOutcome.executed)
            assertEquals("IN_FLIGHT", secondOutcome.skippedReason)

            releaseCloud.complete(Unit)
            val firstOutcome = firstJob.await()
            assertTrue(firstOutcome.executed)
            assertEquals(1, cloudCalls.get())

            // Mutual exclusion lock MUST be cleanly released after completion
            assertTrue(AiAutonomyOrchestrator.tryAcquireProfileCycle(prof.id))
            AiAutonomyOrchestrator.releaseProfileCycle(prof.id)

            // Interactive user Q&A report MUST remain completely untouched
            assertEquals(preservedReport, repo.lastFinalUserReport.value)
        }
    }

    @Test
    fun finalFixWaveOrchestratorRegressionsCoverI1I2I3I5AndC1Tokens() = runTest {
        withTestRepo { repo ->
            repo.updateLocalNetwork(
                LocalNetworkSnapshot(
                    isConnected = true,
                    localIp = "192.168.1.10",
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    gatewayMac = "AA:BB:CC:00:00:99",
                    wifiSsid = "Regression_WiFi",
                    transportType = "WI-FI"
                )
            )
            val prof = repo.activeProfile()!!
            val epoch = repo.currentProfileEpoch()
            repo.updateAiHubConfig(
                AiHubConfig(
                    slots = listOf(
                        AiProviderSlot(
                            id = "reg-slot",
                            displayName = "Reg",
                            baseUrl = "https://9r.nobihome.vn/v1",
                            apiKey = "sk-reg",
                            model = "gpt-4o-mini",
                            enabled = true
                        )
                    ),
                    activeSlotId = "reg-slot"
                )
            )
            repo.updateAiConfig(
                repo.aiConfig.value.copy(
                    selectedModel = "gpt-4o-mini",
                    availableModels = listOf("gpt-4o-mini", "gpt-4o")
                )
            )

            // I1 + I5: Read-only LOCAL_DPI_RULE emits normalized SUGGESTED_FIREWALL_RULE; Stage 4C & 5A reject external/userinfo/loopback URLs
            val cloudReplyReadOnly = """
                [SEVERITY:WARNING]
                [HEADLINE:Phát hiện tên miền xấu và liên kết Modem]
                [ACTION:Kiểm tra đề xuất]
                [ROUTER_CMD:LOCAL_DPI_RULE|BLOCK_DOMAIN|  phish-norm.example  |Chặn domain lừa đảo|Gỡ luật]
                [APP_CMD:APP_OPEN_MODEM_BROWSER|OPEN|https://evil.com/phish|Mở URL ngoài|]
                [APP_CMD:APP_OPEN_MODEM_BROWSER|OPEN|https://evil.com@192.168.1.1|UserInfo bypass|]
                [APP_CMD:APP_OPEN_MODEM_BROWSER|OPEN|https://@192.168.1.1|Empty userInfo bypass|]
                [APP_CMD:APP_OPEN_MODEM_BROWSER|OPEN|http://127.0.0.1:8080|Loopback bypass|]
                [APP_CMD:APP_OPEN_MODEM_BROWSER|OPEN|https://192.168.1.1|Mở Modem IP|]
                [APP_CMD:APP_OPEN_MODEM_BROWSER|OPEN|http://router.local/admin|Mở Modem .local|]
                [PROPOSAL:OPEN_MODEM_BROWSER|WARNING|Bad External|External|Mở|https://evil.com/bad]
                [PROPOSAL:OPEN_MODEM_BROWSER|WARNING|Bad UserInfo|UserInfo|Mở|https://user@192.168.1.1]
            """.trimIndent()

            // I3 (Read-only): Playbooks MUST NOT burn cooldown or write phantom PlaybookRunRecord when allowAct = false
            repo.playbooks.value.forEach { pb ->
                assertTrue(repo.setPlaybookEnabled(pb.id, true, expectedEpoch = epoch))
            }
            val readOnlyOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    allowCloudLlm = true,
                    allowAct = false,
                    nowMs = 1_767_000_000_000L,
                    playbookEvents = listOf(
                        AutomationPlaybookEngine.PlaybookEvent(prof.id, PlaybookTriggerType.MESH_OR_AUDIT_CRITICAL, summary = "Critical audit"),
                        AutomationPlaybookEngine.PlaybookEvent(prof.id, PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS, targetIp = "198.51.100.88", summary = "Rogue external"),
                        AutomationPlaybookEngine.PlaybookEvent(prof.id, PlaybookTriggerType.DNS_OR_PROXY_HIJACK, summary = "DNS hijack")
                    )
                ),
                deps = AiAutonomyOrchestrator.Dependencies(
                    callCloudObserver = { _, _, _, _ -> AiNetworkAnalyzer.AiCallResult(true, cloudReplyReadOnly, "gpt-4o-mini") }
                )
            )
            assertTrue(readOnlyOutcome.executed)
            assertTrue("I1: read-only LOCAL_DPI_RULE must emit normalized SUGGESTED_FIREWALL_RULE", repo.aiProposals.value.any {
                it.kind == AiProposalKind.SUGGESTED_FIREWALL_RULE && it.suggestedRule?.value == "phish-norm.example"
            })
            assertFalse("I1: read-only LOCAL_DPI_RULE must not auto-add rule", repo.rules.value.any { it.value == "phish-norm.example" })
            assertTrue("I3: read-only mode must not write phantom playbook runs", repo.playbookRuns.value.isEmpty())
            assertTrue("I3: read-only mode must not burn playbook lastTriggeredMs", repo.playbooks.value.all { it.lastTriggeredMs == 0L })
            assertFalse("I3: read-only mode must not auto-enable MALWARE_C2 pack", ShieldPackId.MALWARE_C2 in repo.activeShieldPacks.value)
            assertTrue("I3: read-only SHIELD_PACK_ENABLE must emit proposal", repo.aiProposals.value.any { it.dedupKey == "PB_PACK:MALWARE_C2" })
            val browserUrls = repo.aiProposals.value.filter { it.kind == AiProposalKind.OPEN_MODEM_BROWSER }.map { it.targetUrl }
            assertTrue("I5: 192.168.1.1 allowed", "https://192.168.1.1" in browserUrls)
            assertTrue("I5: router.local allowed", "http://router.local/admin" in browserUrls)
            assertFalse("I5: external URL rejected", browserUrls.any { it.contains("evil.com") })
            assertFalse("I5: loopback URL rejected", browserUrls.any { it.contains("127.0.0.1") })

            // I1 (Active): untrimmed LOCAL_DPI_RULE records cleanVal + real APP_FIREWALL_RULE_ID undoToken
            val cloudReplyActive = """
                [SEVERITY:WARNING]
                [HEADLINE:Chặn C2 và chuyển Model]
                [ACTION:Tự xử lý]
                [ROUTER_CMD:LOCAL_DPI_RULE|BLOCK_DOMAIN|  c2-norm.example  |Chặn C2 untrimmed|Gỡ luật]
                [APP_CMD:AI_MODEL_SELECT|SELECT|gpt-4o|Chuyển sang gpt-4o|]
                [APP_CMD:APP_VPS_SYNC|TEST_HEALTH|TEST_HEALTH|Kiểm tra VPS|]
            """.trimIndent()
            val activeOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    allowCloudLlm = true,
                    allowAct = true,
                    nowMs = 1_767_000_010_000L
                ),
                deps = AiAutonomyOrchestrator.Dependencies(
                    callCloudObserver = { _, _, _, _ -> AiNetworkAnalyzer.AiCallResult(true, cloudReplyActive, "gpt-4o-mini") },
                    onExecuteSafeAppCommand = { cmd, ep ->
                        AutonomyExecutionSupport.executeHeadlessSafeAppCommand(repo, cmd, ep, ShieldPackManager.fromContext(null)) {}
                    }
                )
            )
            assertTrue(activeOutcome.executed)
            val c2Rule = repo.rules.value.firstOrNull { it.type == RuleType.BLOCK_DOMAIN && it.value == "c2-norm.example" }
            assertNotNull("I1: normalized c2-norm.example rule must exist", c2Rule)
            val c2Action = repo.aiAutoActions.value.firstOrNull { it.undoPayload == "c2-norm.example" }
            assertNotNull("I1: action must record normalized undoPayload", c2Action)
            assertEquals("APP_FIREWALL_RULE_ID:${c2Rule!!.id}", c2Action!!.undoToken)
            assertTrue("I1: titleVi must use normalized cleanVal", c2Action.titleVi.contains("c2-norm.example"))
            val modelAction = repo.aiAutoActions.value.firstOrNull { it.undoToken == "AI_MODEL_SELECT:gpt-4o-mini" }
            assertNotNull("C1: AI_MODEL_SELECT must persist real AI_MODEL_SELECT:<prev> token", modelAction)
            assertTrue("C1: never emit broken APP_CMD:<target> token", repo.aiAutoActions.value.none { it.undoToken.startsWith("APP_CMD:") })

            // I2 + C1: Headless APP_FIREWALL_RULE bare domain & bare port + DLP/ProfileSwitch/SLA/PlaybookManage round-trip undo
            val spm = ShieldPackManager.fromContext(null)
            val domainCmd = AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "ADD", payload = "bare-evil.example", description = "Block bare domain")
            val portCmd = AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "ADD", payload = "4444", description = "Block bare port")
            val domRes = AutonomyExecutionSupport.executeHeadlessSafeAppCommand(repo, domainCmd, epoch, spm) {}
            val portRes = AutonomyExecutionSupport.executeHeadlessSafeAppCommand(repo, portCmd, epoch, spm) {}
            assertTrue("I2: bare domain must succeed", domRes.first)
            assertTrue("I2: bare domain must classify as BLOCK_DOMAIN", repo.rules.value.any { it.type == RuleType.BLOCK_DOMAIN && it.value == "bare-evil.example" })
            assertTrue("I2: bare domain must emit APP_FIREWALL_RULE_ID token", domRes.third.startsWith("APP_FIREWALL_RULE_ID:"))
            assertTrue("I2: bare port must succeed", portRes.first)
            assertTrue("I2: bare port must classify as BLOCK_PORT", repo.rules.value.any { it.type == RuleType.BLOCK_PORT && it.value == "4444" })
            assertTrue("I2: bare port must emit APP_FIREWALL_RULE_ID token", portRes.third.startsWith("APP_FIREWALL_RULE_ID:"))

            val prevDlp = repo.dlpThresholdMb.value
            val dlpRes = AutonomyExecutionSupport.executeHeadlessSafeAppCommand(
                repo, AiAppCommand(target = AiAppCommandTarget.APP_DLP_THRESHOLD, action = "SET", payload = "150", description = "Set DLP"), epoch, spm
            ) {}
            assertTrue(dlpRes.first)
            assertEquals("APP_DLP_THRESHOLD:$prevDlp", dlpRes.third)
            assertTrue(AutonomyExecutionSupport.isUndoableToken(dlpRes.third))
            assertTrue(AutonomyExecutionSupport.performFiveTokenRollback(repo, dlpRes.third, "", spm, {}, { false }, {}).first)
            assertEquals(prevDlp, repo.dlpThresholdMb.value)

            val slaRes = AutonomyExecutionSupport.executeHeadlessSafeAppCommand(
                repo, AiAppCommand(target = AiAppCommandTarget.APP_SLA_TARGET, action = "ADD", payload = "ADD:Quad9:9.9.9.9", description = "Add SLA"), epoch, spm
            ) {}
            assertTrue(slaRes.first)
            assertEquals("APP_SLA_TARGET:REMOVE:9.9.9.9", slaRes.third)
            assertTrue(AutonomyExecutionSupport.isUndoableToken(slaRes.third))
            assertTrue(AutonomyExecutionSupport.performFiveTokenRollback(repo, slaRes.third, "", spm, {}, { false }, {}).first)
            assertFalse(repo.pingTargets.value.any { it.host == "9.9.9.9" })

            val pbToggleRes = AutonomyExecutionSupport.executeHeadlessSafeAppCommand(
                repo, AiAppCommand(target = AiAppCommandTarget.PLAYBOOK_MANAGE, action = "DISABLE", payload = "pb-rogue-off-hours", description = "Disable pb"), epoch, spm
            ) {}
            assertTrue(pbToggleRes.first)
            assertEquals("PLAYBOOK_MANAGE:ENABLE:pb-rogue-off-hours", pbToggleRes.third)
            assertTrue(AutonomyExecutionSupport.performFiveTokenRollback(repo, pbToggleRes.third, "", spm, {}, { false }, {}).first)
            assertTrue(repo.playbooks.value.first { it.id == "pb-rogue-off-hours" }.enabled)

            // I3 (Same-tick multi-event cooldown): second ROGUE_DEVICE_OFF_HOURS event in same tick MUST respect fresh lastTriggeredMs
            val runsBefore = repo.playbookRuns.value.size
            val multiTickOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    allowCloudLlm = false,
                    allowAct = true,
                    nowMs = 1_767_000_020_000L,
                    playbookEvents = listOf(
                        AutomationPlaybookEngine.PlaybookEvent(prof.id, PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS, targetIp = "198.51.100.201", summary = "First event"),
                        AutomationPlaybookEngine.PlaybookEvent(prof.id, PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS, targetIp = "198.51.100.202", summary = "Second event same tick")
                    )
                )
            )
            assertTrue(multiTickOutcome.executed)
            assertEquals("I3: same-tick cooldown must permit only 1 playbook run", runsBefore + 1, repo.playbookRuns.value.size)
            assertTrue(repo.rules.value.any { it.value == "198.51.100.201" })
            assertFalse("I3: second event in same tick must be skipped by cooldown", repo.rules.value.any { it.value == "198.51.100.202" })
        }
    }

    @Test
    fun publicDnsResolversActiveIspDnsAndWanOutageAlertsAreNeverAutoBlocked() = runTest {
        withTestRepo { repo ->
            val snap = LocalNetworkSnapshot(
                isConnected = true,
                transportType = "WI-FI",
                wifiSsid = "Gate2RegressionNet",
                wifiBssid = "aa:bb:cc:dd:ee:44",
                localIp = "192.168.50.25",
                gatewayIp = "192.168.50.1",
                subnetCidr = "192.168.50.0/24",
                dnsServers = listOf("210.245.31.220", "1.1.1.1")
            )
            repo.updateLocalNetwork(snap)
            val prof = repo.activeProfile()!!
            val epoch = repo.currentProfileEpoch()

            // 1. Live Gate 2 scenario: HIGH WAN_OUTAGE alert targeting 1.1.1.1 MUST NOT emit BLOCK_IP 1.1.1.1
            repo.addAlert(
                severity = AlertSeverity.HIGH,
                category = AlertCategory.WAN_OUTAGE,
                title = "Watchdog: Mất kết nối WAN (1.1.1.1 & 8.8.8.8 không phản hồi)",
                detail = "ICMP blocked on NAT",
                targetIp = "1.1.1.1",
                expectedEpoch = epoch
            )
            // 2. Hostile alert accidentally naming public DNS (8.8.8.8) or active ISP DNS (210.245.31.220) MUST NOT block them
            repo.addAlert(
                severity = AlertSeverity.CRITICAL,
                category = AlertCategory.ATTACK_INTRUSION,
                title = "Noisy alert with DNS target",
                detail = "DNS resolver traffic",
                sourceIp = "8.8.8.8",
                targetIp = "210.245.31.220",
                expectedEpoch = epoch
            )
            // 3. Genuine external attacker C2 IP MUST still be eligible for autonomous block
            repo.addAlert(
                severity = AlertSeverity.CRITICAL,
                category = AlertCategory.ATTACK_INTRUSION,
                title = "Real C2 beacon",
                detail = "Outbound beacon to known bad C2",
                targetIp = "203.0.113.77",
                expectedEpoch = epoch
            )

            val offlineOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    allowCloudLlm = false,
                    allowAct = true,
                    forceRun = true,
                    nowMs = 1_767_100_000_000L
                )
            )
            assertTrue(offlineOutcome.executed)
            val ruleVals = repo.rules.value.map { it.value }.toSet()
            assertFalse("1.1.1.1 must NEVER be auto-blocked", "1.1.1.1" in ruleVals)
            assertFalse("8.8.8.8 must NEVER be auto-blocked", "8.8.8.8" in ruleVals)
            assertFalse("Active ISP DNS 210.245.31.220 must NEVER be auto-blocked", "210.245.31.220" in ruleVals)
            assertTrue("Real external C2 IP 203.0.113.77 must still be auto-blocked", "203.0.113.77" in ruleVals)

            // 4. Cloud AI or CIDR supernet overlapping public DNS (1.1.1.0/24, ::ffff:1.1.1.1, 2606:4700:4700::1111) MUST be rejected
            repo.updateAiHubConfig(
                AiHubConfig(
                    slots = listOf(
                        AiProviderSlot(
                            id = "dns-guard-slot",
                            displayName = "DnsGuard",
                            baseUrl = "https://9r.nobihome.vn/v1",
                            apiKey = "sk-test-dns-guard",
                            model = "gpt-4o-mini",
                            enabled = true
                        )
                    ),
                    activeSlotId = "dns-guard-slot"
                )
            )
            val cloudOutcome = AiAutonomyOrchestrator.executeCycle(
                repo = repo,
                ctx = AiAutonomyOrchestrator.CycleContext(
                    trigger = AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                    profileId = prof.id,
                    profileEpoch = epoch,
                    sessionId = repo.sessionId,
                    allowCloudLlm = true,
                    allowAct = true,
                    forceRun = true,
                    nowMs = 1_767_100_060_000L
                ),
                deps = AiAutonomyOrchestrator.Dependencies(
                    callCloudObserver = { _, _, _, _ ->
                        AiNetworkAnalyzer.AiCallResult(
                            success = true,
                            content = """
                                [SEVERITY:HIGH]
                                [HEADLINE:Test DNS guard]
                                [SUMMARY:Testing protected DNS rejection]
                                [RULE:BLOCK_IP|1.1.1.0/24|Bad CIDR covering Cloudflare]
                                [RULE:BLOCK_IP|::ffff:1.1.1.1|IPv4-mapped Cloudflare]
                                [RULE:BLOCK_IP|2606:4700:4700::1111|Cloudflare IPv6]
                                [RULE:BLOCK_IP|210.245.31.220|Active ISP DNS]
                                [RULE:BLOCK_IP|198.51.100.88|Legit external C2]
                            """.trimIndent()
                        )
                    }
                )
            )
            assertTrue(cloudOutcome.executed)
            val afterCloudVals = repo.rules.value.map { it.value }.toSet()
            assertFalse("1.1.1.0/24 must be rejected", "1.1.1.0/24" in afterCloudVals)
            assertFalse("::ffff:1.1.1.1 must be rejected", "::ffff:1.1.1.1" in afterCloudVals)
            assertFalse("2606:4700:4700::1111 must be rejected", "2606:4700:4700::1111" in afterCloudVals)
            assertFalse("210.245.31.220 must be rejected", "210.245.31.220" in afterCloudVals)
            assertTrue("198.51.100.88 must be blocked", "198.51.100.88" in afterCloudVals)

            // 5. isAllowedInAutonomyAct must reject public DNS IPs and properly pass cmd.action for port ranges
            assertFalse(
                AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                    AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "BLOCK_IP", payload = "1.1.1.1", description = "Block CF")
                )
            )
            assertFalse(
                AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                    AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "BLOCK_PORT", payload = "80-443", description = "Block web")
                )
            )
            assertTrue(
                AiAutonomyOrchestrator.isAllowedInAutonomyAct(
                    AiAppCommand(target = AiAppCommandTarget.APP_FIREWALL_RULE, action = "BLOCK_PORT", payload = "23-25", description = "Block telnet/smtp")
                )
            )
        }
    }
}
