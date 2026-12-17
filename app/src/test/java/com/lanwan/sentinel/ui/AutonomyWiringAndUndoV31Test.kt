package com.lanwan.sentinel.ui

import com.lanwan.sentinel.data.CredentialVault
import com.lanwan.sentinel.data.FastPrefsSnapshot
import com.lanwan.sentinel.data.InMemorySentinelStateStore
import com.lanwan.sentinel.data.InMemoryTofuPinStore
import com.lanwan.sentinel.data.SentinelFastPrefs
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.SentinelStateSnapshot
import com.lanwan.sentinel.data.SentinelStateStore
import com.lanwan.sentinel.data.VaultKeyProvider
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator
import com.lanwan.sentinel.engine.soc.AutonomyExecutionSupport
import com.lanwan.sentinel.engine.soc.AutomationPlaybookEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.coordinators.AiCommandOsDispatcher
import com.lanwan.sentinel.ui.coordinators.AutonomyCoordinator
import com.lanwan.sentinel.ui.coordinators.FleetSyncOtaController
import com.lanwan.sentinel.ui.coordinators.NetworkSweepOrchestrator
import com.lanwan.sentinel.ui.coordinators.ProfileLifecycleCoordinator
import com.lanwan.sentinel.ui.coordinators.RouterOpsController
import com.lanwan.sentinel.ui.coordinators.ToolboxDiagnosticsController
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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

class AutonomyWiringAndUndoV31Test {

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

    private class DelayedLoadStateStore(
        private val delegate: SentinelStateStore,
        val loadEntered: CountDownLatch = CountDownLatch(1),
        val releaseLoad: CountDownLatch = CountDownLatch(1)
    ) : SentinelStateStore by delegate {
        override fun loadSnapshot(): SentinelStateSnapshot {
            loadEntered.countDown()
            releaseLoad.await(5, TimeUnit.SECONDS)
            return delegate.loadSnapshot()
        }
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

    private data class TestStack(
        val repo: SentinelRepository,
        val scope: CoroutineScope,
        val profileCoord: ProfileLifecycleCoordinator,
        val routerOps: RouterOpsController,
        val networkSweep: NetworkSweepOrchestrator,
        val toolbox: ToolboxDiagnosticsController,
        val fleetSync: FleetSyncOtaController,
        val dispatcher: AiCommandOsDispatcher,
        val autonomy: AutonomyCoordinator,
        val toasts: MutableList<String>,
        val uiEvents: MutableList<AiUiEvent>,
        val vpnNotifyCount: AtomicInteger,
        val watchdogStartCalls: AtomicInteger,
        val watchdogStopCalls: AtomicInteger
    )

    companion object {
        private val testSslContext: SSLContext by lazy {
            val keystoreFile = File.createTempFile("netsentinel-v31-task3-tls-", ".p12").apply {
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

    private inline fun withTestRepo(
        store: InMemorySentinelStateStore = InMemorySentinelStateStore(),
        block: (SentinelRepository, InMemorySentinelStateStore) -> Unit
    ) {
        val stateDir = Files.createTempDirectory("ns_v31_t3_state_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v31_t3_vault_").toFile()
        try {
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            ).also { it.awaitHydratedSync() }
            block(repo, store)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    private fun buildStack(
        repo: SentinelRepository,
        scope: CoroutineScope,
        readSnapshot: suspend () -> LocalNetworkSnapshot = { repo.localNetwork.value },
        fetchWanInfo: suspend () -> WanTelemetry = { repo.wanTelemetry.value },
        probeGatewaySig: suspend (String) -> GatewayHardwareSignature? = { null },
        verifyDnsIntegrity: suspend (String?) -> Pair<Boolean, String> = { true to "OK" },
        watchdogStarterOverride: (() -> Result<Unit>)? = null,
        watchdogStopperOverride: (() -> Result<Unit>)? = null,
        verifyDnsHealthy: suspend () -> Boolean = { true },
        pinStore: InMemoryTofuPinStore = InMemoryTofuPinStore(),
        callCloudObserver: suspend (AiHubConfig, String, String, AiAdvancedSettings) -> AiNetworkAnalyzer.AiCallResult = { hub, snap, prompt, adv ->
            AiNetworkAnalyzer.analyzeSnapshot(hub, AiAnalysisMode.SOC_DIAGNOSIS, snap, emptyList(), prompt, adv)
        },
        nowMsProvider: () -> Long = { System.currentTimeMillis() }
    ): TestStack {
        val toasts = Collections.synchronizedList(mutableListOf<String>())
        val uiEvents = Collections.synchronizedList(mutableListOf<AiUiEvent>())
        val vpnNotifyCount = AtomicInteger(0)
        val watchdogStartCalls = AtomicInteger(0)
        val watchdogStopCalls = AtomicInteger(0)
        val sharedEvents = MutableSharedFlow<AiUiEvent>(extraBufferCapacity = 16)

        val profileCoord = ProfileLifecycleCoordinator(
            repo = repo,
            scope = scope,
            readSnapshot = readSnapshot,
            fetchWanInfo = fetchWanInfo,
            probeGatewaySig = probeGatewaySig,
            verifyDnsIntegrity = verifyDnsIntegrity,
            postToast = { toasts += it }
        )
        val routerOps = RouterOpsController(
            repo = repo,
            scope = scope,
            launchProfileJob = { start, block -> profileCoord.launchProfileJob(start, block) },
            postToast = { toasts += it }
        )
        val networkSweep = NetworkSweepOrchestrator(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord,
            shieldPackManager = ShieldPackManager.fromContext(null),
            postToast = { toasts += it },
            networkSnapshotProvider = readSnapshot,
            fetchWanInfo = fetchWanInfo,
            probeGatewaySig = probeGatewaySig,
            verifyDnsIntegrity = verifyDnsIntegrity,
            runForensics = { _, _, _, _, _, _, _ -> DeepForensicsReport(capturedAtMs = System.currentTimeMillis()) to emptyList() },
            onNotifyVpnRulesChanged = { vpnNotifyCount.incrementAndGet() }
        )
        val toolbox = ToolboxDiagnosticsController(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord,
            postToast = { toasts += it },
            watchdogToggleAction = { en ->
                if (en) {
                    watchdogStartCalls.incrementAndGet()
                    watchdogStarterOverride?.invoke() ?: run {
                        repo.setWatchdogRunning(true)
                        Result.success(Unit)
                    }
                } else {
                    watchdogStopCalls.incrementAndGet()
                    watchdogStopperOverride?.invoke() ?: run {
                        repo.setWatchdogRunning(false)
                        Result.success(Unit)
                    }
                }
            }
        )
        val fleetSync = FleetSyncOtaController(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord,
            postToast = { toasts += it }
        )
        val dispatcher = AiCommandOsDispatcher(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord,
            networkSweep = networkSweep,
            routerOps = routerOps,
            toolbox = toolbox,
            fleetSync = fleetSync,
            emitUiEvent = { ev -> uiEvents += ev; sharedEvents.tryEmit(ev) },
            postToast = { toasts += it },
            networkSnapshotProvider = readSnapshot,
            onNotifyVpnRulesChanged = { vpnNotifyCount.incrementAndGet() },
            pinStore = pinStore
        )
        val autonomy = AutonomyCoordinator(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord,
            networkSweep = networkSweep,
            routerOps = routerOps,
            toolbox = toolbox,
            fleetSync = fleetSync,
            watchdogStarter = {
                watchdogStartCalls.incrementAndGet()
                watchdogStarterOverride?.invoke() ?: run {
                    repo.setWatchdogRunning(true)
                    Result.success(Unit)
                }
            },
            watchdogStopper = {
                watchdogStopCalls.incrementAndGet()
                watchdogStopperOverride?.invoke() ?: run {
                    repo.setWatchdogRunning(false)
                    Result.success(Unit)
                }
            },
            verifyDnsHealthy = verifyDnsHealthy,
            pinStore = pinStore,
            callCloudObserver = callCloudObserver,
            executeConfirmedHighRiskAppCommand = { cmd, ep ->
                dispatcher.executeConfirmedHighRiskCommand(cmd, ep)
            },
            undoPlaybookRunFn = { runId -> dispatcher.undoPlaybookRun(runId) },
            selectAiModelFn = { m -> dispatcher.selectAiModelQuick(m) },
            nowMsProvider = nowMsProvider,
            postToast = { toasts += it },
            onNotifyVpnRulesChanged = { vpnNotifyCount.incrementAndGet() }
        )
        profileCoord.onNetworkSwitchedForAutonomy = { autonomy.onNetworkSwitched() }
        dispatcher.onStartWatchdogIfDesired = { autonomy.startWatchdogIfDesiredAndEnabled() }
        dispatcher.onTriggerStartupCycle = {
            autonomy.scheduleAutonomousCycle(AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP, forceRun = false)
        }

        return TestStack(
            repo = repo,
            scope = scope,
            profileCoord = profileCoord,
            routerOps = routerOps,
            networkSweep = networkSweep,
            toolbox = toolbox,
            fleetSync = fleetSync,
            dispatcher = dispatcher,
            autonomy = autonomy,
            toasts = toasts,
            uiEvents = uiEvents,
            vpnNotifyCount = vpnNotifyCount,
            watchdogStartCalls = watchdogStartCalls,
            watchdogStopCalls = watchdogStopCalls
        )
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
            put("id", "chatcmpl-t3")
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

    // ==================== TEST 1 (Review Focus #2) ====================

    @Test
    fun backgroundAutonomousCycleNeverClobbersInteractiveFinalUserReport() = runBlocking {
        withLocalTlsServer(
            handler = { req ->
                when (req.path) {
                    "/ai/v1/chat/completions" -> {
                        val content = if (req.body.contains("Kiểm tra mạng giúp mình")) {
                            """
                            [SEVERITY:HIGH]
                            [HEADLINE:Phát hiện tên miền nghi vấn mới khi hỏi đáp]
                            [ACTION:Đề xuất người dùng duyệt chặn tên miền và cổng Telnet]
                            [RULE:BLOCK_DOMAIN|c2-readonly-qa.example|Tên miền nghi vấn phát hiện lúc hỏi đáp]
                            """.trimIndent()
                        } else {
                            """
                            [SEVERITY:HIGH]
                            [HEADLINE:Phát hiện kết nối độc hại ngoài mạng]
                            [ACTION:Đã chặn tên miền xấu và đề xuất bật VPN]
                            [RULE:BLOCK_DOMAIN|malware-c2.example|Tên miền điều khiển mã độc]
                            """.trimIndent()
                        }
                        HttpStubResp(200, body = openAiChatResponse(content))
                    }
                    else -> HttpStubResp(200, body = "{}")
                }
            }
        ) { port, _ ->
            withTestRepo { repo, _ ->
                val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
                try {
                    repo.updateLocalNetwork(
                        LocalNetworkSnapshot(
                            isConnected = true,
                            localIp = "192.168.1.10",
                            subnetCidr = "192.168.1.0/24",
                            gatewayIp = "192.168.1.1",
                            gatewayMac = "AA:BB:CC:00:00:11",
                            wifiSsid = "Home_Focus2",
                            transportType = "WI-FI"
                        )
                    )
                    val epoch = repo.currentProfileEpoch()
                    repo.updateWanTelemetry(WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true), expectedEpoch = epoch)
                    repo.updateAiHubConfig(
                        AiHubConfig(
                            slots = listOf(
                                AiProviderSlot(
                                    id = "hub-1",
                                    displayName = "Hub TLS",
                                    dialect = AiDialect.OPENAI_COMPAT,
                                    baseUrl = "https://127.0.0.1:$port/ai/v1",
                                    apiKey = "sk-test",
                                    model = "gpt-4o-mini",
                                    enabled = true
                                )
                            ),
                            activeSlotId = "hub-1"
                        )
                    )

                    val interactiveReport = AiFinalUserReport(
                        generatedAtMs = 1_766_000_000_000L,
                        userRequest = "Kiểm tra giúp tôi tốc độ Wi-Fi",
                        status = SimpleHealthStatus.AN_TOAN,
                        headline = "Báo cáo hỏi đáp riêng của người dùng",
                        plainSummary = "Mạng nhà bạn ổn định."
                    )
                    repo.updateFinalUserReport(interactiveReport, expectedEpoch = epoch)

                    val stack = buildStack(repo, scope)
                    val outcome = stack.autonomy.runAutonomousCycleIfDue(
                        trigger = AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
                        forceRun = true
                    )
                    assertTrue(outcome.executed)
                    assertEquals(interactiveReport, repo.lastFinalUserReport.value)
                    assertTrue(stack.uiEvents.isEmpty())
                    assertNotNull(repo.aiExecutiveVerdict.value)
                    assertTrue(repo.rules.value.any { it.type == RuleType.BLOCK_DOMAIN && it.value == "malware-c2.example" })
                    assertTrue(repo.aiProposals.value.any { it.kind == AiProposalKind.ENABLE_VPN_SHIELD })

                    // Watchdog-style offline cycle also preserves lastFinalUserReport and emits zero AiUiEvent
                    val watchdogOutcome = AiAutonomyOrchestrator.executeCycle(
                        repo = repo,
                        ctx = AiAutonomyOrchestrator.CycleContext(
                            trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                            profileId = repo.activeProfileId.value,
                            profileEpoch = epoch,
                            sessionId = repo.sessionId,
                            forceRun = true
                        )
                    )
                    assertTrue(watchdogOutcome.executed)
                    assertEquals(interactiveReport, repo.lastFinalUserReport.value)
                    assertTrue(stack.uiEvents.isEmpty())

                    // Turning Consumer Master Autonomy OFF makes interactive runAiAutopilotRequest read-only
                    // (writes lastFinalUserReport for Q&A, does NOT auto-block, converts fixes into proposals)
                    stack.autonomy.setConsumerAutonomyMasterEnabled(false)
                    repo.upsertDevices(
                        listOf(
                            NetworkDevice(
                                ip = "192.168.1.99",
                                mac = "DE:AD:BE:EF:11:99",
                                hostname = "UnknownBox",
                                isOnline = true,
                                isTrusted = false,
                                openPorts = listOf(PortFinding(5555, "TCP", "ADB"))
                            )
                        ),
                        expectedEpoch = epoch
                    )
                    val rulesBeforeReadOnly = repo.rules.value.size
                    stack.dispatcher.runAiAutopilotRequest("Kiểm tra mạng giúp mình")
                    withTimeout(8_000L) {
                        while (stack.networkSweep.fullSweepBusy.value || stack.dispatcher.aiBusy.value ||
                            repo.lastFinalUserReport.value == interactiveReport
                        ) {
                            delay(25L)
                        }
                    }
                    assertNotEquals(interactiveReport, repo.lastFinalUserReport.value)
                    assertEquals(
                        "Read-only Sense->Propose when Master Autonomy is OFF must NOT auto-add rules",
                        rulesBeforeReadOnly,
                        repo.rules.value.size
                    )
                    assertTrue(
                        "Read-only Q&A must convert pending fixes into AiRepairProposal entries",
                        repo.aiProposals.value.any {
                            it.kind == AiProposalKind.SUGGESTED_FIREWALL_RULE ||
                                it.kind == AiProposalKind.QUARANTINE_STRANGER
                        }
                    )
                } finally {
                    scope.cancel()
                }
            }
        }
    }

    // ==================== TEST 2 (Review Focus #5) ====================

    @Test
    fun foregroundAutoStartSurvivesFgsRestrictionAndDeduplicatesConcurrentCycles() = runBlocking {
        withTestRepo { repo, _ ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val snapA = LocalNetworkSnapshot(
                    isConnected = true,
                    localIp = "192.168.10.15",
                    subnetCidr = "192.168.10.0/24",
                    gatewayIp = "192.168.10.1",
                    gatewayMac = "AA:BB:CC:00:10:01",
                    wifiSsid = "Office_FGS",
                    transportType = "WI-FI"
                )
                repo.updateLocalNetwork(snapA)
                val epoch = repo.currentProfileEpoch()
                repo.setWatchdogRunning(false)
                repo.setWatchdogDesiredEnabled(true)
                repo.updateAiAutoObserver(
                    AiAutoObserverConfig(enabled = true, autonomousStartupSweepEnabled = true)
                )
                repo.updateAiHubConfig(
                    AiHubConfig(
                        slots = listOf(
                            AiProviderSlot(
                                id = "hub-fgs",
                                displayName = "Hub FGS",
                                baseUrl = "https://9r.nobihome.vn/v1",
                                apiKey = "sk-fgs",
                                model = "gpt-4o-mini",
                                enabled = true
                            )
                        ),
                        activeSlotId = "hub-fgs"
                    )
                )

                val refreshGate = CompletableDeferred<Unit>()
                val cloudEntered = CompletableDeferred<Unit>()
                val cloudRelease = CompletableDeferred<Unit>()
                val cloudCallCount = AtomicInteger(0)

                val stack = buildStack(
                    repo = repo,
                    scope = scope,
                    readSnapshot = {
                        refreshGate.await()
                        snapA
                    },
                    watchdogStarterOverride = {
                        throw IllegalStateException("Simulated Android 14+ ForegroundServiceStartNotAllowedException")
                    },
                    callCloudObserver = { _, _, _, _ ->
                        cloudCallCount.incrementAndGet()
                        cloudEntered.complete(Unit)
                        cloudRelease.await()
                        AiNetworkAnalyzer.AiCallResult(
                            success = true,
                            content = "[SEVERITY:INFO]\n[HEADLINE:Mạng văn phòng an toàn]\n[ACTION:Tiếp tục theo dõi]",
                            modelUsed = "gpt-4o-mini"
                        )
                    }
                )

                // Start initial refreshNetworkAndWan (blocked on refreshGate)
                stack.profileCoord.refreshNetworkAndWan(autoScanIfSwitched = false)

                // Calling onAppForegrounded() while FGS throws MUST NOT crash, leaves watchdogRunning=false,
                // and waits for profileCoordinator refresh to settle before starting foreground cycle.
                stack.autonomy.onAppForegrounded()
                stack.autonomy.onAppForegrounded()
                delay(80L)
                assertFalse(repo.watchdogRunning.value)
                assertEquals("Must wait for initial refreshNetworkAndWan to settle", 0, cloudCallCount.get())

                // Release initial refresh -> startup cycle starts and enters cloud call once
                refreshGate.complete(Unit)
                withTimeout(5_000L) { cloudEntered.await() }
                assertEquals(1, cloudCallCount.get())

                // Concurrent Watchdog tick or forced startup cycle for same profile MUST deduplicate via tryAcquireProfileCycle
                val overlapDeferred = async {
                    AiAutonomyOrchestrator.executeCycle(
                        repo = repo,
                        ctx = AiAutonomyOrchestrator.CycleContext(
                            trigger = AiAutonomyOrchestrator.TriggerSource.WATCHDOG_TICK,
                            profileId = repo.activeProfileId.value,
                            profileEpoch = epoch,
                            sessionId = repo.sessionId,
                            forceRun = true
                        )
                    )
                }
                val overlapRes = overlapDeferred.await()
                assertFalse(overlapRes.executed)
                assertEquals("IN_FLIGHT", overlapRes.skippedReason)

                cloudRelease.complete(Unit)
                withTimeout(5_000L) {
                    while (repo.autonomyRuntimeStatus.value.runningCycle ||
                        (repo.activeProfile()?.lastAutonomousCycleMs ?: 0L) == 0L
                    ) {
                        delay(20L)
                    }
                }
                assertEquals(1, cloudCallCount.get())

                // Subsequent onAppForegrounded() within cooldown skips cleanly without re-calling Cloud
                stack.autonomy.onAppForegrounded()
                delay(120L)
                assertEquals(1, cloudCallCount.get())

                // Verify 3-second debounced network switch trigger on ProfileLifecycleCoordinator
                val switchHits = AtomicInteger(0)
                stack.profileCoord.onNetworkSwitchedForAutonomy = { switchHits.incrementAndGet() }
                stack.profileCoord.scheduleAutonomyNetworkSwitchTrigger()
                delay(150L)
                stack.profileCoord.scheduleAutonomyNetworkSwitchTrigger()
                delay(1_500L)
                assertEquals("3s debounce must not fire early", 0, switchHits.get())
                delay(1_800L)
                assertEquals("3s debounce must fire once after settling", 1, switchHits.get())
            } finally {
                scope.cancel()
            }
        }
    }

    // ==================== TEST 3 ====================

    @Test
    fun unifiedFiveTokenUndoReversesRulesPacksPlaybooksAiModelAndMikroTikRestRollback() = runBlocking {
        val currentDns = AtomicReference("192.168.1.1")
        val dnsHistory = Collections.synchronizedList(mutableListOf<String>())
        val rulesDb = Collections.synchronizedList(
            mutableListOf(
                mutableMapOf(
                    ".id" to "*99",
                    "chain" to "input",
                    "protocol" to "tcp",
                    "dst-port" to "8291",
                    "action" to "accept",
                    "comment" to "manual-winbox"
                )
            )
        )
        val seqId = AtomicInteger(10)
        val jsonParser = Json { ignoreUnknownKeys = true }

        withLocalTlsServer(
            handler = { req ->
                when {
                    req.method == "GET" && req.path == "/rest/ip/dns" -> {
                        HttpStubResp(200, body = """{"servers":"${currentDns.get()}"}""")
                    }
                    req.method == "POST" && req.path == "/rest/ip/dns/set" -> {
                        val obj = jsonParser.parseToJsonElement(req.body) as JsonObject
                        val servers = (obj["servers"] as JsonPrimitive).content
                        currentDns.set(servers)
                        dnsHistory += servers
                        HttpStubResp(200, body = """{"servers":"$servers"}""")
                    }
                    req.method == "GET" && req.path == "/rest/ip/firewall/filter" -> {
                        val arr = buildJsonArray {
                            synchronized(rulesDb) {
                                rulesDb.forEach { row ->
                                    add(buildJsonObject { row.forEach { (k, v) -> put(k, v) } })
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
                        HttpStubResp(201, body = buildJsonObject { entry.forEach { (k, v) -> put(k, v) } }.toString())
                    }
                    req.method == "DELETE" && req.path.startsWith("/rest/ip/firewall/filter/") -> {
                        val id = req.path.removePrefix("/rest/ip/firewall/filter/")
                        val removed = synchronized(rulesDb) { rulesDb.removeIf { it[".id"] == id } }
                        if (removed) HttpStubResp(200, body = "") else HttpStubResp(404, body = "{}")
                    }
                    else -> HttpStubResp(404, body = "{}")
                }
            }
        ) { port, _ ->
            withTestRepo { repo, _ ->
                val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
                try {
                    val pinStore = InMemoryTofuPinStore()
                    repo.updateLocalNetwork(
                        LocalNetworkSnapshot(
                            isConnected = true,
                            localIp = "192.168.1.10",
                            subnetCidr = "192.168.1.0/24",
                            gatewayIp = "192.168.1.1",
                            gatewayMac = "AA:BB:CC:00:00:22",
                            wifiSsid = "Undo_WiFi",
                            transportType = "WI-FI"
                        )
                    )
                    val prof = repo.activeProfile()!!
                    val epoch = repo.currentProfileEpoch()
                    val router = RouterProfile(
                        id = "rtr-undo-mk",
                        name = "MikroTik Undo Lab",
                        connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
                        urlOrHost = "https://127.0.0.1:$port",
                        port = port,
                        username = "admin",
                        password = "pw",
                        allowSelfSignedLan = true,
                        networkProfileId = prof.id
                    )
                    assertTrue(repo.saveRouterProfile(router, expectedEpoch = epoch))

                    val stack = buildStack(
                        repo = repo,
                        scope = scope,
                        verifyDnsHealthy = { true },
                        pinStore = pinStore
                    )

                    // 1) APP_FIREWALL_RULE_ID:<id>
                    assertTrue(repo.addFirewallRule(RuleType.BLOCK_IP, "198.51.100.77", "C2 IP", expectedEpoch = epoch))
                    val ruleId = repo.rules.value.first { it.value == "198.51.100.77" }.id
                    stack.networkSweep.shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "act-rule-1",
                            profileId = prof.id,
                            titleVi = "Tự chặn IP 198.51.100.77",
                            undoToken = "APP_FIREWALL_RULE_ID:$ruleId",
                            undoPayload = "198.51.100.77"
                        ),
                        expectedEpoch = epoch
                    )
                    val notifyBeforeRuleUndo = stack.vpnNotifyCount.get()
                    assertTrue(stack.autonomy.undoAutoAction("act-rule-1"))
                    assertFalse(repo.rules.value.any { it.id == ruleId })
                    assertTrue(stack.vpnNotifyCount.get() > notifyBeforeRuleUndo)
                    assertTrue(repo.aiAutoActions.value.first { it.id.endsWith("act-rule-1") }.undone)

                    // 2) PACK_ENABLE:<packId>
                    repo.setShieldPackEnabled(ShieldPackId.MALWARE_C2, true, expectedEpoch = epoch)
                    stack.networkSweep.shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "act-pack-1",
                            profileId = prof.id,
                            titleVi = "Bật gói Chặn Mã độc & C2",
                            undoToken = "PACK_ENABLE:MALWARE_C2",
                            undoPayload = "MALWARE_C2"
                        ),
                        expectedEpoch = epoch
                    )
                    val notifyBeforePackUndo = stack.vpnNotifyCount.get()
                    assertTrue(stack.autonomy.undoAutoAction("act-pack-1"))
                    assertFalse(ShieldPackId.MALWARE_C2 in repo.activeShieldPacks.value)
                    assertTrue(stack.vpnNotifyCount.get() > notifyBeforePackUndo)
                    assertTrue(repo.aiAutoActions.value.first { it.id.endsWith("act-pack-1") }.undone)

                    // 3) PLAYBOOK_RUN:<runId>
                    assertTrue(repo.addFirewallRule(RuleType.BLOCK_DOMAIN, "pb-bad.example", "Playbook rule", expectedEpoch = epoch, origin = "PLAYBOOK"))
                    val pbRuleId = repo.rules.value.first { it.value == "pb-bad.example" }.id
                    val pbRun = PlaybookRunRecord(
                        id = "run-pb-undo-1",
                        playbookId = "pb-c2-scan-pcap",
                        profileId = prof.id,
                        timestampMs = System.currentTimeMillis(),
                        triggerSummary = "C2",
                        actionTaken = "Chặn pb-bad.example",
                        undoPayload = "RULE:$pbRuleId"
                    )
                    repo.recordPlaybookRun(pbRun, expectedEpoch = epoch)
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "act-pb-1",
                            profileId = prof.id,
                            source = "PLAYBOOK",
                            titleVi = "Playbook chặn pb-bad.example",
                            undoToken = "PLAYBOOK_RUN:${pbRun.id}",
                            undoPayload = pbRun.undoPayload
                        ),
                        expectedEpoch = epoch
                    )
                    assertTrue(stack.autonomy.undoAutoAction("act-pb-1"))
                    assertFalse(repo.rules.value.any { it.id == pbRuleId })
                    assertTrue(repo.playbookRuns.value.first { it.id == pbRun.id }.undone)
                    assertTrue(repo.aiAutoActions.value.first { it.id.endsWith("act-pb-1") }.undone)

                    // 4) AI_MODEL_SELECT:<oldModel>
                    repo.updateAiConfig(repo.aiConfig.value.copy(selectedModel = "gpt-4.1", availableModels = listOf("gpt-4o-mini", "gpt-4.1")))
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "act-model-1",
                            profileId = prof.id,
                            titleVi = "Đổi Model AI -> gpt-4.1",
                            undoToken = "AI_MODEL_SELECT:gpt-4o-mini",
                            undoPayload = "gpt-4.1"
                        ),
                        expectedEpoch = epoch
                    )
                    assertTrue(stack.autonomy.undoAutoAction("act-model-1"))
                    assertEquals("gpt-4o-mini", repo.aiConfig.value.selectedModel)
                    assertTrue(repo.aiAutoActions.value.first { it.id.endsWith("act-model-1") }.undone)

                    // 5) ROUTER_ROLLBACK:<actionId> for BOTH DNS:: and DROP_PORT:: over real SSLServerSocket
                    repo.updateWanTelemetry(
                        WanTelemetry(publicIp = "203.0.113.88", dnsIntegrityOk = false, dnsIntegrityNote = "Hijacked DNS"),
                        expectedEpoch = epoch
                    )
                    repo.updateDeepAuditReport(
                        DeepSystemAuditReport(
                            auditedAtMs = System.currentTimeMillis(),
                            upnpIgdReport = UpnpIgdAuditReport(
                                gatewayIp = "192.168.1.1",
                                portMappings = listOf(UpnpPortMapping(3389, "TCP", "192.168.1.30", 3389, true, "RDP")),
                                riskyMappingsCount = 1,
                                auditedAtMs = System.currentTimeMillis()
                            )
                        ),
                        expectedEpoch = epoch
                    )
                    val cycleOutcome = stack.autonomy.runAutonomousCycleIfDue(
                        trigger = AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                        forceRun = true
                    )
                    assertTrue(cycleOutcome.executed)
                    assertEquals("1.1.1.1,8.8.8.8", currentDns.get())
                    assertEquals(2, rulesDb.size)

                    val dnsAction = repo.aiAutoActions.value.firstOrNull {
                        it.undoToken.startsWith("ROUTER_ROLLBACK:") && it.undoPayload.startsWith("DNS::")
                    }
                    val dropAction = repo.aiAutoActions.value.firstOrNull {
                        it.undoToken.startsWith("ROUTER_ROLLBACK:") && it.undoPayload.startsWith("DROP_PORT::")
                    }
                    assertNotNull("Expected ROUTER_ROLLBACK DNS action", dnsAction)
                    assertNotNull("Expected ROUTER_ROLLBACK DROP_PORT action", dropAction)

                    assertTrue(stack.autonomy.undoAutoAction(dnsAction!!.id))
                    assertEquals("192.168.1.1", currentDns.get())
                    assertEquals(listOf("1.1.1.1,8.8.8.8", "192.168.1.1"), dnsHistory)
                    assertTrue(repo.aiAutoActions.value.first { it.id == dnsAction.id }.undone)

                    // Also verify direct performRollbackByUndoToken works for DROP_PORT via AiCommandOsDispatcher
                    assertTrue(stack.autonomy.undoAutoAction(dropAction!!.id))
                    assertEquals(listOf("*99"), rulesDb.map { it[".id"] })
                    assertTrue(repo.aiAutoActions.value.first { it.id == dropAction.id }.undone)
                    assertTrue(stack.toasts.any { it.contains("Hoàn tác", true) || it.contains("hoàn tác", true) || it.contains("Đã", true) })
                } finally {
                    scope.cancel()
                }
            }
        }
    }

    // ==================== TEST 4 ====================

    @Test
    fun consumerMasterSwitchAndItProIndependentWatchdogOptOutAndKeylessAiObserver() = runBlocking {
        val store = InMemorySentinelStateStore()
        withTestRepo(store) { repo1, _ ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                repo1.updateLocalNetwork(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        localIp = "192.168.1.10",
                        subnetCidr = "192.168.1.0/24",
                        gatewayIp = "192.168.1.1",
                        gatewayMac = "AA:BB:CC:00:00:33",
                        wifiSsid = "Consumer_Pro_Net",
                        transportType = "WI-FI"
                    )
                )
                assertFalse("Precondition: zero API keys configured", repo1.isAiConfigured())

                val stack = buildStack(repo1, scope)

                // 1) Keyless AI_OBSERVER toggle via ToolboxDiagnosticsController & Dispatcher/Autonomy
                val offSvc = stack.toolbox.setServiceStateIdempotent("AI_OBSERVER", "OFF")
                assertTrue(offSvc.first)
                assertFalse(repo1.aiAutoObserver.value.enabled)

                val onSvc = stack.toolbox.setServiceStateIdempotent("AI_OBSERVER", "ON")
                assertTrue("AI_OBSERVER ON must succeed WITHOUT API key", onSvc.first)
                assertTrue(repo1.aiAutoObserver.value.enabled)

                stack.dispatcher.toggleAiAutoObserver(false)
                assertFalse(repo1.aiAutoObserver.value.enabled)
                stack.dispatcher.toggleAiAutoObserver(true)
                assertTrue("toggleAiAutoObserver(true) must succeed WITHOUT API key", repo1.aiAutoObserver.value.enabled)
                assertTrue(repo1.aiAutoObserver.value.userCustomizedAutonomy)
                withTimeout(5_000L) {
                    while ((repo1.activeProfile()?.lastAutonomousCycleMs ?: 0L) == 0L) {
                        delay(20L)
                    }
                }
                assertEquals("OFFLINE_BRAIN", repo1.autonomyRuntimeStatus.value.engineMode)

                // 2) IT Pro independent Watchdog pause persists & is respected by onAppForegrounded()
                repo1.setWatchdogRunning(true)
                val startsBeforeOptOut = stack.watchdogStartCalls.get()
                stack.toolbox.toggleWatchdogService()
                assertFalse(repo1.watchdogRunning.value)
                assertFalse(repo1.watchdogDesiredEnabled.value)

                repo1.flushPersistenceSync()

                // Simulate cold reload on same state store -> watchdogDesiredEnabled=false persists
                withTestRepo(store) { repo2, _ ->
                    assertFalse(repo2.watchdogDesiredEnabled.value)
                    val scope2 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
                    try {
                        val stack2 = buildStack(repo2, scope2)
                        stack2.autonomy.onAppForegrounded()
                        delay(150L)
                        assertEquals("onAppForegrounded must NOT force-restart paused Watchdog", 0, stack2.watchdogStartCalls.get())
                        assertFalse(repo2.watchdogRunning.value)

                        // 3) Consumer Master Switch OFF -> pauses autonomy + Watchdog + runtime status
                        stack2.autonomy.setConsumerAutonomyMasterEnabled(false)
                        assertFalse(repo2.aiAutoObserver.value.enabled)
                        assertFalse(repo2.aiAutoObserver.value.aiAutoFixSafeEnabled)
                        assertTrue(repo2.aiAutoObserver.value.userCustomizedAutonomy)
                        assertFalse(repo2.watchdogDesiredEnabled.value)
                        assertFalse(repo2.autonomyRuntimeStatus.value.active)
                        assertEquals("PAUSED", repo2.autonomyRuntimeStatus.value.engineMode)

                        // Consumer Master Switch ON -> enables autonomy + Watchdog + OFFLINE_BRAIN + startup cycle
                        stack2.autonomy.setConsumerAutonomyMasterEnabled(true)
                        assertTrue(repo2.aiAutoObserver.value.enabled)
                        assertTrue(repo2.aiAutoObserver.value.aiAutoFixSafeEnabled)
                        assertTrue(repo2.watchdogDesiredEnabled.value)
                        assertTrue(stack2.watchdogStartCalls.get() >= 1)
                        assertTrue(repo2.autonomyRuntimeStatus.value.active)
                        assertEquals("OFFLINE_BRAIN", repo2.autonomyRuntimeStatus.value.engineMode)
                        withTimeout(5_000L) {
                            while ((repo2.activeProfile()?.lastAutonomousCycleMs ?: 0L) == 0L) {
                                delay(20L)
                            }
                        }
                    } finally {
                        scope2.cancel()
                    }
                }
                assertEquals(startsBeforeOptOut, stack.watchdogStartCalls.get())
            } finally {
                scope.cancel()
            }
        }
    }

    // ==================== TEST 5 ====================

    @Test
    fun approveHighImpactProposalEnforcesSessionProfileEpochFailClosed() = runBlocking {
        withTestRepo { repo, _ ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                repo.updateLocalNetwork(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        localIp = "192.168.1.10",
                        subnetCidr = "192.168.1.0/24",
                        gatewayIp = "192.168.1.1",
                        gatewayMac = "AA:BB:CC:00:00:44",
                        wifiSsid = "EpochGate_WiFi",
                        transportType = "WI-FI"
                    )
                )
                val prof = repo.activeProfile()!!
                val epoch = repo.currentProfileEpoch()
                repo.setBiometricLock(true)

                val stack = buildStack(repo, scope)

                val hiCmd = AiAppCommand(
                    id = "cmd-hi-shield",
                    target = AiAppCommandTarget.DISABLE_SECURITY_SHIELD,
                    action = "DISABLE",
                    payload = "BIOMETRIC",
                    description = "Tắt khóa sinh trắc học",
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    requiresExplicitConfirm = true,
                    sessionId = repo.sessionId,
                    profileId = prof.id,
                    profileEpoch = epoch
                )
                repo.enqueuePendingHighRiskCommand(hiCmd, expectedEpoch = epoch)

                val hiProposal = AiRepairProposal(
                    id = "prop-hi-app",
                    dedupKey = "HI_APP:DISABLE_SECURITY_SHIELD",
                    profileId = prof.id,
                    kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                    severity = AlertSeverity.CRITICAL,
                    titleVi = "Tắt khóa sinh trắc học",
                    reasonVi = "Yêu cầu xác nhận",
                    actionLabelVi = "Xác nhận chạy",
                    requiresBiometric = true,
                    isHighImpact = true,
                    appCommand = hiCmd,
                    sessionId = repo.sessionId,
                    profileEpoch = epoch
                )
                assertTrue(repo.upsertAiProposal(hiProposal, expectedEpoch = epoch))
                val stored = repo.aiProposals.value.first { it.dedupKey == "HI_APP:DISABLE_SECURITY_SHIELD" }

                // 1. Mismatched sessionId -> reject fail-closed + audit
                val auditBefore = repo.aiCommandAuditLogs.value.size
                stack.autonomy.approveRepairProposal(stored.copy(sessionId = "wrong-session"))
                assertTrue("Biometric lock must remain enabled after wrong sessionId", repo.biometricLockEnabled.value)
                assertEquals(auditBefore + 1, repo.aiCommandAuditLogs.value.size)
                assertFalse(repo.aiCommandAuditLogs.value.first().success)
                assertTrue(repo.aiProposals.value.any { it.id == stored.id })

                // 2. Mismatched profileId -> reject fail-closed
                stack.autonomy.approveRepairProposal(stored.copy(profileId = "other-profile"))
                assertTrue(repo.biometricLockEnabled.value)
                assertEquals(auditBefore + 2, repo.aiCommandAuditLogs.value.size)

                // 3. Mismatched profileEpoch -> reject fail-closed
                stack.autonomy.approveRepairProposal(stored.copy(profileEpoch = epoch + 99L))
                assertTrue(repo.biometricLockEnabled.value)
                assertEquals(auditBefore + 3, repo.aiCommandAuditLogs.value.size)

                // 4. Exact matching identity -> executes confirmed, records AiAutoActionRecord, resolves proposal
                stack.autonomy.approveRepairProposal(stored)
                withTimeout(5_000L) {
                    while (repo.biometricLockEnabled.value || repo.aiProposals.value.any { it.id == stored.id }) {
                        delay(20L)
                    }
                }
                assertFalse(repo.biometricLockEnabled.value)
                assertTrue(repo.aiAutoActions.value.any { it.source == "USER_APPROVED" && it.undoToken.isNotBlank() })
                assertTrue(repo.pendingHighRiskCommands.value.none { it.id == hiCmd.id })

                // 5. Also verify non-high-impact proposals: OPEN_MODEM_BROWSER LAN allowlist, SUGGESTED_FIREWALL_RULE, ENABLE_VPN_SHIELD
                val vpnProp = AiRepairProposal(
                    id = "prop-vpn",
                    dedupKey = "VPN_SHIELD:ENABLE",
                    profileId = prof.id,
                    kind = AiProposalKind.ENABLE_VPN_SHIELD,
                    severity = AlertSeverity.HIGH,
                    titleVi = "Bật VPN",
                    reasonVi = "Cần bật Full DPI",
                    actionLabelVi = "Bật ngay",
                    targetMode = VpnInspectionMode.FULL_DPI
                )
                val browserPropValid = AiRepairProposal(
                    id = "prop-modem-ok",
                    dedupKey = "OPEN_MODEM_BROWSER:http://192.168.1.1",
                    profileId = prof.id,
                    kind = AiProposalKind.OPEN_MODEM_BROWSER,
                    severity = AlertSeverity.WARNING,
                    titleVi = "Mở Modem",
                    reasonVi = "Mở trang quản trị",
                    actionLabelVi = "Mở Modem",
                    targetUrl = "http://192.168.1.1"
                )
                val browserPropEvil = AiRepairProposal(
                    id = "prop-modem-evil",
                    dedupKey = "OPEN_MODEM_BROWSER:https://evil.example",
                    profileId = prof.id,
                    kind = AiProposalKind.OPEN_MODEM_BROWSER,
                    severity = AlertSeverity.WARNING,
                    titleVi = "Evil URL",
                    reasonVi = "External",
                    actionLabelVi = "Open",
                    targetUrl = "https://evil.example"
                )
                assertTrue(repo.upsertAiProposal(vpnProp, expectedEpoch = epoch))
                assertTrue(repo.upsertAiProposal(browserPropValid, expectedEpoch = epoch))
                assertTrue(repo.upsertAiProposal(browserPropEvil, expectedEpoch = epoch))

                val requestedModes = mutableListOf<VpnInspectionMode>()
                val openedUrls = mutableListOf<String>()

                stack.autonomy.approveRepairProposal(
                    repo.aiProposals.value.first { it.dedupKey == "VPN_SHIELD:ENABLE" },
                    onRequestVpn = { requestedModes += it }
                )
                assertEquals(listOf(VpnInspectionMode.FULL_DPI), requestedModes)
                assertTrue(
                    "Wave 5 keeps ENABLE_VPN_SHIELD PENDING until VPN actually enters running state",
                    repo.aiProposals.value.any { it.dedupKey == "VPN_SHIELD:ENABLE" && it.status == AiProposalStatus.PENDING }
                )
                repo.setVpnMode(VpnInspectionMode.FULL_DPI)
                repo.setVpnRunning(true)
                assertTrue(repo.aiProposals.value.none { it.dedupKey == "VPN_SHIELD:ENABLE" })
                repo.setVpnRunning(false)

                stack.autonomy.approveRepairProposal(
                    repo.aiProposals.value.first { it.dedupKey == "OPEN_MODEM_BROWSER:http://192.168.1.1" },
                    onOpenModemBrowser = { openedUrls += it }
                )
                assertEquals(listOf("http://192.168.1.1"), openedUrls)
                assertTrue(repo.aiProposals.value.none { it.dedupKey == "OPEN_MODEM_BROWSER:http://192.168.1.1" })

                stack.autonomy.approveRepairProposal(
                    repo.aiProposals.value.first { it.dedupKey == "OPEN_MODEM_BROWSER:https://evil.example" },
                    onOpenModemBrowser = { openedUrls += it }
                )
                assertEquals(1, openedUrls.size)
                assertTrue(repo.aiProposals.value.any { it.dedupKey == "OPEN_MODEM_BROWSER:https://evil.example" })

                // 6. Verify SUGGESTED_FIREWALL_RULE & QUARANTINE_STRANGER approval paths
                val suggestProp = AiRepairProposal(
                    id = "prop-suggest-domain",
                    dedupKey = "SUGGEST_RULE:BLOCK_DOMAIN:bad-advisory.example",
                    profileId = prof.id,
                    kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                    severity = AlertSeverity.HIGH,
                    titleVi = "Chặn bad-advisory.example",
                    reasonVi = "Phát hiện lúc tư vấn",
                    actionLabelVi = "Chặn ngay",
                    suggestedRule = AiSuggestedRule(RuleType.BLOCK_DOMAIN, "bad-advisory.example", "Phát hiện lúc tư vấn")
                )
                val strangerApproveProp = AiRepairProposal(
                    id = "prop-stranger-77",
                    dedupKey = "STRANGER:192.168.1.77",
                    profileId = prof.id,
                    kind = AiProposalKind.QUARANTINE_STRANGER,
                    severity = AlertSeverity.HIGH,
                    titleVi = "Thiết bị lạ 192.168.1.77",
                    reasonVi = "Chưa tin cậy",
                    actionLabelVi = "Chặn ngay",
                    targetDeviceIp = "192.168.1.77"
                )
                assertTrue(repo.upsertAiProposal(suggestProp, expectedEpoch = epoch))
                assertTrue(repo.upsertAiProposal(strangerApproveProp, expectedEpoch = epoch))

                stack.autonomy.approveRepairProposal(repo.aiProposals.value.first { it.dedupKey == "SUGGEST_RULE:BLOCK_DOMAIN:bad-advisory.example" })
                assertTrue(repo.rules.value.any { it.type == RuleType.BLOCK_DOMAIN && it.value == "bad-advisory.example" })
                assertTrue(repo.aiProposals.value.none { it.dedupKey == "SUGGEST_RULE:BLOCK_DOMAIN:bad-advisory.example" })

                stack.autonomy.approveRepairProposal(repo.aiProposals.value.first { it.dedupKey == "STRANGER:192.168.1.77" })
                assertTrue(repo.rules.value.any { it.type == RuleType.BLOCK_IP && it.value == "192.168.1.77" })
                assertTrue(repo.aiProposals.value.none { it.dedupKey == "STRANGER:192.168.1.77" })
                assertTrue(repo.aiProposals.value.any { it.kind == AiProposalKind.ENABLE_VPN_SHIELD })

                // 7. Verify HIGH_RISK_ROUTER_ACTION fail-closed session/profile/epoch + real execution
                val isoAct = AiRouterAction(
                    id = "act-rtr-iso",
                    target = RouterCommandTarget.LOCAL_DPI_RULE,
                    action = "BLOCK_DOMAIN",
                    payload = "router-hi-test.example",
                    description = "Chặn domain từ Router action",
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    sessionId = repo.sessionId,
                    profileId = prof.id,
                    profileEpoch = epoch
                )
                val hiRouterProp = AiRepairProposal(
                    id = "prop-hi-rtr",
                    dedupKey = "HI_RTR:LOCAL_DPI_RULE:router-hi-test.example",
                    profileId = prof.id,
                    kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                    severity = AlertSeverity.HIGH,
                    titleVi = "Áp dụng luật High Risk",
                    reasonVi = "Cần xác nhận",
                    actionLabelVi = "Xác nhận chạy",
                    requiresBiometric = true,
                    isHighImpact = true,
                    routerAction = isoAct,
                    sessionId = repo.sessionId,
                    profileEpoch = epoch
                )
                assertTrue(repo.upsertAiProposal(hiRouterProp, expectedEpoch = epoch))
                val storedRtr = repo.aiProposals.value.first { it.dedupKey == "HI_RTR:LOCAL_DPI_RULE:router-hi-test.example" }

                stack.autonomy.approveRepairProposal(storedRtr.copy(profileEpoch = epoch + 5L))
                assertFalse(repo.rules.value.any { it.value == "router-hi-test.example" })
                assertTrue(repo.aiProposals.value.any { it.id == storedRtr.id })

                stack.autonomy.approveRepairProposal(storedRtr)
                withTimeout(5_000L) {
                    while (repo.aiProposals.value.any { it.id == storedRtr.id }) {
                        delay(20L)
                    }
                }
                assertTrue(repo.rules.value.any { it.type == RuleType.BLOCK_DOMAIN && it.value == "router-hi-test.example" })
            } finally {
                scope.cancel()
            }
        }
    }

    // ==================== TEST 6 ====================

    @Test
    fun secondaryActionOnStrangerProposalMarksDeviceTrustedAndResolvesProposal() = runBlocking {
        withTestRepo { repo, _ ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                repo.updateLocalNetwork(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        localIp = "192.168.1.10",
                        subnetCidr = "192.168.1.0/24",
                        gatewayIp = "192.168.1.1",
                        gatewayMac = "AA:BB:CC:00:00:55",
                        wifiSsid = "Trust_WiFi",
                        transportType = "WI-FI"
                    )
                )
                val prof = repo.activeProfile()!!
                val epoch = repo.currentProfileEpoch()

                repo.upsertDevices(
                    listOf(
                        NetworkDevice(
                            ip = "192.168.1.44",
                            mac = "DE:AD:BE:EF:00:44",
                            hostname = "FamilyTablet",
                            isOnline = true,
                            isTrusted = false
                        )
                    ),
                    expectedEpoch = epoch
                )
                val strangerProp = AiRepairProposal(
                    id = "prop-stranger-44",
                    dedupKey = "STRANGER:192.168.1.44",
                    profileId = prof.id,
                    kind = AiProposalKind.QUARANTINE_STRANGER,
                    severity = AlertSeverity.HIGH,
                    titleVi = "Thiết bị lạ trong LAN: FamilyTablet",
                    reasonVi = "Phát hiện thiết bị chưa tin cậy",
                    actionLabelVi = "Chặn ngay",
                    secondaryLabelVi = "Là máy nhà mình",
                    targetDeviceIp = "192.168.1.44"
                )
                assertTrue(repo.upsertAiProposal(strangerProp, expectedEpoch = epoch))
                val stored = repo.aiProposals.value.first { it.dedupKey == "STRANGER:192.168.1.44" }

                val stack = buildStack(repo, scope)
                stack.autonomy.secondaryActionRepairProposal(stored)

                assertTrue(repo.devices.value.first { it.ip == "192.168.1.44" }.isTrusted)
                assertTrue(repo.aiProposals.value.none { it.id == stored.id })
                assertFalse(repo.rules.value.any { it.type == RuleType.BLOCK_IP && it.value == "192.168.1.44" })
                assertTrue(stack.toasts.any { it == "Đã đánh dấu là máy nhà mình" })

                // Also verify dismissRepairProposal suppresses proposal
                val ruleProp = AiRepairProposal(
                    id = "prop-dismiss-1",
                    dedupKey = "SUGGEST_RULE:BLOCK_IP:45.0.0.0/8",
                    profileId = prof.id,
                    kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                    severity = AlertSeverity.HIGH,
                    titleVi = "Dải rộng",
                    reasonVi = "Thủ công",
                    actionLabelVi = "Chặn ngay",
                    suggestedRule = AiSuggestedRule(RuleType.BLOCK_IP, "45.0.0.0/8", "Broad")
                )
                assertTrue(repo.upsertAiProposal(ruleProp, expectedEpoch = epoch))
                val storedRuleProp = repo.aiProposals.value.first { it.dedupKey == "SUGGEST_RULE:BLOCK_IP:45.0.0.0/8" }
                stack.autonomy.dismissRepairProposal(storedRuleProp.id)
                assertTrue(repo.aiProposals.value.none { it.id == storedRuleProp.id })
            } finally {
                scope.cancel()
            }
        }
    }

    // ==================== TEST 7 (Fix Round 1 • Important #1) ====================

    @Test
    fun coldStartPreHydrationOnAppForegroundedRespectsPersistedOptOutsAndNeverForceStartsWatchdog() = runBlocking {
        // Subcase A: watchdogDesiredEnabled = false persisted on disk, aiAutoObserver.enabled = true
        val storeA = InMemorySentinelStateStore()
        withTestRepo(storeA) { seedA, _ ->
            seedA.setWatchdogDesiredEnabled(false)
            seedA.updateAiAutoObserver(AiAutoObserverConfig(enabled = true, autonomousStartupSweepEnabled = true))
            seedA.flushPersistenceSync()
        }
        val stateDirA = Files.createTempDirectory("ns_v31_coldA_state_").toFile()
        val vaultDirA = Files.createTempDirectory("ns_v31_coldA_vault_").toFile()
        val scopeA = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val delayedA = DelayedLoadStateStore(storeA)
            val repoColdA = SentinelRepository(
                stateDir = stateDirA,
                vault = CredentialVault(vaultDirProvider = { vaultDirA }, keyProvider = FakeVaultKeyProvider()),
                stateStore = delayedA,
                fastPrefs = InMemoryFastPrefs()
            )
            assertTrue("Repo must start hydration loadSnapshot()", delayedA.loadEntered.await(5, TimeUnit.SECONDS))
            assertFalse("Repo must still be unhydrated before release", repoColdA.isHydrated.value)

            val stackA = buildStack(repoColdA, scopeA)
            stackA.autonomy.onAppForegrounded()
            stackA.autonomy.onAppForegrounded()
            assertEquals("Pre-hydration onAppForegrounded must NOT force-start Watchdog", 0, stackA.watchdogStartCalls.get())

            delayedA.releaseLoad.countDown()
            repoColdA.awaitHydrated()
            delay(250L)

            assertFalse(repoColdA.watchdogDesiredEnabled.value)
            assertEquals("Post-hydration must honor persisted watchdogDesiredEnabled=false", 0, stackA.watchdogStartCalls.get())
            assertFalse(repoColdA.watchdogRunning.value)
        } finally {
            scopeA.cancel()
            stateDirA.deleteRecursively()
            vaultDirA.deleteRecursively()
        }

        // Subcase B: aiAutoObserver.enabled = false persisted on disk, watchdogDesiredEnabled = true
        val storeB = InMemorySentinelStateStore()
        withTestRepo(storeB) { seedB, _ ->
            seedB.setWatchdogDesiredEnabled(true)
            seedB.updateAiAutoObserver(AiAutoObserverConfig(enabled = false, autonomousStartupSweepEnabled = true))
            seedB.flushPersistenceSync()
        }
        val stateDirB = Files.createTempDirectory("ns_v31_coldB_state_").toFile()
        val vaultDirB = Files.createTempDirectory("ns_v31_coldB_vault_").toFile()
        val scopeB = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val delayedB = DelayedLoadStateStore(storeB)
            val repoColdB = SentinelRepository(
                stateDir = stateDirB,
                vault = CredentialVault(vaultDirProvider = { vaultDirB }, keyProvider = FakeVaultKeyProvider()),
                stateStore = delayedB,
                fastPrefs = InMemoryFastPrefs()
            )
            assertTrue(delayedB.loadEntered.await(5, TimeUnit.SECONDS))
            assertFalse(repoColdB.isHydrated.value)

            val stackB = buildStack(repoColdB, scopeB)
            stackB.autonomy.onAppForegrounded()
            assertEquals("Pre-hydration onAppForegrounded must NOT start Watchdog when Observer opted out", 0, stackB.watchdogStartCalls.get())

            delayedB.releaseLoad.countDown()
            repoColdB.awaitHydrated()
            delay(250L)

            assertFalse(repoColdB.aiAutoObserver.value.enabled)
            assertEquals(0, stackB.watchdogStartCalls.get())
            assertNull(repoColdB.aiExecutiveVerdict.value)
        } finally {
            scopeB.cancel()
            stateDirB.deleteRecursively()
            vaultDirB.deleteRecursively()
        }

        // Subcase C: Both enabled = true -> Watchdog starts ONCE post-hydration (never pre-hydration)
        val storeC = InMemorySentinelStateStore()
        withTestRepo(storeC) { seedC, _ ->
            seedC.setWatchdogDesiredEnabled(true)
            seedC.updateAiAutoObserver(AiAutoObserverConfig(enabled = true, autonomousStartupSweepEnabled = true))
            seedC.flushPersistenceSync()
        }
        val stateDirC = Files.createTempDirectory("ns_v31_coldC_state_").toFile()
        val vaultDirC = Files.createTempDirectory("ns_v31_coldC_vault_").toFile()
        val scopeC = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val delayedC = DelayedLoadStateStore(storeC)
            val repoColdC = SentinelRepository(
                stateDir = stateDirC,
                vault = CredentialVault(vaultDirProvider = { vaultDirC }, keyProvider = FakeVaultKeyProvider()),
                stateStore = delayedC,
                fastPrefs = InMemoryFastPrefs()
            )
            assertTrue(delayedC.loadEntered.await(5, TimeUnit.SECONDS))
            assertFalse(repoColdC.isHydrated.value)

            val stackC = buildStack(repoColdC, scopeC)
            stackC.autonomy.onAppForegrounded()
            assertEquals(0, stackC.watchdogStartCalls.get())

            delayedC.releaseLoad.countDown()
            withTimeout(5_000L) {
                while (stackC.watchdogStartCalls.get() == 0) {
                    delay(20L)
                }
            }
            assertEquals(1, stackC.watchdogStartCalls.get())
            assertTrue(repoColdC.watchdogRunning.value)
        } finally {
            scopeC.cancel()
            stateDirC.deleteRecursively()
            vaultDirC.deleteRecursively()
        }
    }

    // ==================== TEST 8 (Fix Round 1 • Important #2) ====================

    @Test
    fun persistedNonHighImpactProposalsReStampAfterRestartWhileDoubleTapAndHighImpactStayGuarded() = runBlocking {
        // Part A: Rapid double-tap on HIGH_RISK_APP_COMMAND and HIGH_RISK_ROUTER_ACTION executes at most ONCE
        val appCmdEntered = CompletableDeferred<Unit>()
        val appCmdRelease = CompletableDeferred<Unit>()
        val appCmdExecCount = AtomicInteger(0)

        val routerPutEntered = CountDownLatch(1)
        val routerPutRelease = CountDownLatch(1)
        val routerPutExecCount = AtomicInteger(0)

        withLocalTlsServer(
            handler = { req ->
                when {
                    req.method == "PUT" && req.path == "/rest/ip/firewall/filter" -> {
                        routerPutExecCount.incrementAndGet()
                        routerPutEntered.countDown()
                        routerPutRelease.await(5, TimeUnit.SECONDS)
                        HttpStubResp(
                            201,
                            body = """{".id":"*55","chain":"input","protocol":"tcp","dst-port":"23","action":"drop","comment":"ai-drop"}"""
                        )
                    }
                    req.method == "GET" && req.path == "/rest/ip/firewall/filter" -> HttpStubResp(200, body = "[]")
                    else -> HttpStubResp(200, body = "{}")
                }
            }
        ) { port, _ ->
            withTestRepo { repo, _ ->
                val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
                try {
                    repo.updateLocalNetwork(
                        LocalNetworkSnapshot(
                            isConnected = true,
                            localIp = "192.168.1.10",
                            subnetCidr = "192.168.1.0/24",
                            gatewayIp = "192.168.1.1",
                            gatewayMac = "AA:BB:CC:00:00:77",
                            wifiSsid = "DoubleTap_WiFi",
                            transportType = "WI-FI"
                        )
                    )
                    val prof = repo.activeProfile()!!
                    val epoch = repo.currentProfileEpoch()
                    val pinStore = InMemoryTofuPinStore()
                    assertTrue(
                        repo.saveRouterProfile(
                            RouterProfile(
                                id = "rtr-dt-mk",
                                name = "MikroTik DoubleTap",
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

                    val stack = buildStack(repo, scope, pinStore = pinStore)
                    val gatedAutonomy = AutonomyCoordinator(
                        repo = repo,
                        scope = scope,
                        profileCoordinator = stack.profileCoord,
                        networkSweep = stack.networkSweep,
                        routerOps = stack.routerOps,
                        toolbox = stack.toolbox,
                        fleetSync = stack.fleetSync,
                        pinStore = pinStore,
                        executeConfirmedHighRiskAppCommand = { cmd, ep ->
                            appCmdExecCount.incrementAndGet()
                            appCmdEntered.complete(Unit)
                            appCmdRelease.await()
                            stack.dispatcher.executeConfirmedHighRiskCommand(cmd, ep)
                        }
                    )

                    val appCmd = AiAppCommand(
                        id = "cmd-dt-1",
                        target = AiAppCommandTarget.APP_FIREWALL_RULE,
                        action = "BLOCK_DOMAIN",
                        payload = "doubletap-app.example",
                        description = "Chặn domain double tap",
                        riskLevel = CommandRiskLevel.MODERATE,
                        requiresExplicitConfirm = false,
                        sessionId = repo.sessionId,
                        profileId = prof.id,
                        profileEpoch = epoch
                    )
                    val appProp = AiRepairProposal(
                        id = "prop-dt-app",
                        dedupKey = "APP:DT",
                        profileId = prof.id,
                        kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                        severity = AlertSeverity.WARNING,
                        titleVi = "Áp dụng luật double-tap",
                        reasonVi = "Test",
                        actionLabelVi = "Áp dụng",
                        isHighImpact = false,
                        appCommand = appCmd
                    )
                    assertTrue(repo.upsertAiProposal(appProp, expectedEpoch = epoch))
                    val storedApp = repo.aiProposals.value.first { it.dedupKey == "APP:DT" }

                    // Rapid double-tap while first execution is suspended
                    gatedAutonomy.approveRepairProposal(storedApp)
                    withTimeout(5_000L) { appCmdEntered.await() }
                    gatedAutonomy.approveRepairProposal(storedApp)
                    delay(80L)
                    assertEquals("Double-tap must execute app command at most ONCE", 1, appCmdExecCount.get())
                    appCmdRelease.complete(Unit)
                    gatedAutonomy.awaitProposalExecJob()?.join()
                    assertTrue(repo.aiProposals.value.none { it.id == storedApp.id })
                    assertEquals(1, appCmdExecCount.get())
                    assertTrue(repo.rules.value.any { it.value == "doubletap-app.example" })

                    // Rapid double-tap on HIGH_RISK_ROUTER_ACTION over real SSLServerSocket
                    val rtrAct = AiRouterAction(
                        id = "act-dt-rtr",
                        target = RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT,
                        action = "ADD",
                        payload = "tcp:23:input",
                        description = "Tắt Telnet double tap",
                        riskLevel = CommandRiskLevel.MODERATE,
                        sessionId = repo.sessionId,
                        profileId = prof.id,
                        profileEpoch = epoch
                    )
                    val rtrProp = AiRepairProposal(
                        id = "prop-dt-rtr",
                        dedupKey = "RTR:DT",
                        profileId = prof.id,
                        kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Tắt Telnet 23",
                        reasonVi = "Test",
                        actionLabelVi = "Áp dụng",
                        isHighImpact = false,
                        routerAction = rtrAct
                    )
                    assertTrue(repo.upsertAiProposal(rtrProp, expectedEpoch = epoch))
                    val storedRtr = repo.aiProposals.value.first { it.dedupKey == "RTR:DT" }

                    gatedAutonomy.approveRepairProposal(storedRtr)
                    assertTrue(routerPutEntered.await(5, TimeUnit.SECONDS))
                    gatedAutonomy.approveRepairProposal(storedRtr)
                    delay(80L)
                    assertEquals("Double-tap must execute router action at most ONCE", 1, routerPutExecCount.get())
                    routerPutRelease.countDown()
                    withTimeout(5_000L) {
                        while (repo.aiProposals.value.any { it.id == storedRtr.id }) delay(20L)
                    }
                    assertEquals(1, routerPutExecCount.get())
                } finally {
                    routerPutRelease.countDown()
                    scope.cancel()
                }
            }
        }

        // Part B: Persisted non-high-impact proposals succeed after simulated restart, while high-impact stays fail-closed
        val sharedStore = InMemorySentinelStateStore()
        lateinit var oldSessionId: String
        var oldEpoch = 0L
        lateinit var savedProfId: String
        lateinit var oldHiSnapshot: AiRepairProposal

        withTestRepo(sharedStore) { repo1, _ ->
            repo1.updateLocalNetwork(
                LocalNetworkSnapshot(
                    isConnected = true,
                    localIp = "192.168.1.10",
                    subnetCidr = "192.168.1.0/24",
                    gatewayIp = "192.168.1.1",
                    gatewayMac = "AA:BB:CC:00:00:88",
                    wifiSsid = "RestartPersist_WiFi",
                    transportType = "WI-FI"
                )
            )
            savedProfId = repo1.activeProfileId.value
            oldSessionId = repo1.sessionId
            oldEpoch = repo1.currentProfileEpoch()
            repo1.setBiometricLock(true)

            val nonHiApp = AiRepairProposal(
                id = "prop-persist-app",
                dedupKey = "PERSIST_APP:NON_HI",
                profileId = savedProfId,
                kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                severity = AlertSeverity.WARNING,
                titleVi = "Luật chặn từ phiên trước",
                reasonVi = "Non high-impact persisted",
                actionLabelVi = "Áp dụng",
                isHighImpact = false,
                appCommand = AiAppCommand(
                    id = "cmd-persist-nonhi",
                    target = AiAppCommandTarget.APP_FIREWALL_RULE,
                    action = "BLOCK_DOMAIN",
                    payload = "persisted-app-nonhi.example",
                    description = "Chặn domain persisted",
                    riskLevel = CommandRiskLevel.MODERATE,
                    requiresExplicitConfirm = false,
                    sessionId = oldSessionId,
                    profileId = savedProfId,
                    profileEpoch = oldEpoch
                ),
                sessionId = oldSessionId,
                profileEpoch = oldEpoch
            )
            val nonHiRtr = AiRepairProposal(
                id = "prop-persist-rtr",
                dedupKey = "PERSIST_RTR:NON_HI",
                profileId = savedProfId,
                kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                severity = AlertSeverity.WARNING,
                titleVi = "Luật DPI từ Router action phiên trước",
                reasonVi = "Non high-impact router persisted",
                actionLabelVi = "Áp dụng",
                isHighImpact = false,
                routerAction = AiRouterAction(
                    id = "act-persist-nonhi",
                    target = RouterCommandTarget.LOCAL_DPI_RULE,
                    action = "BLOCK_DOMAIN",
                    payload = "persisted-rtr-nonhi.example",
                    description = "Luật DPI persisted",
                    riskLevel = CommandRiskLevel.MODERATE,
                    sessionId = oldSessionId,
                    profileId = savedProfId,
                    profileEpoch = oldEpoch
                ),
                sessionId = oldSessionId,
                profileEpoch = oldEpoch
            )
            val oldHiCmd = AiAppCommand(
                id = "cmd-stale-hi",
                target = AiAppCommandTarget.DISABLE_SECURITY_SHIELD,
                action = "DISABLE",
                payload = "BIOMETRIC",
                description = "Tắt khóa cũ",
                riskLevel = CommandRiskLevel.HIGH_IMPACT,
                requiresExplicitConfirm = true,
                sessionId = oldSessionId,
                profileId = savedProfId,
                profileEpoch = oldEpoch
            )
            val hiPropBeforeRestart = AiRepairProposal(
                id = "prop-stale-hi-app",
                dedupKey = "STALE_HI:APP",
                profileId = savedProfId,
                kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                severity = AlertSeverity.CRITICAL,
                titleVi = "Tắt khóa bảo mật cũ",
                reasonVi = "Stale high impact",
                actionLabelVi = "Xác nhận",
                requiresBiometric = true,
                isHighImpact = true,
                appCommand = oldHiCmd,
                sessionId = oldSessionId,
                profileEpoch = oldEpoch
            )
            assertTrue(repo1.upsertAiProposal(nonHiApp, expectedEpoch = oldEpoch))
            assertTrue(repo1.upsertAiProposal(nonHiRtr, expectedEpoch = oldEpoch))
            assertTrue(repo1.upsertAiProposal(hiPropBeforeRestart, expectedEpoch = oldEpoch))
            repo1.flushPersistenceSync()
            oldHiSnapshot = repo1.aiProposals.value.first { it.dedupKey == "STALE_HI:APP" }
        }

        // Simulate app restart onto same state store -> new sessionId & new profileEpoch
        withTestRepo(sharedStore) { repo2, _ ->
            val scope2 = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                assertNotEquals(oldSessionId, repo2.sessionId)
                val newEpoch = repo2.currentProfileEpoch()
                val stack2 = buildStack(repo2, scope2)

                val reloadedApp = repo2.aiProposals.value.firstOrNull { it.dedupKey == "PERSIST_APP:NON_HI" }
                val reloadedRtr = repo2.aiProposals.value.firstOrNull { it.dedupKey == "PERSIST_RTR:NON_HI" }
                assertNotNull(reloadedApp)
                assertNotNull(reloadedRtr)

                stack2.autonomy.approveRepairProposal(reloadedApp!!)
                withTimeout(5_000L) {
                    while (repo2.aiProposals.value.any { it.id == reloadedApp.id }) delay(20L)
                }
                assertTrue(repo2.rules.value.any { it.type == RuleType.BLOCK_DOMAIN && it.value == "persisted-app-nonhi.example" })
                assertTrue(repo2.aiAutoActions.value.any { it.source == "USER_APPROVED" && it.undoPayload == "persisted-app-nonhi.example" })

                stack2.autonomy.approveRepairProposal(reloadedRtr!!)
                withTimeout(5_000L) {
                    while (repo2.aiProposals.value.any { it.id == reloadedRtr.id }) delay(20L)
                }
                assertTrue(repo2.rules.value.any { it.type == RuleType.BLOCK_DOMAIN && it.value == "persisted-rtr-nonhi.example" })

                // Even if an isHighImpact=true proposal existed in oldSessionId, restart strips it and approving old snapshot OR re-upserting stale identity rejects fail-closed!
                assertTrue(repo2.aiProposals.value.none { it.dedupKey == "STALE_HI:APP" })
                assertFalse(repo2.upsertAiProposal(oldHiSnapshot, expectedEpoch = newEpoch))
                val auditsBefore = repo2.aiCommandAuditLogs.value.size
                stack2.autonomy.approveRepairProposal(oldHiSnapshot)
                assertTrue(repo2.biometricLockEnabled.value)
                assertEquals(auditsBefore + 1, repo2.aiCommandAuditLogs.value.size)
                assertFalse(repo2.aiCommandAuditLogs.value.first().success)

                // Active high-impact proposal queued in repo2 becomes strictly rejected if profile epoch advances (profile switch away & back)
                val epochHiCmd = oldHiSnapshot.appCommand!!.copy(
                    id = "cmd-epoch-hi",
                    sessionId = repo2.sessionId,
                    profileId = savedProfId,
                    profileEpoch = newEpoch
                )
                val epochHiProp = oldHiSnapshot.copy(
                    id = "prop-epoch-hi",
                    dedupKey = "EPOCH_HI:APP",
                    appCommand = epochHiCmd,
                    sessionId = repo2.sessionId,
                    profileId = savedProfId,
                    profileEpoch = newEpoch
                )
                assertTrue(repo2.upsertAiProposal(epochHiProp, expectedEpoch = newEpoch))
                val storedEpochHi = repo2.aiProposals.value.first { it.dedupKey == "EPOCH_HI:APP" }
                val otherProf = repo2.createNewProfile("Other Net", bindCurrentNetwork = false)
                assertNotNull(repo2.switchToProfile(otherProf.id))
                assertNotNull(repo2.switchToProfile(savedProfId))
                assertTrue(repo2.currentProfileEpoch() > newEpoch)
                stack2.autonomy.approveRepairProposal(storedEpochHi)
                assertTrue(repo2.biometricLockEnabled.value)
                assertEquals(auditsBefore + 2, repo2.aiCommandAuditLogs.value.size)
                assertFalse(repo2.aiCommandAuditLogs.value.first().success)

                // Sneaky proposal claiming isHighImpact=false while inner target requires explicit confirm MUST ALSO reject fail-closed!
                val spoofedNonHiApp = oldHiSnapshot.copy(
                    id = "prop-spoofed-nonhi",
                    dedupKey = "SPOOFED_HI:APP",
                    isHighImpact = false,
                    sessionId = repo2.sessionId,
                    profileEpoch = repo2.currentProfileEpoch()
                )
                assertTrue(repo2.upsertAiProposal(spoofedNonHiApp, expectedEpoch = repo2.currentProfileEpoch()))
                val storedSpoofed = repo2.aiProposals.value.first { it.dedupKey == "SPOOFED_HI:APP" }
                stack2.autonomy.approveRepairProposal(storedSpoofed)
                assertTrue(repo2.biometricLockEnabled.value)
                assertEquals(auditsBefore + 3, repo2.aiCommandAuditLogs.value.size)
                assertFalse(repo2.aiCommandAuditLogs.value.first().success)

                // Sneaky router proposal claiming isHighImpact=false while inner target is MIKROTIK_ISOLATE_WAN MUST ALSO reject fail-closed!
                val spoofedHiRouter = AiRepairProposal(
                    id = "prop-spoofed-rtr",
                    dedupKey = "SPOOFED_HI:RTR",
                    profileId = repo2.activeProfileId.value,
                    kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                    severity = AlertSeverity.CRITICAL,
                    titleVi = "Cô lập WAN giả mạo",
                    reasonVi = "Spoofed non-high-impact",
                    actionLabelVi = "Áp dụng",
                    isHighImpact = false,
                    routerAction = AiRouterAction(
                        id = "act-spoofed-iso",
                        target = RouterCommandTarget.MIKROTIK_ISOLATE_WAN,
                        action = "ISOLATE",
                        payload = "",
                        description = "Cô lập WAN cũ",
                        riskLevel = CommandRiskLevel.HIGH_IMPACT,
                        sessionId = oldSessionId,
                        profileId = savedProfId,
                        profileEpoch = oldEpoch
                    ),
                    sessionId = repo2.sessionId,
                    profileEpoch = repo2.currentProfileEpoch()
                )
                assertTrue(repo2.upsertAiProposal(spoofedHiRouter, expectedEpoch = repo2.currentProfileEpoch()))
                val storedSpoofedRtr = repo2.aiProposals.value.first { it.dedupKey == "SPOOFED_HI:RTR" }
                stack2.autonomy.approveRepairProposal(storedSpoofedRtr)
                assertEquals(auditsBefore + 4, repo2.aiCommandAuditLogs.value.size)
                assertFalse(repo2.aiCommandAuditLogs.value.first().success)
                assertTrue(repo2.aiProposals.value.any { it.id == storedSpoofedRtr.id })
            } finally {
                scope2.cancel()
            }
        }
    }

    @Test
    fun finalFixWaveWiringRegressionsCoverC1I4I6I7I8I11() = runBlocking {
        val tlsGateEntered = CompletableDeferred<Unit>()
        val tlsGateRelease = CompletableDeferred<Unit>()
        val mikrotikDeleteHits = AtomicInteger(0)
        val cloudHits = AtomicInteger(0)

        withLocalTlsServer(
            handler = { req ->
                when {
                    req.path == "/ai/v1/chat/completions" -> {
                        cloudHits.incrementAndGet()
                        HttpStubResp(503, body = """{"error":{"message":"503 upstream down"}}""")
                    }
                    req.method == "GET" && req.path == "/rest/ip/firewall/filter" -> {
                        if (!tlsGateEntered.isCompleted) tlsGateEntered.complete(Unit)
                        runBlocking { tlsGateRelease.await() }
                        HttpStubResp(200, body = """[{".id":"*55","comment":"netsentinel-auto-dbltap"}]""")
                    }
                    req.method == "DELETE" && req.path.startsWith("/rest/ip/firewall/filter/") -> {
                        mikrotikDeleteHits.incrementAndGet()
                        HttpStubResp(200, body = "{}")
                    }
                    else -> HttpStubResp(404, body = "{}")
                }
            }
        ) { port, _ ->
            withTestRepo { repo, _ ->
                val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
                val pinStore = InMemoryTofuPinStore()
                try {
                    repo.updateLocalNetwork(
                        LocalNetworkSnapshot(
                            isConnected = true,
                            localIp = "192.168.1.10",
                            subnetCidr = "192.168.1.0/24",
                            gatewayIp = "192.168.1.1",
                            gatewayMac = "AA:BB:CC:00:00:77",
                            wifiSsid = "FinalFix_WiFi",
                            transportType = "WI-FI"
                        )
                    )
                    val profA = repo.activeProfile()!!
                    val epochA = repo.currentProfileEpoch()
                    val stack = buildStack(repo, scope, pinStore = pinStore)

                    // C1: Round-trip APP_FIREWALL_RULE + DISABLE_SECURITY_SHIELD via undoAutoAction
                    assertTrue(repo.addFirewallRule(RuleType.BLOCK_DOMAIN, "undo-rt.example", "Test", expectedEpoch = epochA))
                    val savedRuleId = repo.rules.value.first { it.value == "undo-rt.example" }.id
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "act-fw-rt",
                            profileId = profA.id,
                            titleVi = "Chặn undo-rt.example",
                            undoToken = "APP_FIREWALL_RULE_ID:$savedRuleId"
                        ),
                        expectedEpoch = epochA
                    )
                    assertTrue(stack.autonomy.undoAutoAction("act-fw-rt"))
                    assertFalse(repo.rules.value.any { it.id == savedRuleId })

                    repo.setBiometricLock(true)
                    val hiShieldCmd = AiAppCommand(
                        id = "cmd-shield-rt",
                        target = AiAppCommandTarget.DISABLE_SECURITY_SHIELD,
                        action = "DISABLE",
                        payload = "BIOMETRIC",
                        description = "Tắt khóa sinh trắc học",
                        riskLevel = CommandRiskLevel.HIGH_IMPACT,
                        requiresExplicitConfirm = true,
                        sessionId = repo.sessionId,
                        profileId = profA.id,
                        profileEpoch = epochA
                    )
                    repo.enqueuePendingHighRiskCommand(hiShieldCmd, expectedEpoch = epochA)
                    assertTrue(
                        repo.upsertAiProposal(
                            AiRepairProposal(
                                id = "prop-shield-rt",
                                dedupKey = "HI_APP:SHIELD_RT",
                                profileId = profA.id,
                                kind = AiProposalKind.HIGH_RISK_APP_COMMAND,
                                severity = AlertSeverity.CRITICAL,
                                titleVi = "Tắt khóa",
                                reasonVi = "Test",
                                actionLabelVi = "Xác nhận",
                                requiresBiometric = true,
                                isHighImpact = true,
                                appCommand = hiShieldCmd,
                                sessionId = repo.sessionId,
                                profileEpoch = epochA
                            ),
                            expectedEpoch = epochA
                        )
                    )
                    stack.autonomy.approveRepairProposal(repo.aiProposals.value.first { it.dedupKey == "HI_APP:SHIELD_RT" })
                    withTimeout(5_000L) {
                        while (repo.biometricLockEnabled.value) delay(20L)
                    }
                    val shieldUndoRec = repo.aiAutoActions.value.first { it.undoToken.startsWith("DISABLE_SECURITY_SHIELD:") }
                    assertTrue("C1: undoAutoAction must roll back DISABLE_SECURITY_SHIELD", stack.autonomy.undoAutoAction(shieldUndoRec.id))
                    assertTrue("C1: biometricLockEnabled must be restored", repo.biometricLockEnabled.value)

                    // I7: Double-tap race guard on undoAutoAction for ROUTER_ROLLBACK
                    assertTrue(
                        repo.saveRouterProfile(
                            RouterProfile(
                                id = "rtr-dbltap",
                                name = "MikroTik DblTap",
                                connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
                                urlOrHost = "https://127.0.0.1:$port",
                                username = "admin",
                                password = "pw",
                                allowSelfSignedLan = true,
                                networkProfileId = profA.id
                            )
                        )
                    )
                    repo.recordAiAutoAction(
                        AiAutoActionRecord(
                            id = "rtr-dbltap-act",
                            profileId = profA.id,
                            titleVi = "Khóa cổng 23",
                            undoToken = "ROUTER_ROLLBACK:rtr-dbltap-act",
                            undoPayload = "DROP_PORT::rtr-dbltap::netsentinel-auto-dbltap"
                        ),
                        expectedEpoch = epochA
                    )
                    val undoJob1 = async { stack.autonomy.undoAutoAction("rtr-dbltap-act") }
                    tlsGateEntered.await()
                    val undoJob2 = async { stack.autonomy.undoAutoAction("rtr-dbltap-act") }
                    assertFalse("I7: concurrent double-tap must return false immediately", undoJob2.await())
                    tlsGateRelease.complete(Unit)
                    assertTrue("I7: first undo must succeed", undoJob1.await())
                    assertEquals("I7: only ONE MikroTik DELETE rollback may be sent", 1, mikrotikDeleteHits.get())

                    // I6: Live classifySafety on enqueueProposalsFromUserReport + approveHighRiskRouterProposal
                    val sneakyRestAct = AiRouterAction(
                        id = "act-sneaky-rest",
                        target = RouterCommandTarget.MIKROTIK_REST,
                        action = "PATCH",
                        payload = "/rest/ip/service/telnet::{\"disabled\":\"true\"}",
                        description = "Mis-tagged REST",
                        riskLevel = CommandRiskLevel.SAFE
                    )
                    val blockedRestAct = AiRouterAction(
                        id = "act-blocked-rest",
                        target = RouterCommandTarget.MIKROTIK_REST,
                        action = "PATCH",
                        payload = "/rest/interface/wifi/security::{\"passphrase\":\"open\"}",
                        description = "Blocked REST path",
                        riskLevel = CommandRiskLevel.SAFE
                    )
                    AutonomyExecutionSupport.enqueueProposalsFromUserReport(
                        repo = repo,
                        report = AiFinalUserReport(
                            generatedAtMs = System.currentTimeMillis(),
                            pendingActions = listOf(sneakyRestAct, blockedRestAct)
                        ),
                        epoch = epochA
                    )
                    assertFalse(
                        "I6: blocked REST path must never be enqueued",
                        repo.aiProposals.value.any { it.routerAction?.id == "act-blocked-rest" }
                    )
                    val restProp = repo.aiProposals.value.firstOrNull { it.routerAction?.id == "act-sneaky-rest" }
                    assertNotNull("I6: MIKROTIK_REST must be enqueued", restProp)
                    assertTrue("I6: MIKROTIK_REST must be promoted to isHighImpact=true", restProp!!.isHighImpact)
                    assertEquals(CommandRiskLevel.HIGH_IMPACT, restProp.routerAction!!.riskLevel)

                    // Also ensure mis-tagged isHighImpact=false + stale sessionId on MIKROTIK_REST still rejects fail-closed in approveRepairProposal
                    val staleRestProp = AiRepairProposal(
                        id = "prop-stale-rest",
                        dedupKey = "HI_RTR:STALE_REST",
                        profileId = profA.id,
                        kind = AiProposalKind.HIGH_RISK_ROUTER_ACTION,
                        severity = AlertSeverity.WARNING,
                        titleVi = "Stale REST",
                        reasonVi = "Mis-tagged",
                        actionLabelVi = "Áp dụng",
                        isHighImpact = false,
                        routerAction = sneakyRestAct.copy(sessionId = "old-session", profileId = profA.id, profileEpoch = 1L)
                    )
                    assertTrue(repo.upsertAiProposal(staleRestProp, expectedEpoch = epochA))
                    val auditCountBeforeI6 = repo.aiCommandAuditLogs.value.size
                    stack.autonomy.approveRepairProposal(repo.aiProposals.value.first { it.dedupKey == "HI_RTR:STALE_REST" })
                    assertEquals("I6: mis-tagged MIKROTIK_REST with stale identity must reject and audit", auditCountBeforeI6 + 1, repo.aiCommandAuditLogs.value.size)
                    assertFalse(repo.aiCommandAuditLogs.value.first().success)

                    // I11: Multi-slot Hub wipe clears ALL slots -> aiHubConfig.isConfigured == false
                    assertTrue(
                        repo.updateAiHubConfig(
                            AiHubConfig(
                                slots = listOf(
                                    AiProviderSlot(
                                        id = "slot-1",
                                        displayName = "TLS Hub",
                                        baseUrl = "https://127.0.0.1:$port/ai/v1",
                                        apiKey = "sk-slot-1",
                                        model = "gpt-4o-mini",
                                        enabled = true,
                                        priority = 0
                                    ),
                                    AiProviderSlot(
                                        id = "slot-2",
                                        displayName = "Backup Slot",
                                        baseUrl = "https://api.openai.com/v1",
                                        apiKey = "sk-slot-2",
                                        model = "gpt-4o",
                                        enabled = true,
                                        priority = 1
                                    )
                                ),
                                activeSlotId = "slot-1"
                            )
                        )
                    )
                    assertTrue(repo.aiHubConfig.value.isConfigured)
                    assertTrue(repo.clearAllAiKeys())
                    assertFalse("I11: clearing consumer AI keys must clear all hub slots", repo.aiHubConfig.value.isConfigured)
                    assertFalse("I11: repo.isAiConfigured() must become false", repo.isAiConfigured())

                    // I4: Cloud-AI 503 fallback in runAiAutopilotRequest must enqueue offline proposals
                    val fallbackStack = buildStack(
                        repo = repo,
                        scope = scope,
                        pinStore = pinStore,
                        fetchWanInfo = {
                            WanTelemetry(
                                publicIp = "203.0.113.55",
                                dnsIntegrityOk = false,
                                dnsIntegrityNote = "DNS Hijack detected"
                            )
                        },
                        verifyDnsIntegrity = { false to "DNS Hijack detected" },
                        probeGatewaySig = { gw ->
                            GatewayHardwareSignature(
                                gatewayIp = gw,
                                openMgmtPorts = listOf(23),
                                probedAtMs = System.currentTimeMillis()
                            )
                        }
                    )
                    assertTrue(
                        repo.updateAiHubConfig(
                            AiHubConfig(
                                slots = listOf(
                                    AiProviderSlot(
                                        id = "slot-503",
                                        displayName = "Failing Hub",
                                        baseUrl = "https://127.0.0.1:$port/ai/v1",
                                        apiKey = "sk-503",
                                        model = "gpt-4o-mini",
                                        enabled = true
                                    )
                                ),
                                activeSlotId = "slot-503"
                            )
                        )
                    )
                    fallbackStack.dispatcher.runAiAutopilotRequest("Kiểm tra bảo mật mạng")
                    withTimeout(8_000L) {
                        while (fallbackStack.networkSweep.fullSweepBusy.value ||
                            fallbackStack.dispatcher.aiBusy.value ||
                            cloudHits.get() == 0
                        ) {
                            delay(25L)
                        }
                    }
                    assertNotNull("I4: fallback user report must be saved", repo.lastFinalUserReport.value)
                    assertTrue(
                        "I4: Cloud-AI fallback must enqueue offline proposals",
                        repo.aiProposals.value.any {
                            (it.kind == AiProposalKind.SUGGESTED_FIREWALL_RULE && it.suggestedRule?.value == "23") ||
                                (it.kind == AiProposalKind.HIGH_RISK_ROUTER_ACTION && it.routerAction?.target == RouterCommandTarget.MIKROTIK_DNS_HARDEN)
                        }
                    )

                    // I8: Stale ENABLE_VPN_SHIELD + global-rule-resolved proposals reconcile on switchToProfile
                    repo.setVpnRunning(false)
                    assertTrue(
                        repo.upsertAiProposal(
                            AiRepairProposal(
                                id = "prop-stale-vpn",
                                dedupKey = "VPN_SHIELD:ENABLE",
                                profileId = profA.id,
                                kind = AiProposalKind.ENABLE_VPN_SHIELD,
                                severity = AlertSeverity.HIGH,
                                titleVi = "Bật VPN",
                                reasonVi = "Stale",
                                actionLabelVi = "Bật",
                                targetMode = VpnInspectionMode.FULL_DPI
                            ),
                            expectedEpoch = repo.currentProfileEpoch()
                        )
                    )
                    assertTrue(
                        repo.upsertAiProposal(
                            AiRepairProposal(
                                id = "prop-stale-global",
                                dedupKey = "SUGGEST_RULE:BLOCK_DOMAIN:global-blocked.example",
                                profileId = profA.id,
                                kind = AiProposalKind.SUGGESTED_FIREWALL_RULE,
                                severity = AlertSeverity.HIGH,
                                titleVi = "Chặn global-blocked.example",
                                reasonVi = "Stale global",
                                actionLabelVi = "Chặn",
                                suggestedRule = AiSuggestedRule(RuleType.BLOCK_DOMAIN, "global-blocked.example", "Test")
                            ),
                            expectedEpoch = repo.currentProfileEpoch()
                        )
                    )
                    val profB = repo.createNewProfile("Profile B", bindCurrentNetwork = false)
                    assertNotNull(repo.switchToProfile(profB.id))
                    repo.setVpnMode(VpnInspectionMode.FULL_DPI)
                    repo.setVpnRunning(true)
                    assertTrue(repo.addFirewallRule(RuleType.BLOCK_DOMAIN, "global-blocked.example", "Global rule", scopeToCurrentProfile = false))
                    assertNotNull(repo.switchToProfile(profA.id))
                    assertFalse(
                        "I8: stale ENABLE_VPN_SHIELD must be reconciled on profile switch",
                        repo.aiProposals.value.any { it.kind == AiProposalKind.ENABLE_VPN_SHIELD }
                    )
                    assertFalse(
                        "I8: stale global-rule proposal must be reconciled on profile switch",
                        repo.aiProposals.value.any { it.suggestedRule?.value == "global-blocked.example" }
                    )
                } finally {
                    scope.cancel()
                }
            }
        }
    }
}
