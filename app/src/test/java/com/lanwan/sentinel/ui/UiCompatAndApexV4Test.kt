package com.lanwan.sentinel.ui

import android.os.Build
import androidx.biometric.BiometricManager
import com.lanwan.sentinel.BiometricGatePolicy
import com.lanwan.sentinel.data.CredentialVault
import com.lanwan.sentinel.data.FastPrefsSnapshot
import com.lanwan.sentinel.data.InMemorySentinelStateStore
import com.lanwan.sentinel.data.InMemoryTofuPinStore
import com.lanwan.sentinel.data.SentinelFastPrefs
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.SentinelStateSnapshot
import com.lanwan.sentinel.data.SentinelStateStore
import com.lanwan.sentinel.data.VaultKeyProvider
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.coordinators.AutonomyCoordinator
import com.lanwan.sentinel.ui.coordinators.FleetSyncOtaController
import com.lanwan.sentinel.ui.coordinators.NetworkSweepOrchestrator
import com.lanwan.sentinel.ui.coordinators.ProfileLifecycleCoordinator
import com.lanwan.sentinel.ui.coordinators.RouterOpsController
import com.lanwan.sentinel.ui.coordinators.ToolboxDiagnosticsController
import com.lanwan.sentinel.ui.screens.AiKeyClearGateDecision
import com.lanwan.sentinel.ui.screens.ConsumerHeroStateMapper
import com.lanwan.sentinel.ui.screens.ConsumerHeroTone
import com.lanwan.sentinel.ui.screens.ConsumerUiCompactLabels
import com.lanwan.sentinel.ui.screens.WebViewSessionHolder
import com.lanwan.sentinel.ui.screens.evaluateAiKeyClearGate
import com.lanwan.sentinel.ui.screens.filterProfileRoutersForBrowser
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
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

class UiCompatAndApexV4Test {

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

    private inline fun withTestRepo(
        store: SentinelStateStore = InMemorySentinelStateStore(),
        awaitHydration: Boolean = true,
        block: (SentinelRepository) -> Unit
    ) {
        val stateDir = Files.createTempDirectory("ns_v4_ui_state_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v4_ui_vault_").toFile()
        try {
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = FakeVaultKeyProvider()),
                stateStore = store,
                fastPrefs = InMemoryFastPrefs()
            )
            if (awaitHydration) repo.awaitHydratedSync()
            block(repo)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    private fun buildAutonomyCoordinator(
        repo: SentinelRepository,
        scope: CoroutineScope,
        watchdogStartCalls: AtomicInteger = AtomicInteger(0),
        isAppInForeground: () -> Boolean = { true },
        callCloudObserver: suspend (AiHubConfig, String, String, AiAdvancedSettings) -> AiNetworkAnalyzer.AiCallResult = { _, _, _, _ ->
            AiNetworkAnalyzer.AiCallResult(success = true, content = "[SEVERITY:INFO]\n[HEADLINE:OK]\n[ACTION:Theo dõi]", modelUsed = "gpt-4o-mini")
        }
    ): AutonomyCoordinator {
        val profileCoord = ProfileLifecycleCoordinator(
            repo = repo,
            scope = scope,
            readSnapshot = { repo.localNetwork.value },
            fetchWanInfo = { repo.wanTelemetry.value },
            probeGatewaySig = { null },
            verifyDnsIntegrity = { true to "OK" }
        )
        val routerOps = RouterOpsController(
            repo = repo,
            scope = scope,
            launchProfileJob = { start, block -> profileCoord.launchProfileJob(start, block) }
        )
        val networkSweep = NetworkSweepOrchestrator(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord,
            shieldPackManager = ShieldPackManager.fromContext(null),
            networkSnapshotProvider = { repo.localNetwork.value },
            fetchWanInfo = { repo.wanTelemetry.value },
            probeGatewaySig = { null },
            verifyDnsIntegrity = { true to "OK" },
            runForensics = { _, _, _, _, _, _, _ -> DeepForensicsReport(capturedAtMs = System.currentTimeMillis()) to emptyList() }
        )
        val toolbox = ToolboxDiagnosticsController(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord
        )
        val fleetSync = FleetSyncOtaController(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord
        )
        return AutonomyCoordinator(
            repo = repo,
            scope = scope,
            profileCoordinator = profileCoord,
            networkSweep = networkSweep,
            routerOps = routerOps,
            toolbox = toolbox,
            fleetSync = fleetSync,
            watchdogStarter = {
                watchdogStartCalls.incrementAndGet()
                repo.setWatchdogRunning(true)
                Result.success(Unit)
            },
            watchdogStopper = {
                repo.setWatchdogRunning(false)
                Result.success(Unit)
            },
            verifyDnsHealthy = { true },
            pinStore = InMemoryTofuPinStore(),
            callCloudObserver = callCloudObserver,
            isAppInForeground = isAppInForeground
        )
    }

    @Test
    fun autonomyCoordinatorSkipsBackgroundFgsLaunchWhenNotInForeground() = runBlocking {
        val backingStore = InMemorySentinelStateStore()
        val delayedStore = DelayedLoadStateStore(backingStore)
        withTestRepo(store = delayedStore, awaitHydration = false) { repo ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val watchdogCalls = AtomicInteger(0)
                val inForeground = AtomicBoolean(false)
                val autonomy = buildAutonomyCoordinator(
                    repo = repo,
                    scope = scope,
                    watchdogStartCalls = watchdogCalls,
                    isAppInForeground = { inForeground.get() }
                )

                // Unhydrated path: release hydration while still in background -> must skip FGS watchdog start
                autonomy.onAppForegrounded()
                assertTrue(delayedStore.loadEntered.await(5, TimeUnit.SECONDS))
                delayedStore.releaseLoad.countDown()
                repo.awaitHydrated()

                repo.updateAiAutoObserver(AiAutoObserverConfig(enabled = true, autonomousStartupSweepEnabled = false))
                repo.setWatchdogDesiredEnabled(true)
                repo.setWatchdogRunning(false)

                // Hydrated path while app is NOT in foreground -> must NOT call watchdogStarter
                autonomy.onAppForegrounded()
                delay(80L)
                assertEquals(0, watchdogCalls.get())
                assertFalse(repo.watchdogRunning.value)

                // Once app actually returns to foreground, watchdog FGS launch proceeds
                inForeground.set(true)
                autonomy.onAppForegrounded()
                assertEquals(1, watchdogCalls.get())
                assertTrue(repo.watchdogRunning.value)
            } finally {
                delayedStore.releaseLoad.countDown()
                scope.cancel()
            }
        }
    }

    @Test
    fun autonomyCoordinatorKeepsEnableVpnShieldPendingUntilVpnConfirmedRunning() = runBlocking {
        withTestRepo { repo ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val autonomy = buildAutonomyCoordinator(repo, scope)
                val pid = repo.activeProfileId.value
                repo.setVpnRunning(false)
                repo.setVpnMode(VpnInspectionMode.DNS_GUARD)

                repo.upsertAiProposal(
                    AiRepairProposal(
                        id = "",
                        dedupKey = "VPN_SHIELD:ENABLE",
                        profileId = pid,
                        kind = AiProposalKind.ENABLE_VPN_SHIELD,
                        severity = AlertSeverity.HIGH,
                        titleVi = "Bật Lá chắn VPN DPI",
                        reasonVi = "Cần bật Full DPI để thực thi luật chặn",
                        actionLabelVi = "Bật Lá chắn",
                        targetMode = VpnInspectionMode.FULL_DPI,
                        createdAtMs = System.currentTimeMillis()
                    ),
                    expectedEpoch = repo.currentProfileEpoch()
                )
                val pending = repo.aiProposals.value.single { it.kind == AiProposalKind.ENABLE_VPN_SHIELD }
                assertEquals(AiProposalStatus.PENDING, pending.status)

                var requestedMode: VpnInspectionMode? = null
                autonomy.approveRepairProposal(pending, onRequestVpn = { requestedMode = it })

                assertEquals(VpnInspectionMode.FULL_DPI, requestedMode)
                val afterRequest = repo.aiProposals.value.firstOrNull { it.id == pending.id }
                assertNotNull("Proposal must remain queued while VPN is not yet running", afterRequest)
                assertEquals(AiProposalStatus.PENDING, afterRequest?.status)

                // Confirming VPN running resolves the proposal cleanly
                repo.setVpnMode(VpnInspectionMode.FULL_DPI)
                repo.setVpnRunning(true)
                assertTrue(
                    "ENABLE_VPN_SHIELD proposal must no longer be PENDING once VPN is confirmed running",
                    repo.aiProposals.value.none { it.kind == AiProposalKind.ENABLE_VPN_SHIELD && it.status == AiProposalStatus.PENDING }
                )
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun autonomyCoordinatorForceRunCancelsAndJoinsActiveJobWithoutInFlightSkip() = runBlocking {
        withTestRepo { repo ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                repo.updateLocalNetwork(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        localIp = "192.168.1.20",
                        subnetCidr = "192.168.1.0/24",
                        gatewayIp = "192.168.1.1",
                        gatewayMac = "AA:BB:CC:DD:EE:01",
                        wifiSsid = "Office_Test",
                        transportType = "WI-FI"
                    )
                )
                repo.updateAiAutoObserver(AiAutoObserverConfig(enabled = true, autonomousStartupSweepEnabled = true))
                repo.updateAiHubConfig(
                    AiHubConfig(
                        slots = listOf(
                            AiProviderSlot(
                                id = "slot-force",
                                displayName = "Test Slot",
                                baseUrl = "https://9r.nobihome.vn/v1",
                                apiKey = "sk-test-force",
                                model = "gpt-4o-mini",
                                enabled = true
                            )
                        ),
                        activeSlotId = "slot-force"
                    )
                )

                val firstEntered = CompletableDeferred<Unit>()
                val firstHoldForever = CompletableDeferred<Unit>()
                val callCounter = AtomicInteger(0)

                val autonomy = buildAutonomyCoordinator(
                    repo = repo,
                    scope = scope,
                    callCloudObserver = { _, _, _, _ ->
                        val callNum = callCounter.incrementAndGet()
                        if (callNum == 1) {
                            firstEntered.complete(Unit)
                            firstHoldForever.await()
                        }
                        AiNetworkAnalyzer.AiCallResult(
                            success = true,
                            content = "[SEVERITY:INFO]\n[HEADLINE:ForceRun Thành Công]\n[ACTION:Tiếp tục theo dõi]",
                            modelUsed = "gpt-4o-mini"
                        )
                    }
                )

                val initialJob = autonomy.scheduleAutonomousCycle(
                    AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
                    forceRun = false
                )
                withTimeout(5_000L) { firstEntered.await() }
                assertTrue(initialJob.isActive)

                val forcedJob = autonomy.scheduleAutonomousCycle(
                    AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                    forceRun = true
                )
                withTimeout(5_000L) { forcedJob.join() }

                assertTrue(initialJob.isCancelled)
                assertEquals(2, callCounter.get())
                assertTrue((repo.activeProfile()?.lastAutonomousCycleMs ?: 0L) > 0L)
                assertEquals("ForceRun Thành Công", repo.autonomyRuntimeStatus.value.lastSummaryVi)
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun consumerHeroStateMapperNonFalseCriticalCalibration() {
        val connectedWifi = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            wifiSsid = "NhaRieng",
            gatewayIp = "192.168.1.1"
        )

        val cleanWithTwoHighAlerts = ConsumerHeroStateMapper.resolve(
            localNet = connectedWifi,
            healthScore = 72,
            strangerCount = 0,
            finalReport = null,
            unackedHighAlerts = 2,
            criticalAlerts = 0
        )
        assertNotEquals(ConsumerHeroTone.CRITICAL_RED, cleanWithTwoHighAlerts.tone)
        assertEquals(ConsumerHeroTone.CAUTION_AMBER, cleanWithTwoHighAlerts.tone)

        val borderlineScore60 = ConsumerHeroStateMapper.resolve(
            localNet = connectedWifi,
            healthScore = 60,
            strangerCount = 0,
            finalReport = null,
            unackedHighAlerts = 2,
            criticalAlerts = 0
        )
        assertNotEquals(ConsumerHeroTone.CRITICAL_RED, borderlineScore60.tone)
        assertEquals(ConsumerHeroTone.CAUTION_AMBER, borderlineScore60.tone)

        val healthyNetwork = ConsumerHeroStateMapper.resolve(
            localNet = connectedWifi,
            healthScore = 92,
            strangerCount = 0,
            finalReport = null,
            unackedHighAlerts = 0,
            criticalAlerts = 0
        )
        assertEquals(ConsumerHeroTone.HEALTHY_BLUE, healthyNetwork.tone)

        val realCritical = ConsumerHeroStateMapper.resolve(
            localNet = connectedWifi,
            healthScore = 88,
            strangerCount = 0,
            finalReport = null,
            unackedHighAlerts = 1,
            criticalAlerts = 1
        )
        assertEquals(ConsumerHeroTone.CRITICAL_RED, realCritical.tone)
    }

    @Test
    fun biometricGatePolicyCoversApi26To29FallbackApi30PlusAndToggleTransitions() {
        assertEquals(
            BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            BiometricGatePolicy.allowedAuthenticators(Build.VERSION_CODES.Q)
        )
        assertEquals(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            BiometricGatePolicy.allowedAuthenticators(Build.VERSION_CODES.R)
        )

        // API 26-29 fallback when no biometric hardware but device PIN/pattern/password is secure
        assertEquals(
            BiometricGatePolicy.AuthMethod.DEVICE_CREDENTIAL_FALLBACK,
            BiometricGatePolicy.resolveAuthMethod(
                sdkInt = Build.VERSION_CODES.Q,
                biometricCanAuthResult = BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
                isDeviceSecure = true
            )
        )
        assertTrue(
            BiometricGatePolicy.canAuthenticate(
                sdkInt = Build.VERSION_CODES.O,
                biometricCanAuthResult = BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE,
                isDeviceSecure = true
            )
        )
        assertEquals(
            BiometricGatePolicy.AuthMethod.UNAVAILABLE,
            BiometricGatePolicy.resolveAuthMethod(
                sdkInt = Build.VERSION_CODES.Q,
                biometricCanAuthResult = BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
                isDeviceSecure = false
            )
        )

        // API 30+ requires BIOMETRIC_SUCCESS from BiometricManager (STRONG or DEVICE_CREDENTIAL)
        assertEquals(
            BiometricGatePolicy.AuthMethod.BIOMETRIC_PROMPT,
            BiometricGatePolicy.resolveAuthMethod(
                sdkInt = Build.VERSION_CODES.R,
                biometricCanAuthResult = BiometricManager.BIOMETRIC_SUCCESS,
                isDeviceSecure = true
            )
        )
        assertEquals(
            BiometricGatePolicy.AuthMethod.UNAVAILABLE,
            BiometricGatePolicy.resolveAuthMethod(
                sdkInt = Build.VERSION_CODES.R,
                biometricCanAuthResult = BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
                isDeviceSecure = true
            )
        )

        // Lock toggle transition policy
        assertEquals(
            BiometricGatePolicy.LockToggleAction.BLOCK_ENABLE_NO_AUTH,
            BiometricGatePolicy.evaluateToggleTransition(
                currentlyEnabled = false,
                wantEnable = true,
                canAuthenticateNow = false
            )
        )
        assertEquals(
            BiometricGatePolicy.LockToggleAction.ALLOW_ENABLE,
            BiometricGatePolicy.evaluateToggleTransition(
                currentlyEnabled = false,
                wantEnable = true,
                canAuthenticateNow = true
            )
        )
        assertEquals(
            BiometricGatePolicy.LockToggleAction.REQUIRE_BIOMETRIC_TO_DISABLE,
            BiometricGatePolicy.evaluateToggleTransition(
                currentlyEnabled = true,
                wantEnable = false,
                canAuthenticateNow = true
            )
        )
        assertEquals(
            BiometricGatePolicy.LockToggleAction.ALLOW_DESTRUCTIVE_RECOVERY,
            BiometricGatePolicy.evaluateToggleTransition(
                currentlyEnabled = true,
                wantEnable = false,
                canAuthenticateNow = false
            )
        )
        assertEquals(
            BiometricGatePolicy.LockToggleAction.ALLOW_DISABLE_DIRECT,
            BiometricGatePolicy.evaluateToggleTransition(
                currentlyEnabled = false,
                wantEnable = false,
                canAuthenticateNow = false
            )
        )
    }

    @Test
    fun filterProfileRoutersForBrowserEnforcesStrictProfileIsolation() {
        val routers = listOf(
            RouterProfile(id = "r1", name = "Home MikroTik", urlOrHost = "https://192.168.88.1", networkProfileId = "prof-home"),
            RouterProfile(id = "r2", name = "Office Router", urlOrHost = "https://10.10.0.1", networkProfileId = "prof-office"),
            RouterProfile(id = "r3", name = "Legacy Unbound", urlOrHost = "http://192.168.1.1", networkProfileId = "")
        )

        val homeOnly = filterProfileRoutersForBrowser(routers, "prof-home")
        assertEquals(listOf("r1"), homeOnly.map { it.id })

        val officeOnly = filterProfileRoutersForBrowser(routers, "prof-office")
        assertEquals(listOf("r2"), officeOnly.map { it.id })

        val unknownProfile = filterProfileRoutersForBrowser(routers, "prof-guest")
        assertTrue(unknownProfile.isEmpty())

        val blankProfile = filterProfileRoutersForBrowser(routers, "")
        assertEquals(listOf("r1", "r2", "r3"), blankProfile.map { it.id })
    }

    @Test
    fun webViewSessionHolderDestroyClearsUrlInputAndProfileTransitionResetsBrowserUrl() = runBlocking {
        // 1. WebViewSessionHolder.destroySession() must reset urlInput = ""
        val holder = WebViewSessionHolder()
        holder.urlInput = "https://192.168.88.1/webfig"
        holder.committedLoadedUrl = "https://192.168.88.1/webfig"
        holder.destroySession()
        assertEquals("", holder.urlInput)
        assertEquals("", holder.committedLoadedUrl)

        // 2. ProfileLifecycleCoordinator.handleProfileTransition resets _browserUrl before CELLULAR/offline switch
        withTestRepo { repo ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val profileCoord = ProfileLifecycleCoordinator(
                    repo = repo,
                    scope = scope,
                    readSnapshot = { repo.localNetwork.value },
                    fetchWanInfo = { repo.wanTelemetry.value },
                    probeGatewaySig = { null },
                    verifyDnsIntegrity = { true to "OK" }
                )
                val toolbox = ToolboxDiagnosticsController(
                    repo = repo,
                    scope = scope,
                    profileCoordinator = profileCoord,
                    probeTcpFn = { _, port -> port == 443 }
                )
                profileCoord.onResetBrowserUrlToDefault = { toolbox.resetBrowserUrlToDefault() }
                profileCoord.onTransitionCleanup = { _, _, _, callerJob ->
                    toolbox.cancelForProfileTransition(callerJob)
                }
                profileCoord.onResolveDefaultBrowserUrl = { gw, onlyPlaceholder ->
                    toolbox.resolveAndUpdateDefaultBrowserUrl(gw, onlyPlaceholder)
                }

                // Profile A sets custom router URL
                toolbox.openInAdminBrowser("https://192.168.88.1/admin")
                assertEquals("https://192.168.88.1/admin", toolbox.browserUrl.value)

                // Transition to CELLULAR profile MUST reset browserUrl to default (never inherit Profile A's URL)
                profileCoord.handleProfileTransition(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        transportType = "CELLULAR",
                        gatewayIp = "10.0.0.1"
                    )
                )
                assertEquals("https://192.168.1.1", toolbox.browserUrl.value)

                // Also when transitioning from Profile A to an offline/unbound profile
                toolbox.openInAdminBrowser("https://10.20.30.1")
                profileCoord.handleProfileTransition(
                    LocalNetworkSnapshot(isConnected = false, transportType = "NONE", gatewayIp = "")
                )
                assertEquals("https://192.168.1.1", toolbox.browserUrl.value)
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun autonomyCoordinatorRapidDoubleForceRunCancelsAndJoinsWithoutInFlightDrop() = runBlocking {
        withTestRepo { repo ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                repo.updateLocalNetwork(
                    LocalNetworkSnapshot(
                        isConnected = true,
                        localIp = "192.168.1.20",
                        subnetCidr = "192.168.1.0/24",
                        gatewayIp = "192.168.1.1",
                        gatewayMac = "AA:BB:CC:DD:EE:01",
                        wifiSsid = "Office_Test",
                        transportType = "WI-FI"
                    )
                )
                repo.updateAiAutoObserver(AiAutoObserverConfig(enabled = true, autonomousStartupSweepEnabled = true))
                repo.updateAiHubConfig(
                    AiHubConfig(
                        slots = listOf(
                            AiProviderSlot(
                                id = "slot-double-force",
                                displayName = "Test Slot",
                                baseUrl = "https://9r.nobihome.vn/v1",
                                apiKey = "sk-test-double-force",
                                model = "gpt-4o-mini",
                                enabled = true
                            )
                        ),
                        activeSlotId = "slot-double-force"
                    )
                )

                val firstEntered = CompletableDeferred<Unit>()
                val firstHoldForever = CompletableDeferred<Unit>()
                val callCounter = AtomicInteger(0)

                val autonomy = buildAutonomyCoordinator(
                    repo = repo,
                    scope = scope,
                    callCloudObserver = { _, _, _, _ ->
                        val callNum = callCounter.incrementAndGet()
                        if (callNum == 1) {
                            firstEntered.complete(Unit)
                            firstHoldForever.await()
                        }
                        AiNetworkAnalyzer.AiCallResult(
                            success = true,
                            content = "[SEVERITY:INFO]\n[HEADLINE:DoubleForceRun Thành Công]\n[ACTION:Theo dõi]",
                            modelUsed = "gpt-4o-mini"
                        )
                    }
                )

                val job0 = autonomy.scheduleAutonomousCycle(
                    AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP,
                    forceRun = false
                )
                withTimeout(5_000L) { firstEntered.await() }
                assertTrue(job0.isActive)

                // Rapid double forceRun back-to-back without yielding
                val job1 = autonomy.scheduleAutonomousCycle(
                    AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                    forceRun = true
                )
                val job2 = autonomy.scheduleAutonomousCycle(
                    AiAutonomyOrchestrator.TriggerSource.MANUAL_AUTOPILOT,
                    forceRun = true
                )
                // job0 & job1 MUST be cancelled synchronously under cycleScheduleLock!
                assertTrue("job0 must be cancelled immediately on first forceRun", job0.isCancelled)
                assertTrue("job1 must be cancelled immediately on second forceRun", job1.isCancelled)

                withTimeout(5_000L) { job2.join() }

                assertEquals("DoubleForceRun Thành Công", repo.autonomyRuntimeStatus.value.lastSummaryVi)
                assertTrue(callCounter.get() >= 2)
                assertTrue((repo.activeProfile()?.lastAutonomousCycleMs ?: 0L) > 0L)
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun consumerSanitizerPlaybookLabelsAndAiKeyClearBiometricPolicy() {
        // 1. No double replacement ("Tự động bảo vệ tự động") and no raw enum leakage
        val raw = "Cập nhật Playbook tự động (ENABLE_PACK:MALWARE_C2)"
        val sanitized = ConsumerUiCompactLabels.sanitizeConsumerCopy(raw)
        assertFalse("Must not produce doubled 'tự động': $sanitized", sanitized.contains("tự động bảo vệ tự động", ignoreCase = true))
        assertFalse("Must not leak MALWARE_C2: $sanitized", sanitized.contains("MALWARE_C2", ignoreCase = true))
        assertFalse("Must not leak ENABLE_PACK: $sanitized", sanitized.contains("ENABLE_PACK", ignoreCase = true))
        assertFalse("Must not leak Playbook: $sanitized", sanitized.contains("Playbook", ignoreCase = true))
        assertTrue(sanitized.contains("Tự động bảo vệ"))
        assertTrue(sanitized.contains(ShieldPackId.MALWARE_C2.labelVi))

        // 2. AiCommandOsEngine & MainViewModel live tool gate format PLAYBOOK_MANAGE cleanly
        val cmdLabel = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(
            AiAppCommandTarget.PLAYBOOK_MANAGE,
            "ENABLE_PACK",
            "MALWARE_C2"
        )
        assertTrue(cmdLabel.contains(ShieldPackId.MALWARE_C2.labelVi))
        assertFalse(cmdLabel.contains("MALWARE_C2"))
        assertFalse(cmdLabel.contains("ENABLE_PACK"))

        val customOpLabel = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(
            AiAppCommandTarget.PLAYBOOK_MANAGE,
            "CUSTOM",
            "ENABLE_PACK:MALWARE_C2"
        )
        assertTrue("Fallback PLAYBOOK_MANAGE label must map ShieldPackId enum to Vietnamese: $customOpLabel", customOpLabel.contains(ShieldPackId.MALWARE_C2.labelVi))
        assertFalse("Fallback PLAYBOOK_MANAGE label must not leak MALWARE_C2: $customOpLabel", customOpLabel.contains("MALWARE_C2"))
        assertFalse("Fallback PLAYBOOK_MANAGE label must not leak ENABLE_PACK: $customOpLabel", customOpLabel.contains("ENABLE_PACK"))

        val gate = MainViewModel.evaluateLiveToolAuthority(
            toolName = "PLAYBOOK_MANAGE",
            arg1 = "ENABLE_PACK",
            arg2 = "MALWARE_C2",
            arg3 = "",
            authority = AiAuthorityLevel.SAFE_AUTO,
            autoFixEnabled = true
        )
        assertEquals(MainViewModel.LiveToolAuthorityDecision.ALLOW, gate.decision)

        // 3. Consumer AI Key clear biometric gate fails closed when bioLock is enabled without auth hardware
        assertEquals(AiKeyClearGateDecision.REQUIRE_BIOMETRIC, evaluateAiKeyClearGate(bioLockEnabled = true, canAuthenticateNow = true))
        assertEquals(AiKeyClearGateDecision.BLOCKED_NO_AUTH, evaluateAiKeyClearGate(bioLockEnabled = true, canAuthenticateNow = false))
        assertEquals(AiKeyClearGateDecision.ALLOW_DIRECT, evaluateAiKeyClearGate(bioLockEnabled = false, canAuthenticateNow = false))
        assertEquals(AiKeyClearGateDecision.ALLOW_DIRECT, evaluateAiKeyClearGate(bioLockEnabled = false, canAuthenticateNow = true))
    }
}
