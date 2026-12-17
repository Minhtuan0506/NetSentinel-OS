package com.lanwan.sentinel.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.viewModelScope
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.dpi.NetSentinelVpnService
import com.lanwan.sentinel.engine.dpi.PcapLiveStats
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.lan.LanDiscoveryEngine
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.engine.lan.PortVulnerabilityScanner
import com.lanwan.sentinel.engine.lan.PrivilegedKernelBridge
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.mgmt.ConfigDiffEngine
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.TelemetryCollectorService
import com.lanwan.sentinel.engine.soc.AiAutonomyOrchestrator
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.coordinators.AiCommandOsDispatcher
import com.lanwan.sentinel.ui.coordinators.AutonomyCoordinator
import com.lanwan.sentinel.ui.coordinators.FleetSyncOtaController
import com.lanwan.sentinel.ui.coordinators.NetworkSweepOrchestrator
import com.lanwan.sentinel.ui.coordinators.ProfileLifecycleCoordinator
import com.lanwan.sentinel.ui.coordinators.RouterOpsController
import com.lanwan.sentinel.ui.coordinators.ToolboxDiagnosticsController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.URI
import java.util.UUID

/**
 * Ancestor-aware coroutine job containment check. Prevents self-cancellation when a profile
 * transition is triggered from a nested child/grandchild coroutine (e.g. `withContext(Dispatchers.IO)`
 * inside `executeAiLiveTool` running under `fullSweepJob`).
 */
fun Job?.isOrContainsJob(target: Job?): Boolean =
    this != null && target != null && (this === target || children.any { it.isOrContainsJob(target) })

/**
 * Thin Android-bound facade exposing StateFlows and user actions across the 6 specialized coordinators:
 * [ProfileLifecycleCoordinator], [RouterOpsController], [NetworkSweepOrchestrator],
 * [ToolboxDiagnosticsController], [FleetSyncOtaController], and [AiCommandOsDispatcher].
 */
class MainViewModel(application: Application) : AndroidViewModel(application) {

    val repo = SentinelApplication.instance.repository

    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()
    private val _toastChannel = Channel<String>(Channel.BUFFERED)
    val toastEvents: Flow<String> = _toastChannel.receiveAsFlow()
    private val _uiEvents = MutableSharedFlow<AiUiEvent>(extraBufferCapacity = 8)
    val uiEvents: SharedFlow<AiUiEvent> = _uiEvents.asSharedFlow()

    val vaultHealthWarning: StateFlow<String> = repo.vaultHealthWarning
    private val _lastCrashReport = MutableStateFlow<String?>(null)
    val lastCrashReport: StateFlow<String?> = _lastCrashReport.asStateFlow()
    private val _vaultStatusSummary = MutableStateFlow("")
    val vaultStatusSummary: StateFlow<String> = _vaultStatusSummary.asStateFlow()
    private val _activeProfileRouterPins = MutableStateFlow<Pair<List<SshKnownHostPin>, List<LanTlsCertPin>>>(emptyList<SshKnownHostPin>() to emptyList())
    val activeProfileRouterPins: StateFlow<Pair<List<SshKnownHostPin>, List<LanTlsCertPin>>> = _activeProfileRouterPins.asStateFlow()

    private var lastDetailDeviceIp: String = ""
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null

    private fun appCtx(): Application = getApplication()

    private fun startForegroundOrService(intent: Intent): Result<Unit> = runCatching { appCtx().startForegroundService(intent); Unit }

    private fun dispatchResetVpnNetworkState() {
        if (!NetSentinelVpnService.requestResetNetworkStateInProcess()) {
            runCatching { appCtx().startService(Intent(appCtx(), NetSentinelVpnService::class.java).apply { action = NetSentinelVpnService.ACTION_RESET_NETWORK_STATE }) }
        }
    }

    private fun notifyVpnRulesChanged() {
        if (!repo.vpnRunning.value) return
        dispatchResetVpnNetworkState()
    }

    private fun toggleServiceCompat(enable: Boolean, serviceClass: Class<*>, startAction: String): Result<Unit> =
        if (enable) startForegroundOrService(Intent(appCtx(), serviceClass).apply { action = startAction })
        else runCatching { appCtx().stopService(Intent(appCtx(), serviceClass)); Unit }

    internal val profileCoord: ProfileLifecycleCoordinator = ProfileLifecycleCoordinator(
        repo = repo, scope = viewModelScope, readSnapshot = { LocalNetworkInfoProvider.readSnapshot(appCtx()) },
        postToast = ::postToast, onCancelNotifications = { BackgroundWatchdogService.cancelAllAlertNotifications(appCtx()) },
        onResetVpnState = ::dispatchResetVpnNetworkState
    )

    internal val routerOps: RouterOpsController = RouterOpsController(
        repo = repo, scope = viewModelScope, launchProfileJob = { start, block -> profileCoord.launchProfileJob(start, block) },
        postToast = ::postToast, setAiStatusNote = { aiDispatcher.setAiStatusNote(it) },
        navigateBrowser = { url, reply ->
            toolbox.setBrowserUrlDirect(url); reply?.let { aiDispatcher.setBrowserReply(it) }
            _uiEvents.tryEmit(AiUiEvent(tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "MODEM_BROWSER" else "BROWSER", browserUrl = url))
        }
    )

    internal val networkSweep: NetworkSweepOrchestrator = NetworkSweepOrchestrator(
        repo = repo, scope = viewModelScope, profileCoordinator = profileCoord,
        shieldPackManager = runCatching { SentinelApplication.instance.shieldPackManager }.getOrElse { ShieldPackManager.fromContext(appCtx()) },
        postToast = ::postToast, recomputeCorrelationOffMain = ::recomputeCorrelationOffMain,
        networkSnapshotProvider = { LocalNetworkInfoProvider.readSnapshot(appCtx()) },
        discoverLan = { snap, onProg -> LanDiscoveryEngine.discoverSubnet(appCtx(), snap, onProg) },
        scanWifi = { bssid -> WifiSpectrumAnalyzer.scanWifiEnvironment(appCtx(), bssid) },
        kernelProbe = { PrivilegedKernelBridge.probeSystemKernel(appCtx()) },
        syncMatchedRouterSnapshot = { router, epoch -> routerOps.syncPrimaryRouterSnapshot(router, epoch) },
        onInitSlaTargets = { snap, replace, epoch -> toolbox.initDefaultSlaTargets(snap, replace, epoch) },
        onNotifyVpnRulesChanged = ::notifyVpnRulesChanged
    )

    internal val toolbox: ToolboxDiagnosticsController = ToolboxDiagnosticsController(
        repo = repo, scope = viewModelScope, profileCoordinator = profileCoord, postToast = ::postToast,
        exportDirProvider = { File(appCtx().filesDir, "exports") },
        auditReportExporter = { DnsWhoisSubnetTools.exportSecurityAuditReport(appCtx(), repo.localNetwork.value, repo.wanTelemetry.value, repo.devices.value, repo.alerts.value) },
        vpnStartAction = { startForegroundOrService(Intent(appCtx(), NetSentinelVpnService::class.java).apply { action = NetSentinelVpnService.ACTION_START }) },
        vpnStopAction = { runCatching { appCtx().startService(Intent(appCtx(), NetSentinelVpnService::class.java).apply { action = NetSentinelVpnService.ACTION_STOP }); Unit }.recoverCatching { appCtx().stopService(Intent(appCtx(), NetSentinelVpnService::class.java)); Unit } },
        vpnRestartModeAction = { startForegroundOrService(Intent(appCtx(), NetSentinelVpnService::class.java).apply { action = NetSentinelVpnService.ACTION_RESTART_MODE }) },
        vpnTogglePcapAction = { if (NetSentinelVpnService.requestTogglePcapInProcess()) Result.success(Unit) else runCatching { appCtx().startService(Intent(appCtx(), NetSentinelVpnService::class.java).apply { action = NetSentinelVpnService.ACTION_TOGGLE_PCAP }); Unit } },
        vpnConsentPrepared = { VpnService.prepare(appCtx()) == null },
        emitVpnConsentEvent = { _uiEvents.tryEmit(AiUiEvent(requestVpnConsent = true)) },
        watchdogToggleAction = { en -> toggleServiceCompat(en, BackgroundWatchdogService::class.java, BackgroundWatchdogService.ACTION_START) },
        collectorToggleAction = { en -> toggleServiceCompat(en, TelemetryCollectorService::class.java, TelemetryCollectorService.ACTION_START) },
        onIsolateCameraRouterAction = { ip, routerId ->
            val epoch = repo.currentProfileEpoch()
            routerOps.executeAiRouterAction(
                AiRouterAction(
                    id = "cam-iso-${UUID.randomUUID().toString().take(8)}", target = RouterCommandTarget.MIKROTIK_ISOLATE_WAN,
                    action = "ADD", payload = ip, description = "Cô lập Camera/IoT $ip khỏi Internet",
                    rollbackHint = "/ip firewall filter remove [find src-address=\"$ip\"]", riskLevel = CommandRiskLevel.SAFE,
                    sessionId = repo.sessionId, profileId = repo.activeProfileId.value, profileEpoch = epoch
                ),
                routerId = routerId
            )
        }
    )

    internal val fleetSync: FleetSyncOtaController = FleetSyncOtaController(
        repo = repo, scope = viewModelScope, profileCoordinator = profileCoord,
        recomputeCorrelationOffMain = ::recomputeCorrelationOffMain, postToast = ::postToast,
        otaApkDownloader = { info, onProg -> OtaUpdater.downloadAndVerifyApk(appCtx(), info, onProg) },
        apkSigningVerifier = { file -> OtaUpdater.verifyApkSigningLineage(appCtx(), file) }
    )

    internal val aiDispatcher: AiCommandOsDispatcher = AiCommandOsDispatcher(
        repo = repo, scope = viewModelScope, profileCoordinator = profileCoord, networkSweep = networkSweep,
        routerOps = routerOps, toolbox = toolbox, fleetSync = fleetSync,
        recomputeCorrelationOffMain = ::recomputeCorrelationOffMain, emitUiEvent = { _uiEvents.tryEmit(it) }, postToast = ::postToast,
        postAlertNotif = { title, body, notifId, epoch -> BackgroundWatchdogService.postAlertNotification(appCtx(), title, body, notifId = notifId, expectedEpoch = epoch) },
        networkSnapshotProvider = { LocalNetworkInfoProvider.readSnapshot(appCtx()) },
        scanWifi = { bssid -> WifiSpectrumAnalyzer.scanWifiEnvironment(appCtx(), bssid) },
        kernelProbe = { PrivilegedKernelBridge.probeSystemKernel(appCtx()) },
        onNotifyVpnRulesChanged = ::notifyVpnRulesChanged
    )

    internal val autonomyCoordinator: AutonomyCoordinator = AutonomyCoordinator(
        repo = repo, scope = viewModelScope, profileCoordinator = profileCoord, networkSweep = networkSweep,
        routerOps = routerOps, toolbox = toolbox, fleetSync = fleetSync,
        watchdogStarter = { toggleServiceCompat(true, BackgroundWatchdogService::class.java, BackgroundWatchdogService.ACTION_START) },
        watchdogStopper = { toggleServiceCompat(false, BackgroundWatchdogService::class.java, BackgroundWatchdogService.ACTION_START) },
        executeConfirmedHighRiskAppCommand = { cmd, ep -> aiDispatcher.executeConfirmedHighRiskCommand(cmd, ep) },
        undoPlaybookRunFn = { runId -> aiDispatcher.undoPlaybookRun(runId) },
        selectAiModelFn = { m -> aiDispatcher.selectAiModelQuick(m) },
        inDozeProvider = { runCatching { appCtx().getSystemService(PowerManager::class.java)?.isDeviceIdleMode == true }.getOrDefault(false) },
        postToast = ::postToast, onNotifyVpnRulesChanged = ::notifyVpnRulesChanged,
        isAppInForeground = { runCatching { ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) }.getOrDefault(true) }
    )

    // --- Delegated StateFlows (preserving existing ViewModel API + new v3 flows) ---
    val scanProgress: StateFlow<Float> = networkSweep.scanProgress
    val scanStatus: StateFlow<String> = networkSweep.scanStatus
    val isScanningLan: StateFlow<Boolean> = networkSweep.isScanningLan
    val isScanningPorts: StateFlow<Boolean> = networkSweep.isScanningPorts
    val portScanProgress: StateFlow<Float> = networkSweep.portScanProgress
    val wifiScanning: StateFlow<Boolean> = networkSweep.wifiScanning
    val forensicsBusy: StateFlow<Boolean> = networkSweep.forensicsBusy
    val meshBusy: StateFlow<Boolean> = networkSweep.meshBusy
    val deepAuditBusy: StateFlow<Boolean> = networkSweep.deepAuditBusy
    val deepAuditStatus: StateFlow<String> = networkSweep.deepAuditStatus
    val hostAuditBusy: StateFlow<Boolean> = networkSweep.hostAuditBusy
    val hostAuditFindings: StateFlow<Map<String, List<ExploitFinding>>> = networkSweep.hostAuditFindings
    val fullSweepBusy: StateFlow<Boolean> = networkSweep.fullSweepBusy
    val fullSweepStatus: StateFlow<String> = networkSweep.fullSweepStatus
    val autopilotProgress: StateFlow<Float> = networkSweep.autopilotProgress
    val activeShieldPacks: StateFlow<Set<ShieldPackId>> = repo.activeShieldPacks

    val mikrotikState: StateFlow<MikroTikResourceInfo?> = routerOps.mikrotikState
    val mikrotikBusy: StateFlow<Boolean> = routerOps.mikrotikBusy
    val sshOutput: StateFlow<String> = routerOps.sshOutput
    val sshBusy: StateFlow<Boolean> = routerOps.sshBusy
    val mikrotikRestState: StateFlow<MikroTikRestSnapshot?> = routerOps.mikrotikRestState
    val mikrotikRestBusy: StateFlow<Boolean> = routerOps.mikrotikRestBusy
    val lastConfigDiff: StateFlow<String> = routerOps.lastConfigDiff
    val latestConfigDiff: StateFlow<ConfigDiffEngine.DiffSummary?> = routerOps.latestConfigDiff
    val pinsVersion: StateFlow<Long> = routerOps.pinsVersion
    val enterpriseConnectorState: StateFlow<EnterpriseConnectorSnapshot?> = routerOps.enterpriseConnectorState
    val routerActionBusy: StateFlow<Boolean> = routerOps.routerActionBusy

    val snmpResults: StateFlow<List<SnmpVarBind>> = toolbox.snmpResults
    val snmpStatus: StateFlow<String> = toolbox.snmpStatus
    val snmpBusy: StateFlow<Boolean> = toolbox.snmpBusy
    val onvifResult: StateFlow<OnvifProbeResult?> = toolbox.onvifResult
    val onvifBusy: StateFlow<Boolean> = toolbox.onvifBusy
    val sslAuditResult: StateFlow<SslCertAuditResult?> = toolbox.sslAuditResult
    val sslBusy: StateFlow<Boolean> = toolbox.sslBusy
    val speedTestBusy: StateFlow<Boolean> = toolbox.speedTestBusy
    val exportReportBusy: StateFlow<Boolean> = toolbox.exportReportBusy
    val slaMonitoring: StateFlow<Boolean> = toolbox.slaMonitoring
    val pingToolLog: StateFlow<List<String>> = toolbox.pingToolLog
    val pingToolHistory: StateFlow<List<Long>> = toolbox.pingToolHistory
    val pingRunning: StateFlow<Boolean> = toolbox.pingRunning
    val tracerouteHops: StateFlow<List<WanMonitorEngine.TracerouteHop>> = toolbox.tracerouteHops
    val tracerouteRunning: StateFlow<Boolean> = toolbox.tracerouteRunning
    val dnsDigResult: StateFlow<DnsWhoisSubnetTools.DnsDigResult?> = toolbox.dnsDigResult
    val whoisOutput: StateFlow<String> = toolbox.whoisOutput
    val rawSocketOutput: StateFlow<String> = toolbox.rawSocketOutput
    val toolboxPortResults: StateFlow<List<PortFinding>> = toolbox.toolboxPortResults
    val toolBusy: StateFlow<Boolean> = toolbox.toolBusy
    val customPortScanOutput: StateFlow<String> = toolbox.customPortScanOutput
    val toolboxGwAudit: StateFlow<GatewayHardwareSignature?> = toolbox.toolboxGwAudit
    val browserUrl: StateFlow<String> = toolbox.browserUrl
    val browserOpenSeq: StateFlow<Long> = toolbox.browserOpenSeq
    val pcapStats: StateFlow<PcapLiveStats> = toolbox.pcapStats
    val pcapFiles: StateFlow<List<File>> = toolbox.pcapFiles
    val domainStats: StateFlow<List<DomainTrafficStat>> = repo.domainStats

    val vpsBusy: StateFlow<Boolean> = fleetSync.vpsBusy
    val vpsStatusNote: StateFlow<String> = fleetSync.vpsStatusNote
    val lastSyncEtag: StateFlow<String> = fleetSync.lastSyncEtag
    val fleetIocs: StateFlow<List<FleetIocNotice>> = fleetSync.fleetIocs
    val autoBlockFleetIocs: StateFlow<Boolean> = fleetSync.autoBlockFleetIocs
    val otaUpdateInfo: StateFlow<OtaUpdateInfo?> = fleetSync.otaUpdateInfo
    val otaStatus: StateFlow<String> = fleetSync.otaStatus
    val otaBusy: StateFlow<Boolean> = fleetSync.otaBusy
    val otaChecking: StateFlow<Boolean> = fleetSync.otaChecking
    val otaDownloading: StateFlow<Boolean> = fleetSync.otaDownloading
    val otaDownloadProgress: StateFlow<Float> = fleetSync.otaDownloadProgress

    val aiBusy: StateFlow<Boolean> = aiDispatcher.aiBusy
    val aiStatusNote: StateFlow<String> = aiDispatcher.aiStatusNote
    val liveAiToolEvents: StateFlow<List<AiToolExecutionRecord>> = aiDispatcher.liveAiToolEvents
    val browserAiBusy: StateFlow<Boolean> = aiDispatcher.browserAiBusy
    val browserAiReply: StateFlow<String> = aiDispatcher.browserAiReply
    val browserWebActions: StateFlow<List<WebDomAction>> = aiDispatcher.browserWebActions
    val browserRouterActions: StateFlow<List<AiRouterAction>> = aiDispatcher.browserRouterActions
    val browserLastSnapshot: StateFlow<WebPageSnapshot?> = aiDispatcher.browserLastSnapshot
    val appCommandBusy: StateFlow<Boolean> = aiDispatcher.appCommandBusy
    val streamingAiText: StateFlow<String> = aiDispatcher.streamingAiText
    val aiHubConfig: StateFlow<AiHubConfig> = aiDispatcher.aiHubConfig
    val playbooks: StateFlow<List<AutomationPlaybook>> = aiDispatcher.playbooks
    val playbookRuns: StateFlow<List<PlaybookRunRecord>> = aiDispatcher.playbookRuns
    val aiAutoActions: StateFlow<List<AiAutoActionRecord>> = repo.aiAutoActions
    val aiProposals: StateFlow<List<AiRepairProposal>> = repo.aiProposals
    val autonomyRuntimeStatus: StateFlow<AiAutonomyRuntimeStatus> = repo.autonomyRuntimeStatus
    val watchdogDesiredEnabled: StateFlow<Boolean> = repo.watchdogDesiredEnabled

    init {
        profileCoord.onTransitionCleanup = { _, cancelLanScan, cancelFullSweep, callerJob ->
            lastDetailDeviceIp = ""
            networkSweep.cancelForProfileTransition(callerJob, cancelLanScan, cancelFullSweep)
            routerOps.cancelForProfileTransition(callerJob)
            toolbox.cancelForProfileTransition(callerJob)
            fleetSync.cancelForProfileTransition(callerJob)
            aiDispatcher.cancelForProfileTransition(callerJob, cancelFullSweep)
            autonomyCoordinator.cancelForProfileTransition(callerJob)
        }
        profileCoord.onInitDefaultSlaTargets = { snap, force, ep -> toolbox.initDefaultSlaTargets(snap, force, ep) }
        profileCoord.onScanWifiSpectrum = { networkSweep.scanWifiSpectrum() }
        profileCoord.onStartLanDiscovery = { networkSweep.startLanDiscovery() }
        profileCoord.isScanningLanOrSweep = { networkSweep.isScanningLan.value || networkSweep.fullSweepBusy.value }
        profileCoord.onResetBrowserUrlToDefault = { toolbox.resetBrowserUrlToDefault() }
        profileCoord.onResolveDefaultBrowserUrl = { gw, onlyPlaceholder -> toolbox.resolveAndUpdateDefaultBrowserUrl(gw, onlyPlaceholder) }
        profileCoord.onNetworkSwitchedForAutonomy = { autonomyCoordinator.onNetworkSwitched() }
        aiDispatcher.onStartWatchdogIfDesired = { autonomyCoordinator.startWatchdogIfDesiredAndEnabled() }
        aiDispatcher.onTriggerStartupCycle = { autonomyCoordinator.scheduleAutonomousCycle(AiAutonomyOrchestrator.TriggerSource.FOREGROUND_STARTUP, forceRun = false) }
        profileCoord.startExternalProfileObserver()
        registerLiveNetworkObserver()
        profileCoord.refreshNetworkAndWan(autoScanIfSwitched = true)
        fleetSync.checkOtaUpdate(silent = true)
        viewModelScope.launch(Dispatchers.IO) {
            toolbox.pruneAndListPcaps()
            _lastCrashReport.value = runCatching { SentinelApplication.instance.readLastCrashReport() }.getOrNull()
        }
        viewModelScope.launch(Dispatchers.IO) {
            combine(repo.aiConfig, repo.vpsConfig, repo.routers, routerOps.pinsVersion, repo.vaultHealthWarning) { _, _, _, _, _ -> Unit }
                .collect { _vaultStatusSummary.value = runCatching { repo.vault.vaultStatusSummary() }.getOrDefault("") }
        }
        viewModelScope.launch(Dispatchers.IO) {
            combine(repo.activeProfileId, routerOps.pinsVersion, repo.routers) { _, _, _ -> Unit }
                .collect { _activeProfileRouterPins.value = runCatching { routerOps.listRouterPinsForActiveProfile() }.getOrDefault(emptyList<SshKnownHostPin>() to emptyList()) }
        }
    }

    fun dismissLastCrashReport() { _lastCrashReport.value = null; viewModelScope.launch(Dispatchers.IO) { runCatching { SentinelApplication.instance.clearLastCrashReport() } } }
    fun refreshVaultStatusSummary() { viewModelScope.launch(Dispatchers.IO) { _vaultStatusSummary.value = runCatching { repo.vault.vaultStatusSummary() }.getOrDefault("") } }
    fun refreshActiveProfileRouterPins() { viewModelScope.launch(Dispatchers.IO) { _activeProfileRouterPins.value = runCatching { routerOps.listRouterPinsForActiveProfile() }.getOrDefault(emptyList<SshKnownHostPin>() to emptyList()) } }

    internal suspend fun recomputeCorrelationOffMain(expectedEpoch: Long): CorrelationReport =
        withContext(Dispatchers.Default) {
            repo.recomputeCorrelation(expectedEpoch = expectedEpoch)
        }

    private fun registerLiveNetworkObserver() {
        val cm = appCtx().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = profileCoord.scheduleNetworkReconcile()
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = profileCoord.scheduleNetworkReconcile()
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) = profileCoord.scheduleNetworkReconcile()
                override fun onLost(network: Network) = profileCoord.scheduleNetworkReconcile()
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = profileCoord.scheduleNetworkReconcile()
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = profileCoord.scheduleNetworkReconcile()
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) = profileCoord.scheduleNetworkReconcile()
                override fun onLost(network: Network) = profileCoord.scheduleNetworkReconcile()
            }
        }
        runCatching { cm.registerDefaultNetworkCallback(cb); defaultNetworkCallback = cb }
    }

    fun consumeToast() { _toastMessage.value = null }
    fun postToast(msg: String) { _toastMessage.value = msg; _toastChannel.trySend(msg) }

    // --- Profile & Workspace ---
    fun switchNetworkProfile(profileId: String) = profileCoord.switchNetworkProfile(profileId)
    fun createFreshNetworkProfile(name: String, bindCurrentNetwork: Boolean = true) = profileCoord.createFreshNetworkProfile(name, bindCurrentNetwork)
    fun renameNetworkProfile(profileId: String, newName: String) = profileCoord.renameNetworkProfile(profileId, newName)
    fun deleteNetworkProfile(profileId: String) = profileCoord.deleteNetworkProfile(profileId)
    fun bindCurrentNetworkToProfile(profileId: String) = profileCoord.bindCurrentNetworkToProfile(profileId)
    fun setAutoProfileSwitch(enabled: Boolean) = profileCoord.setAutoProfileSwitch(enabled)
    fun setAppExperienceMode(mode: AppExperienceMode) = profileCoord.setAppExperienceMode(mode)
    fun resetCurrentNetworkWorkspace() { profileCoord.resetCurrentNetworkWorkspace(); refreshVaultStatusSummary(); refreshActiveProfileRouterPins() }
    fun refreshNetworkAndWan(autoScanIfSwitched: Boolean = false) = profileCoord.refreshNetworkAndWan(autoScanIfSwitched)

    fun prepareForDeviceDetail(ip: String) {
        if (lastDetailDeviceIp == ip) return
        lastDetailDeviceIp = ip
        routerOps.prepareForDeviceDetail(ip)
        toolbox.prepareForDeviceDetail()
    }

    // --- LAN / Wi-Fi / Mesh / Defensive Audit / Shield Packs ---
    fun startLanDiscovery() = networkSweep.startLanDiscovery()
    fun addManualDevice(ip: String, label: String, category: DeviceCategory) = networkSweep.addManualDevice(ip, label, category)
    fun deepScanDevicePorts(ip: String, profile: PortVulnerabilityScanner.ScanProfile) = networkSweep.deepScanDevicePorts(ip, profile)
    fun scanWifiSpectrum() = networkSweep.scanWifiSpectrum()
    fun runStandaloneDeepForensics() = networkSweep.runStandaloneDeepForensics()
    fun runStandaloneMeshAudit() = networkSweep.runStandaloneMeshAudit()
    fun runFullSystemDeepAudit() = networkSweep.runFullSystemDeepAudit()
    fun auditSingleHostDeep(ip: String) = networkSweep.auditSingleHostDeep(ip)
    fun toggleShieldPack(packId: ShieldPackId, enabled: Boolean? = null) {
        viewModelScope.launch { networkSweep.toggleShieldPack(packId, enabled) }
    }

    // --- Router Management & ConfigDiff & TOFU Pins ---
    fun saveRouterProfileValidated(profile: RouterProfile): Boolean = routerOps.saveRouterProfileValidated(profile).also { if (it) refreshVaultStatusSummary() }
    fun fetchMikroTikRest(profile: RouterProfile) = routerOps.fetchMikroTikRest(profile)
    fun fetchEnterpriseConnector(profile: RouterProfile) = routerOps.fetchEnterpriseConnector(profile)
    fun queryMikroTik(ip: String, port: Int, user: String, pass: String, useTls: Boolean) = routerOps.queryMikroTik(ip, port, user, pass, useTls)
    fun blockIpOnMikroTik(routerIp: String, port: Int, user: String, pass: String, useTls: Boolean, ipToBlock: String) = routerOps.blockIpOnMikroTik(routerIp, port, user, pass, useTls, ipToBlock)
    fun runSshCommand(ip: String, port: Int, user: String, pass: String, command: String) = routerOps.runSshCommand(ip, port, user, pass, command)
    fun backupDeviceConfigViaSsh(ip: String, deviceName: String, port: Int, user: String, pass: String, exportCmd: String) = routerOps.backupDeviceConfigViaSsh(ip, deviceName, port, user, pass, exportCmd)
    fun compareConfigBackups(older: ConfigBackupRecord, newer: ConfigBackupRecord) = routerOps.compareConfigBackups(older, newer)
    fun executeAiRouterAction(action: AiRouterAction, routerId: String? = null) = routerOps.executeAiRouterAction(action, routerId)
    fun listRouterPinsForActiveProfile(): Pair<List<SshKnownHostPin>, List<LanTlsCertPin>> = _activeProfileRouterPins.value
    fun saveLanTlsPin(pin: LanTlsCertPin) { routerOps.saveLanTlsPin(pin); refreshActiveProfileRouterPins(); refreshVaultStatusSummary() }
    fun clearRouterPin(targetKey: String, isSsh: Boolean) { routerOps.clearRouterPin(targetKey, isSsh); refreshActiveProfileRouterPins(); refreshVaultStatusSummary() }
    fun retrustRouterPin(routerId: String, newFingerprint: String, isSsh: Boolean = false): Boolean = routerOps.retrustRouterPin(routerId, newFingerprint, isSsh).also { if (it) { refreshActiveProfileRouterPins(); refreshVaultStatusSummary() } }

    // --- Toolbox, SLA, VPN, PCAP, ONVIF, WoL, UPnP ---
    fun addCustomSlaTarget(label: String, host: String) = toolbox.addCustomSlaTarget(label, host)
    fun removeCustomSlaTarget(host: String) = toolbox.removeCustomSlaTarget(host)
    fun toggleSlaMonitor() = toolbox.toggleSlaMonitor()
    fun setVpnModeAndNotify(mode: VpnInspectionMode) = toolbox.setVpnModeAndNotify(mode)
    fun startVpnService() = toolbox.startVpnService()
    fun stopVpnService() = toolbox.stopVpnService()
    fun togglePcapRecording() = toolbox.togglePcapRecording()
    fun toggleCollectorService() = toolbox.toggleCollectorService()
    fun toggleWatchdogService() = toolbox.toggleWatchdogService()
    fun runSnmpWalk(ip: String, port: Int, community: String, rootOid: String) = toolbox.runSnmpWalk(ip, port, community, rootOid)
    @JvmOverloads fun probeOnvifCamera(ip: String, port: Int, user: String, pass: String, allowCleartextBasicFallback: Boolean = false) = toolbox.probeOnvifCamera(ip, port, user, pass, allowCleartextBasicFallback)
    fun saveOnvifSnapshotFile(ip: String) { toolbox.saveOnvifSnapshotFileOffMain(ip) }
    @JvmOverloads fun sendWakeOnLan(mac: String, targetIp: String = "") = toolbox.sendWakeOnLan(mac, targetIp)
    fun runWanSpeedTest() = toolbox.runWanSpeedTest()
    fun auditSslCertificate(host: String, port: Int) = toolbox.auditSslCertificate(host, port)
    fun exportAuditReportFile(): File = toolbox.exportAuditReportFile()
    fun exportAuditReportAsync(onReady: (File) -> Unit, onFinished: () -> Unit = {}) = toolbox.exportAuditReportAsync(onReady, onFinished)
    fun clearPingToolLog() = toolbox.clearPingToolLog()
    fun togglePingTool(host: String) = toolbox.togglePingTool(host)
    fun runTracerouteTool(host: String) = toolbox.runTracerouteTool(host)
    fun runDnsDigTool(domain: String, type: String, server: String) = toolbox.runDnsDigTool(domain, type, server)
    fun runWhoisTool(query: String) = toolbox.runWhoisTool(query)
    fun runToolboxPortScan(ip: String, portsSpec: String) = toolbox.runToolboxPortScan(ip, portsSpec)
    fun runToolboxCustomPortScan(targetIp: String, portSpec: String) = toolbox.runToolboxCustomPortScan(targetIp, portSpec)
    fun runToolboxGatewayAudit(targetIp: String) = toolbox.runToolboxGatewayAudit(targetIp)
    fun runRawSocketTool(host: String, port: Int, isUdp: Boolean, payload: String, isHex: Boolean) = toolbox.runRawSocketTool(host, port, isUdp, payload, isHex)
    fun openInAdminBrowser(url: String) = toolbox.openInAdminBrowser(url)
    fun syncBrowserBarUrl(url: String) = toolbox.syncBrowserBarUrl(url)
    suspend fun probeGatewayDefaultUrl(gatewayIp: String): String = toolbox.probeGatewayDefaultUrl(gatewayIp)
    fun pruneAndListPcaps() { viewModelScope.launch(Dispatchers.IO) { toolbox.pruneAndListPcaps() } }
    fun deleteUpnpMappingConfirmed(controlUrl: String, serviceType: String, externalPort: Int, protocol: String, confirmedByUser: Boolean) {
        viewModelScope.launch(Dispatchers.IO) { toolbox.deleteUpnpMappingConfirmed(controlUrl, serviceType, externalPort, protocol, confirmedByUser) }
    }
    fun isolateCameraFromWan(ip: String, routerId: String? = null) = toolbox.isolateCameraFromWan(ip, routerId)

    // --- VPS Fleet Sync & OTA ---
    fun saveVpsSettings(baseUrl: String, token: String, agentName: String, autoSync: Boolean): Boolean = fleetSync.saveVpsSettings(baseUrl, token, agentName, autoSync).also { if (it) refreshVaultStatusSummary() }
    fun testVpsHealth(baseUrl: String, token: String, agentName: String, autoSync: Boolean) = fleetSync.testVpsHealth(baseUrl, token, agentName, autoSync)
    fun syncTelemetryToVpsNow() = fleetSync.syncTelemetryToVpsNow()
    fun pullFirewallPolicyFromVps() = fleetSync.pullFirewallPolicyFromVps()
    fun pullSyncBundleFromVps() = fleetSync.pullSyncBundleFromVps()
    fun approveFleetIocBlock(iocId: String) = fleetSync.approveFleetIocBlock(iocId)
    fun setAutoBlockFleetIocs(enabled: Boolean) = fleetSync.setAutoBlockFleetIocs(enabled)
    fun checkOtaUpdate(silent: Boolean = false) = fleetSync.checkOtaUpdate(silent)
    fun downloadAndInstallOta(onReadyToInstall: (File) -> Unit) = fleetSync.downloadAndInstallOta(onReadyToInstall)

    // --- AI Command OS, Playbooks & Hub ---
    fun saveAiHubConfig(config: AiHubConfig): Boolean = aiDispatcher.saveAiHubConfig(config).also { if (it) refreshVaultStatusSummary() }
    fun saveAiProviderSettings(baseUrl: String, apiKey: String, selectedModel: String): Boolean = aiDispatcher.saveAiProviderSettings(baseUrl, apiKey, selectedModel).also { if (it) refreshVaultStatusSummary() }
    fun scanAiModelsFromApi(baseUrl: String, apiKey: String) = aiDispatcher.scanAiModelsFromApi(baseUrl, apiKey)
    fun testAiProvider(baseUrl: String, apiKey: String, selectedModel: String) = aiDispatcher.testAiProvider(baseUrl, apiKey, selectedModel)
    fun runAiNetworkAnalysis(mode: AiAnalysisMode, customQuestion: String = "") = aiDispatcher.runAiNetworkAnalysis(mode, customQuestion)
    fun runBrowserAiAssist(snapshot: WebPageSnapshot, userGoal: String, onAutoDriveWebActions: (List<WebDomAction>) -> Unit = {}) = aiDispatcher.runBrowserAiAssist(snapshot, userGoal, onAutoDriveWebActions)
    fun runAiAutopilotRequest(userRequest: String) = aiDispatcher.runAiAutopilotRequest(userRequest)
    fun runFull360SweepAndAiObserve(triggerAi: Boolean = true) = aiDispatcher.runFull360SweepAndAiObserve(triggerAi)
    fun analyzeSpecificAlertWithAi(alert: SecurityAlert) = aiDispatcher.analyzeSpecificAlertWithAi(alert)
    fun diagnoseSpecificDeviceWithAi(device: NetworkDevice) = aiDispatcher.diagnoseSpecificDeviceWithAi(device)
    fun toggleAiAutoObserver(enabled: Boolean) = aiDispatcher.toggleAiAutoObserver(enabled)
    fun setAiAutoCooldown(minutes: Int) = aiDispatcher.setAiAutoCooldown(minutes)
    fun toggleAiAutoNotify(notify: Boolean) = aiDispatcher.toggleAiAutoNotify(notify)
    fun toggleAiAutoFixSafe(enabled: Boolean) = aiDispatcher.toggleAiAutoFixSafe(enabled)
    fun updateAiAdvancedSettings(settings: AiAdvancedSettings) = aiDispatcher.updateAiAdvancedSettings(settings)
    fun selectAiModelQuick(model: String) = aiDispatcher.selectAiModelQuick(model)
    fun clearConsumerAiKeys(defaultBaseUrl: String = AiProviderConfig.DEFAULT_AI_BASE_URL): Boolean = repo.clearAllAiKeys(defaultBaseUrl).also { refreshVaultStatusSummary() }
    fun wipeAllEncryptedCredentials() { aiDispatcher.wipeAllEncryptedCredentials(); refreshVaultStatusSummary(); refreshActiveProfileRouterPins() }
    fun togglePlaybook(playbookId: String, enabled: Boolean? = null): Boolean = aiDispatcher.togglePlaybook(playbookId, enabled)
    fun undoPlaybookRun(runId: String) { viewModelScope.launch { aiDispatcher.undoPlaybookRun(runId) } }
    fun buildRedactedAppStateSummary(): String = aiDispatcher.buildRedactedAppStateSummary()
    fun runAiModelDiagnosticsAndFallback() = aiDispatcher.runAiModelDiagnosticsAndFallback()
    fun isValidCurrentExecutionIdentity(sessionId: String, profileId: String, profileEpoch: Long): Boolean = aiDispatcher.isValidCurrentExecutionIdentity(sessionId, profileId, profileEpoch)
    fun isValidCurrentExecutionIdentity(cmd: AiAppCommand): Boolean = aiDispatcher.isValidCurrentExecutionIdentity(cmd)
    fun isValidCurrentExecutionIdentity(act: AiRouterAction): Boolean = aiDispatcher.isValidCurrentExecutionIdentity(act)
    fun executeAiAppCommand(cmd: AiAppCommand) = aiDispatcher.executeAiAppCommand(cmd)
    fun approveHighRiskCommand(cmd: AiAppCommand) = aiDispatcher.approveHighRiskCommand(cmd)
    fun rejectHighRiskCommand(cmd: AiAppCommand) = aiDispatcher.rejectHighRiskCommand(cmd)
    fun undoAiCommandAuditEntry(entryId: String) = aiDispatcher.undoAiCommandAuditEntry(entryId)
    fun onAppForegrounded() = autonomyCoordinator.onAppForegrounded()
    fun setConsumerAutonomyMasterEnabled(enabled: Boolean) = autonomyCoordinator.setConsumerAutonomyMasterEnabled(enabled)
    fun runAutonomousCycleNow() = autonomyCoordinator.runAutonomousCycleNow()
    fun approveRepairProposal(proposal: AiRepairProposal, onRequestVpn: (VpnInspectionMode) -> Unit = {}, onOpenModemBrowser: (String) -> Unit = {}) =
        autonomyCoordinator.approveRepairProposal(proposal, onRequestVpn, onOpenModemBrowser)
    fun secondaryActionRepairProposal(proposal: AiRepairProposal) = autonomyCoordinator.secondaryActionRepairProposal(proposal)
    fun dismissRepairProposal(proposalId: String) { autonomyCoordinator.dismissRepairProposal(proposalId) }
    fun undoAutoAction(actionId: String) { viewModelScope.launch { autonomyCoordinator.undoAutoAction(actionId) } }

    override fun onCleared() {
        profileCoord.onCleared()
        fleetSync.onCleared()
        aiDispatcher.onCleared()
        autonomyCoordinator.onCleared()
        _toastChannel.close()
        defaultNetworkCallback?.let { cb ->
            val cm = appCtx().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        defaultNetworkCallback = null
        super.onCleared()
    }

    enum class LiveToolAuthorityDecision { ALLOW, DENY_INSUFFICIENT_AUTHORITY, REQUIRE_EXPLICIT_CONFIRM, DENY_BLOCKED }

    data class LiveToolGateResult(
        val decision: LiveToolAuthorityDecision,
        val reason: String = "",
        val confirmTarget: AiAppCommandTarget? = null,
        val confirmAction: String = "",
        val confirmPayload: String = "",
        val confirmDescription: String = ""
    )

    data class ModelConfigureResult(
        val ok: Boolean,
        val message: String,
        val nextConfig: AiProviderConfig,
        val nextAdvanced: AiAdvancedSettings,
        val changed: Boolean
    )

    sealed class HighRiskRouterResolution {
        data class DirectRouter(val router: RouterProfile) : HighRiskRouterResolution()
        data class BrowserGuidanceOnly(val reason: String) : HighRiskRouterResolution()
        data class Rejected(val reason: String) : HighRiskRouterResolution()
    }

    /** Thread-safe bounded LRU-style insertion-order map that evicts ONLY the oldest entry when full. */
    class BoundedLruMap<K, V>(private val maxEntries: Int = 64) {
        private val backing = object : LinkedHashMap<K, V>(16, 0.75f, false) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<K, V>?): Boolean = size > maxEntries
        }
        @Synchronized fun put(key: K, value: V) { backing[key] = value }
        @Synchronized fun get(key: K): V? = backing[key]
        @Synchronized fun remove(key: K): V? = backing.remove(key)
        @Synchronized fun size(): Int = backing.size
        @Synchronized fun clear() { backing.clear() }
    }

    /** Thread-safe coordinator preventing external observers from racing local profile mutations. */
    class ProfileTransitionGuard(initialEpoch: Long = 0L) {
        private val lock = Any()
        private var lastHandledEpoch: Long = initialEpoch
        private var activeLocalMutations: Int = 0
        private var deferredExternalCheck: Boolean = false

        inline fun <T> withLocalMutation(
            currentEpochProvider: () -> Long,
            onDeferredExternalTransition: () -> Unit = {},
            block: () -> T
        ): T {
            enterLocalMutation()
            return try { block() } finally {
                if (exitLocalMutation(currentEpochProvider())) onDeferredExternalTransition()
            }
        }
        fun enterLocalMutation() = synchronized(lock) { activeLocalMutations++ }
        fun markEpochHandled(epoch: Long) = synchronized(lock) { if (epoch > lastHandledEpoch) lastHandledEpoch = epoch }
        fun exitLocalMutation(currentEpoch: Long): Boolean = synchronized(lock) {
            activeLocalMutations = (activeLocalMutations - 1).coerceAtLeast(0)
            if (activeLocalMutations == 0 && deferredExternalCheck) { deferredExternalCheck = false; currentEpoch != lastHandledEpoch } else false
        }
        fun tryClaimExternalTransition(currentEpoch: Long): Boolean = synchronized(lock) {
            when {
                activeLocalMutations > 0 -> { deferredExternalCheck = true; false }
                currentEpoch == lastHandledEpoch -> false
                else -> { lastHandledEpoch = currentEpoch; true }
            }
        }
    }

    companion object {
        private const val MAX_HOST_AUDIT_ENTRIES = 64
        private val ROUTER_HIGH_RISK_TARGETS = setOf(AiAppCommandTarget.ROUTER_REBOOT, AiAppCommandTarget.ROUTER_FACTORY_RESET, AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE)
        private val EXPERIENCE_IT_PRO_TOKENS = setOf("IT_PRO", "IT", "PRO", "ADVANCED", "EXPERT", "ENGINEER")
        private val EXPERIENCE_SIMPLE_TOKENS = setOf("SIMPLE", "CONSUMER", "BASIC", "EASY", "NORMAL")
        private val TOKEN_SPLIT_REGEX = Regex("[^A-Za-z0-9_]+")
        private val API_KEY_NORMALIZE_REGEX = Regex("""[\s_-]+""")
        private val SERVICE_ENABLE_ALLOWLIST = setOf("ON", "START", "TRUE", "1", "ENABLE")
        private val ROUTER_SERVICE_DEFAULT_PORTS = mapOf("telnet" to 23, "ftp" to 21, "www" to 80, "www-ssl" to 443, "ssh" to 22, "api" to 8728, "api-ssl" to 8729, "winbox" to 8291)
        private val READ_ONLY_LIVE_TOOLS = setOf(
            "AI_MODEL_INSPECT", "AI_MODEL_TEST", "APP_GET_STATE", "MODEM_WEB_INSPECT", "SCAN_LAN", "SCAN_PORTS",
            "AUDIT_GATEWAY", "INSPECT_MESH", "INSPECT_DEVICE_HTTP", "RUN_FORENSICS", "DNS_DIG", "PING_HOST",
            "TRACEROUTE", "DEFENSIVE_POSTURE_AUDIT", "HOST_SERVICE_DIAGNOSTIC", "CUSTOM_PORT_SCAN", "UPNP_NAT_DUMP",
            "SNMP_ARP_HARVEST", "UPSTREAM_MODEM_PROBE", "KERNEL_SYS_PROBE", "ROUTER_READ", "PLAYBOOK_LIST"
        )
        private val SERVICE_CONTROL_SPECS = mapOf(
            "WATCHDOG" to (AiAppCommandTarget.APP_WATCHDOG_CONTROL to "Watchdog 24/7"),
            "AI_OBSERVER" to (AiAppCommandTarget.APP_AI_OBSERVER_CONTROL to "AI Observer nền"),
            "SLA_MONITOR" to (AiAppCommandTarget.APP_SLA_MONITOR_CONTROL to "Đo SLA Ping"),
            "AUTO_PROFILE_SWITCH" to (AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH to "Tự động chuyển Profile"),
            "DARK_THEME" to (AiAppCommandTarget.APP_THEME_CONTROL to "Giao diện Sáng/Tối"),
            "DLP_THRESHOLD" to (AiAppCommandTarget.APP_DLP_THRESHOLD to "Ngưỡng DLP")
        )

        /** E3: Suspending catching wrapper that ALWAYS rethrows [CancellationException]. */
        suspend inline fun <T> runSuspendCatching(crossinline block: suspend () -> T): Result<T> =
            try { Result.success(block()) } catch (ce: CancellationException) { throw ce } catch (e: Throwable) { Result.failure(e) }

        /** E1: Fail-closed PROFILE_DELETE target resolver (returns null on blank/unmatched query). */
        fun resolveProfileDeleteTarget(profiles: List<NetworkProfile>, rawQuery: String): NetworkProfile? =
            rawQuery.trim().takeIf { it.isNotBlank() }?.let { q -> profiles.firstOrNull { it.id == q || it.name.equals(q, ignoreCase = true) } }

        /** I3: Whole-token experience mode parser preventing substring collisions in "EDIT"/"SWITCH". */
        fun parseExperienceModeTarget(payload: String, action: String = ""): AppExperienceMode? {
            fun match(txt: String): AppExperienceMode? {
                val tok = txt.uppercase().split(TOKEN_SPLIT_REGEX).filter { it.isNotBlank() }
                return when { tok.any { it in EXPERIENCE_IT_PRO_TOKENS } -> AppExperienceMode.IT_PRO; tok.any { it in EXPERIENCE_SIMPLE_TOKENS } -> AppExperienceMode.SIMPLE; else -> null }
            }
            return match(payload) ?: match(action)
        }

        /** B1/I1: True 3-tier ReAct live tool authority gate across ADVISORY_ONLY, SAFE_AUTO, and FULL_AUTOPILOT. */
        fun evaluateLiveToolAuthority(
            toolName: String,
            arg1: String,
            arg2: String,
            arg3: String,
            authority: AiAuthorityLevel,
            autoFixEnabled: Boolean,
            autoRenameEnabled: Boolean = false
        ): LiveToolGateResult {
            val tool = toolName.trim().uppercase()
            val effAuth = if (!autoFixEnabled) AiAuthorityLevel.ADVISORY_ONLY else authority
            if (tool == "FULL_NETWORK_SIEGE" || tool == "DEEP_HOST_AUDIT") {
                return LiveToolGateResult(LiveToolAuthorityDecision.DENY_BLOCKED, "Công cụ kiểm toán tấn công đã bị vô hiệu hóa — chỉ hỗ trợ chẩn đoán phòng thủ hợp lệ")
            }
            if (tool in READ_ONLY_LIVE_TOOLS) return LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)

            fun enforce(target: AiAppCommandTarget, action: String, payload: String, desc: String, forceHiReason: String? = null): LiveToolGateResult {
                val cls = AiCommandOsEngine.classifyAppCommand(target, action, payload)
                if (cls.riskLevel == CommandRiskLevel.BLOCKED) return LiveToolGateResult(LiveToolAuthorityDecision.DENY_BLOCKED, cls.safetyReason)
                if (forceHiReason != null || cls.requiresExplicitConfirm || cls.riskLevel == CommandRiskLevel.HIGH_IMPACT) {
                    return LiveToolGateResult(LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM, forceHiReason ?: cls.safetyReason, target, action, payload, desc)
                }
                return when (effAuth) {
                    AiAuthorityLevel.ADVISORY_ONLY -> LiveToolGateResult(LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY, "Chế độ Chỉ tư vấn: chỉ cho phép công cụ đọc/chẩn đoán (từ chối $tool)")
                    AiAuthorityLevel.SAFE_AUTO -> if (cls.riskLevel == CommandRiskLevel.SAFE) LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    else LiveToolGateResult(LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY, "Chế độ Tự sửa an toàn (SAFE_AUTO) chỉ cho phép thao tác mức SAFE — bỏ qua $tool (${cls.riskLevel.name})")
                    AiAuthorityLevel.FULL_AUTOPILOT -> if (cls.riskLevel == CommandRiskLevel.SAFE || cls.riskLevel == CommandRiskLevel.MODERATE) LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    else LiveToolGateResult(LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM, cls.safetyReason, target, action, payload, desc)
                }
            }

            return when (tool) {
                "AI_MODEL_SCAN" -> enforce(AiAppCommandTarget.AI_MODEL_SCAN, "SCAN", arg1.ifBlank { "refresh" }, "Quét lại danh sách Model AI")
                "AI_MODEL_SELECT" -> enforce(AiAppCommandTarget.AI_MODEL_SELECT, "SELECT", arg1.trim(), "Chuyển sang Model AI '${arg1.trim()}'")
                "AI_MODEL_AUTO_FALLBACK" -> enforce(AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK, "PROBE", listOf(arg1, arg2, arg3).filter { it.isNotBlank() }.joinToString(",").ifBlank { "probe" }, "Tự động dò & chuyển sang Model AI khỏe nhất")
                "AI_MODEL_CONFIGURE" -> {
                    val raw = listOf(arg1, arg2, arg3).filter { it.isNotBlank() }.joinToString(",")
                    val isWipe = raw.lowercase().replace(API_KEY_NORMALIZE_REGEX, "").contains("apikey=") &&
                        AiCommandOsEngine.classifyAppCommand(AiAppCommandTarget.AI_MODEL_CONFIGURE, "CONFIGURE", raw).safetyReason.contains("Xóa trắng")
                    enforce(AiAppCommandTarget.AI_MODEL_CONFIGURE, if (isWipe) "CLEAR_API_KEY" else "CONFIGURE", raw, if (isWipe) "Xóa API Key AI khỏi Keystore" else "Cập nhật cấu hình AI Provider ($raw)")
                }
                "APP_SET_MODE" -> enforce(AiAppCommandTarget.APP_SET_EXPERIENCE_MODE, "SET", arg1.trim(), "Chuyển chế độ giao diện App (${arg1.trim()})")
                "APP_NAVIGATE" -> enforce(AiAppCommandTarget.APP_NAVIGATE, "OPEN", arg1.trim(), "Điều hướng màn hình App (${arg1.trim()})")
                "APP_OPEN_MODEM_BROWSER" -> enforce(AiAppCommandTarget.APP_OPEN_MODEM_BROWSER, "OPEN", arg1.trim(), "Mở trình duyệt quản trị Modem (${arg1.trim().ifBlank { "gateway" }})")
                "APP_CONTROL_VPN" -> {
                    val op = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}" else arg1.trim()
                    enforce(AiAppCommandTarget.APP_VPN_CONTROL, arg1.trim().ifBlank { "CONTROL" }, op, "Điều khiển DPI Firewall VPN ($op)")
                }
                "APP_CONTROL_SERVICE" -> {
                    val svcKey = arg1.trim().uppercase().substringBefore(":")
                    val svcVal = (if (arg1.contains(":")) arg1.substringAfter(":") else arg2).trim()
                    when (svcKey) {
                        "COLLECTOR" -> enforce(
                            AiAppCommandTarget.APP_COLLECTOR_CONTROL, "SET", svcVal, "Syslog/NetFlow Collector: $svcVal",
                            forceHiReason = if (svcVal.uppercase() !in SERVICE_ENABLE_ALLOWLIST) "Tắt Syslog/NetFlow Collector làm giảm giám sát — bắt buộc xác nhận." else null
                        )
                        else -> SERVICE_CONTROL_SPECS[svcKey]?.let { (tgt, lbl) ->
                            enforce(tgt, "SET", svcVal, "$lbl: $svcVal")
                        } ?: LiveToolGateResult(LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY, "Dịch vụ không được hỗ trợ: '$arg1'")
                    }
                }
                "APP_SLA_TARGET" -> {
                    val spec = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}${if (arg3.isNotBlank()) ":${arg3.trim()}" else ""}" else arg1.trim()
                    enforce(AiAppCommandTarget.APP_SLA_TARGET, "UPDATE", spec, "Cập nhật SLA ($spec)")
                }
                "APP_VPS_SYNC" -> {
                    val op = arg1.trim().uppercase()
                    if (op in setOf("TEST_HEALTH", "HEALTH", "TEST", "CHECK_OTA", "OTA")) LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    else enforce(AiAppCommandTarget.APP_VPS_SYNC, op.ifBlank { "SYNC" }, op, "Đồng bộ VPS SOC ($op)")
                }
                "APP_PROFILE_MANAGE" -> {
                    val spec = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}" else arg1.trim()
                    val up = spec.uppercase()
                    when {
                        up == "LIST" || up.isBlank() -> LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                        up.startsWith("DELETE") -> enforce(AiAppCommandTarget.PROFILE_DELETE, "DELETE", spec.substringAfter(":", "").trim(), "Xóa Network Profile")
                        up.startsWith("RESET") -> enforce(AiAppCommandTarget.PROFILE_RESET_DATA, "RESET", spec.substringAfter(":", "").trim(), "Xóa sạch dữ liệu Profile")
                        up.startsWith("SWITCH") -> enforce(AiAppCommandTarget.PROFILE_SWITCH, "SWITCH", spec.substringAfter(":", "").trim(), "Chuyển Network Profile")
                        up.startsWith("CREATE") -> enforce(AiAppCommandTarget.PROFILE_CREATE, "CREATE", spec.substringAfter(":", "").trim(), "Tạo Network Profile mới")
                        else -> enforce(AiAppCommandTarget.PROFILE_RENAME, "MANAGE", spec, "Cập nhật Network Profile ($spec)")
                    }
                }
                "APP_SITE_MANAGE" -> {
                    val spec = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}${if (arg3.isNotBlank()) "::${arg3.trim()}" else ""}" else arg1.trim()
                    if (spec.uppercase() == "LIST" || spec.isBlank()) LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    else enforce(AiAppCommandTarget.SITE_MANAGE, "MANAGE", spec, "Quản lý Company Site ($spec)")
                }
                "BLOCK_FIREWALL" -> enforce(AiAppCommandTarget.APP_FIREWALL_RULE, arg1.trim().ifBlank { "BLOCK_IP" }, "${arg1.trim().ifBlank { "BLOCK_IP" }}::${arg2.trim()}", "Áp dụng luật DPI")
                "PLAYBOOK_MANAGE" -> {
                    val pbAction = arg1.trim().ifBlank { "ENABLE" }
                    val pbPayload = arg2.trim()
                    enforce(
                        AiAppCommandTarget.PLAYBOOK_MANAGE,
                        pbAction,
                        pbPayload,
                        AiCommandOsEngine.toPlainVietnameseAppCommandLabel(
                            AiAppCommandTarget.PLAYBOOK_MANAGE,
                            pbAction,
                            pbPayload
                        )
                    )
                }
                "RENAME_DEVICE" -> when {
                    effAuth == AiAuthorityLevel.ADVISORY_ONLY -> LiveToolGateResult(LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY, "Chế độ Chỉ tư vấn: không tự đổi tên thiết bị")
                    !autoRenameEnabled -> LiveToolGateResult(LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY, "Bỏ qua đổi tên '${arg1.trim()}' (cần bật Tự đặt tên thiết bị)")
                    else -> LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                }
                "TRUST_DEVICE" -> when {
                    arg2.trim().equals("true", true) -> LiveToolGateResult(LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM, "Đánh dấu '${arg1.trim()}' Tin cậy sẽ tắt cảnh báo máy lạ — cần tự xác nhận.")
                    effAuth == AiAuthorityLevel.ADVISORY_ONLY -> LiveToolGateResult(LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY, "Chế độ Chỉ tư vấn: không tự đổi trạng thái tin cậy của ${arg1.trim()}")
                    else -> LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                }
                "WAKE_LAN" -> if (effAuth == AiAuthorityLevel.FULL_AUTOPILOT) LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                else LiveToolGateResult(LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY, "Chế độ ${effAuth.name} không tự gửi Wake-on-LAN tới ${arg1.trim()}")
                else -> LiveToolGateResult(LiveToolAuthorityDecision.DENY_BLOCKED, "Công cụ không được hỗ trợ: $toolName")
            }
        }

        private fun normalizedOriginOf(rawUrl: String): String {
            val norm = SecurityConfigValidator.normalizeBaseUrl(rawUrl)
            return runCatching {
                val u = URI(norm); val sc = (u.scheme ?: "").lowercase(); val p = if (u.port > 0) u.port else if (sc == "https") 443 else 80
                "$sc://${(u.host ?: "").lowercase()}:$p"
            }.getOrDefault(norm.lowercase())
        }

        /** B1/I1: Pure AI_MODEL_CONFIGURE applicator clearing stale `apiKey` whenever origin changes without a new key. */
        fun applyAiModelConfigureSpec(
            prevCfg: AiProviderConfig,
            prevAdv: AiAdvancedSettings,
            rawSpec: String,
            confirmedByUser: Boolean,
            confirmKeepApiKeyOnOriginChange: Boolean = false
        ): ModelConfigureResult {
            val cls = AiCommandOsEngine.classifyAppCommand(AiAppCommandTarget.AI_MODEL_CONFIGURE, "CONFIGURE", rawSpec)
            if (cls.riskLevel == CommandRiskLevel.BLOCKED || (cls.requiresExplicitConfirm && !confirmedByUser)) {
                return ModelConfigureResult(false, cls.safetyReason, prevCfg, prevAdv, changed = false)
            }
            val pairs = rawSpec.split(',', ';', '\n').map { it.trim() }.filter { it.contains('=') }
            if (pairs.isEmpty()) return ModelConfigureResult(false, "Cú pháp cấu hình cần dạng key=value", prevCfg, prevAdv, changed = false)

            var cfg = prevCfg; var adv = prevAdv; val applied = mutableListOf<String>()
            val rejectMsg = "Không cho phép AI tự thay đổi quyền hạn hoặc tắt lớp bảo vệ an toàn"
            var suppliedNewKey = false; var changedBaseUrl = false
            fun fail(m: String) = ModelConfigureResult(false, m, prevCfg, prevAdv, changed = false)

            for (pair in pairs) {
                val k = pair.substringBefore('=').trim().lowercase().replace('-', '_')
                val v = pair.substringAfter('=').trim()
                when (k) {
                    "baseurl", "base_url", "url" -> {
                        if (!confirmedByUser) return fail(cls.safetyReason)
                        val chk = SecurityConfigValidator.validateHttpsUrl(v, "URL API AI"); if (!chk.ok) return fail(chk.error)
                        val norm = SecurityConfigValidator.normalizeBaseUrl(v); if (norm != prevCfg.baseUrl) changedBaseUrl = true
                        cfg = cfg.copy(baseUrl = norm); applied += "baseUrl=$norm"
                    }
                    "selectedmodel", "selected_model", "model" -> {
                        if (v.isBlank() || v.length > 128) return fail("Tên Model AI không hợp lệ")
                        cfg = cfg.copy(selectedModel = v, availableModels = (listOf(v) + cfg.availableModels).distinct()); applied += "model=$v"
                    }
                    "apikey", "api_key" -> {
                        if (!confirmedByUser) return fail(cls.safetyReason)
                        val unq = v.trim('"', '\'')
                        val clear = unq.isBlank() || unq.lowercase() in setOf("null", "none", "empty", "clear")
                        if (!clear && (v.length > 512 || v.any { it == '\r' || it == '\n' })) return fail("API Key không hợp lệ")
                        cfg = cfg.copy(apiKey = if (clear) "" else v); suppliedNewKey = true
                        applied += if (clear) "apiKey=CLEARED" else "apiKey=***UPDATED***"
                    }
                    "temperature", "temp" -> { val f = v.toFloatOrNull()?.coerceIn(0f, 1f) ?: return fail("Temperature không hợp lệ: $v"); adv = adv.copy(temperature = f); applied += "temperature=$f" }
                    "maxtokens", "max_tokens" -> { val n = v.toIntOrNull()?.coerceIn(512, 16384) ?: return fail("maxTokens không hợp lệ: $v"); adv = adv.copy(maxTokens = n); applied += "maxTokens=$n" }
                    "autofallback", "auto_fallback", "autofallbackenabled" -> { val b = parseBool(v) ?: return fail("autoFallback phải là true/false"); adv = adv.copy(autoFallbackEnabled = b); applied += "autoFallback=$b" }
                    "reasoningdepth", "reasoning_depth", "depth" -> { val d = AiReasoningDepth.entries.firstOrNull { it.name.equals(v, true) } ?: return fail("reasoningDepth hợp lệ: FAST, DEEP, ARCHITECT"); adv = adv.copy(reasoningDepth = d); applied += "depth=${d.name}" }
                    "persona" -> { val p = AiPersona.entries.firstOrNull { it.name.equals(v, true) } ?: return fail("Persona không hợp lệ"); adv = adv.copy(persona = p); applied += "persona=${p.name}" }
                    "authority", "authoritylevel", "authority_level" -> return fail(rejectMsg)
                    "maxtoolrounds", "max_tool_rounds" -> { val n = v.toIntOrNull()?.coerceIn(1, 8) ?: return fail("maxToolRounds phải trong 1..8"); adv = adv.copy(maxToolRounds = n); applied += "maxToolRounds=$n" }
                    "enablelivetoolcalling", "live_tools", "livetools" -> { val b = parseBool(v) ?: return fail("liveTools phải là true/false"); adv = adv.copy(enableLiveToolCalling = b); applied += "liveTools=$b" }
                    "enableaggressiveaudit", "aggressive_audit", "aggressiveaudit" -> { val b = parseBool(v) ?: return fail("aggressiveAudit phải là true/false"); if (b) return fail(rejectMsg); adv = adv.copy(enableAggressiveAudit = false); applied += "aggressiveAudit=false" }
                    "browseraiautodrive", "browser_auto_drive", "autodrive" -> { val b = parseBool(v) ?: return fail("browserAutoDrive phải là true/false"); if (b) return fail(rejectMsg); adv = adv.copy(browserAiAutoDrive = false); applied += "browserAutoDrive=false" }
                    "autobackupbeforerouterwrite", "auto_backup", "autobackup" -> { val b = parseBool(v) ?: return fail("autoBackup phải là true/false"); if (!b) return fail(rejectMsg); adv = adv.copy(autoBackupBeforeRouterWrite = true); applied += "autoBackup=true" }
                }
            }
            if (applied.isEmpty()) return fail("Không có tham số AI hợp lệ nào trong '$rawSpec'")
            if (changedBaseUrl && !suppliedNewKey && !confirmKeepApiKeyOnOriginChange && prevCfg.apiKey.isNotBlank() && normalizedOriginOf(prevCfg.baseUrl) != normalizedOriginOf(cfg.baseUrl)) {
                cfg = cfg.copy(apiKey = ""); applied += "apiKey=CLEARED(origin changed)"
            }
            return ModelConfigureResult(true, "Đã cập nhật cấu hình AI: ${applied.joinToString(", ")}", cfg, adv, cfg != prevCfg || adv != prevAdv)
        }

        private fun parseBool(raw: String): Boolean? = when (raw.trim().lowercase()) {
            "true", "1", "on", "yes", "bat", "bật" -> true
            "false", "0", "off", "no", "tat", "tắt" -> false
            else -> null
        }

        /** I2: Fail-closed high-risk router resolution (never falls open to random matching router). */
        fun resolveConfirmedHighRiskRouter(cmd: AiAppCommand, savedRouters: List<RouterProfile>, activeProfileId: String): HighRiskRouterResolution {
            if (cmd.targetRouterId.isBlank()) return HighRiskRouterResolution.BrowserGuidanceOnly("Lệnh chưa gắn cố định Router mục tiêu — chỉ mở trình duyệt quản trị để thao tác thủ công")
            val rtr = savedRouters.firstOrNull { it.id == cmd.targetRouterId } ?: return HighRiskRouterResolution.Rejected("Router mục tiêu (id=${cmd.targetRouterId}) không còn tồn tại — từ chối thực thi")
            if (rtr.networkProfileId.isNotBlank() && rtr.networkProfileId != activeProfileId) return HighRiskRouterResolution.Rejected("Router '${rtr.name}' thuộc Profile khác — từ chối thực thi chéo Profile")
            if (rtr.connectorType == RouterConnectorType.WEB_ADMIN || rtr.connectorType == RouterConnectorType.UNIFI_REST_HTTPS || (cmd.target == AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE && rtr.connectorType == RouterConnectorType.MIKROTIK_BINARY_API)) {
                return HighRiskRouterResolution.BrowserGuidanceOnly("Router '${rtr.name}' (${rtr.connectorType.labelVi}) cần thao tác thủ công trên trình duyệt quản trị")
            }
            return HighRiskRouterResolution.DirectRouter(rtr)
        }

        /** I3: Truthful Stage 3 router service/port verification (prefixes failures with `"✗ "`). */
        fun evaluateRouterPostFixVerification(
            succeededActions: List<AiRouterAction>,
            reprobedGateway: GatewayHardwareSignature?,
            postMikroTikSnap: MikroTikRestSnapshot?,
            routerMutatedViaMikroTikRest: Boolean
        ): List<String> {
            val out = mutableListOf<String>(); val expectedClosed = mutableSetOf<Int>(); val disabledSvcs = mutableSetOf<String>()
            for (act in succeededActions) {
                when (act.target) {
                    RouterCommandTarget.MIKROTIK_DISABLE_SERVICE -> act.payload.trim().lowercase().takeIf { it.isNotBlank() }?.let { svc -> disabledSvcs += svc; ROUTER_SERVICE_DEFAULT_PORTS[svc]?.let { expectedClosed += it } }
                    RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> {
                        val parts = act.payload.split(":"); (if (parts.size >= 2) parts[1] else act.payload).split(',', ';').forEach { t -> t.trim().toIntOrNull()?.takeIf { it in 1..65535 }?.let { expectedClosed += it } }
                    }
                    else -> Unit
                }
            }
            val touched = succeededActions.any { it.target == RouterCommandTarget.MIKROTIK_DISABLE_SERVICE || it.target == RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT || it.target == RouterCommandTarget.MIKROTIK_BLOCK_IP }
            if (touched) {
                out += when {
                    reprobedGateway == null || reprobedGateway.probedAtMs <= 0L -> "✗ Không thể kiểm chứng lại cổng quản trị trên cục phát (dò lại không phản hồi)"
                    expectedClosed.any { it in reprobedGateway.openMgmtPorts } -> "✗ Kiểm chứng cổng trên cục phát (${reprobedGateway.gatewayIp}) thất bại: cổng ${expectedClosed.filter { it in reprobedGateway.openMgmtPorts }.sorted().joinToString()} vẫn đang mở"
                    else -> "Kiểm chứng lại cổng quản trị trên cục phát (${reprobedGateway.gatewayIp}): [${reprobedGateway.openMgmtPorts.joinToString().ifBlank { "đã khóa kín" }}]"
                }
            }
            if (routerMutatedViaMikroTikRest) {
                out += if (postMikroTikSnap == null || postMikroTikSnap.error != null) {
                    "✗ Không thể đọc lại cấu hình RouterOS thực tế sau xử lý (${postMikroTikSnap?.error ?: "lỗi kết nối"})"
                } else {
                    val stillOn = disabledSvcs.filter { svc -> postMikroTikSnap.enabledInsecureServices.any { it.substringBefore(":").trim().equals(svc, true) } }
                    if (stillOn.isNotEmpty()) "✗ RouterOS vẫn báo dịch vụ kém an toàn chưa tắt: ${stillOn.joinToString()}"
                    else "Đã đọc lại cấu hình RouterOS thực tế: dịch vụ kém an toàn = ${postMikroTikSnap.enabledInsecureServices.joinToString().ifBlank { "không còn dịch vụ hở" }}"
                }
            }
            return out
        }

        /** I4: Pure bounded map insert helper (evicts oldest keys above [maxEntries]). */
        fun <K, V> putBoundedMapEntry(current: Map<K, V>, key: K, value: V, maxEntries: Int = MAX_HOST_AUDIT_ENTRIES): Map<K, V> {
            val next = LinkedHashMap(current); next.remove(key); next[key] = value
            val iter = next.entries.iterator(); while (next.size > maxEntries && iter.hasNext()) { iter.next(); iter.remove() }
            return next
        }

        /** I5: Stale pre-await credential resurrection guards. */
        fun canCommitPostAwaitAiConfig(latest: AiProviderConfig): Boolean = latest.apiKey.isNotBlank()
        fun canCommitPostAwaitVpsConfig(latest: VpsSyncConfig): Boolean = latest.apiToken.isNotBlank()

        /** Stamps offline/remediation report actions and commands with live execution identity. */
        internal fun stampOfflineReportIdentity(
            report: AiFinalUserReport,
            sessionId: String,
            profileId: String,
            profileEpoch: Long,
            primaryRouterId: String = ""
        ): AiFinalUserReport = report.copy(
            pendingActions = report.pendingActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map { it.copy(sessionId = sessionId, profileId = profileId, profileEpoch = profileEpoch) },
            pendingAppCommands = report.pendingAppCommands.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.map {
                it.copy(sessionId = sessionId, profileId = profileId, profileEpoch = profileEpoch, targetRouterId = it.targetRouterId.ifBlank { if (it.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else "" })
            }
        )

        /** Fail-closed execution identity check (no blank/zero bypass). */
        fun isValidExecutionIdentity(cmdSessionId: String, cmdProfileId: String, cmdProfileEpoch: Long, currentSessionId: String, currentProfileId: String, currentProfileEpoch: Long): Boolean =
            currentSessionId.isNotBlank() && cmdSessionId == currentSessionId && cmdProfileEpoch > 0L && cmdProfileEpoch == currentProfileEpoch && cmdProfileId == currentProfileId

        /** Exact-action high-risk approval gate across both pending entry and submitted command. */
        fun isExactHighRiskApprovalMatch(cmd: AiAppCommand, pending: AiAppCommand?, currentSessionId: String, currentProfileId: String, currentProfileEpoch: Long): Boolean =
            pending != null && pending.id == cmd.id && pending.target == cmd.target && pending.action == cmd.action &&
                pending.payload == cmd.payload && pending.targetRouterId == cmd.targetRouterId &&
                isValidExecutionIdentity(pending.sessionId, pending.profileId, pending.profileEpoch, currentSessionId, currentProfileId, currentProfileEpoch) &&
                isValidExecutionIdentity(cmd.sessionId, cmd.profileId, cmd.profileEpoch, currentSessionId, currentProfileId, currentProfileEpoch)

        /** Ancestor-aware profile scope teardown. */
        fun cancelOrCompleteJobTree(oldJob: CompletableJob, excludeJob: Job?) {
            if (excludeJob == null) { oldJob.cancel(); return }
            var contains = false
            for (child in oldJob.children) { if (child.isOrContainsJob(excludeJob)) contains = true else child.cancel() }
            if (contains) oldJob.complete() else oldJob.cancel()
        }

        fun shouldRequireConfirmationGate(cmdRequiresConfirm: Boolean, classification: AiCommandOsEngine.AppCommandClassification, confirmedByUser: Boolean): Boolean =
            !confirmedByUser && (cmdRequiresConfirm || classification.requiresExplicitConfirm)

        fun shouldClearAiBusyOnAppCommandFinally(me: Job?, currentAppCommandJob: Job?, currentAiAnalysisJob: Job?, currentFullSweepJob: Job?): Boolean =
            me != null && currentAppCommandJob === me && currentAiAnalysisJob?.isActive != true && currentFullSweepJob?.isActive != true

        fun extractFirewallAuditTargetValue(targetLabel: String): String =
            targetLabel.substringAfter("::", targetLabel.substringAfter(":")).trim()

        fun findFirewallRuleAuditForRollback(logs: List<AiCommandAuditEntry>, missingVal: String, sinceMs: Long): AiCommandAuditEntry? =
            logs.firstOrNull {
                it.timestampMs >= sinceMs && !it.undone && it.commandName == "APP_FIREWALL_RULE" && it.undoToken.isNotBlank() &&
                    (it.undoToken.substringAfter(":").equals(missingVal, true) || extractFirewallAuditTargetValue(it.targetLabel).equals(missingVal, true))
            }

        fun isSafeReadOnlyRouterCommand(rawCmd: String): Boolean = RouterAutomationEngine.isSafeReadOnlyDiagnosticCommand(rawCmd)
    }
}
