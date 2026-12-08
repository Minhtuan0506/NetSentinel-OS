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
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiCommandOsEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.dpi.NetSentinelVpnService
import com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.DeviceFingerprintEngine
import com.lanwan.sentinel.engine.lan.LanDiscoveryEngine
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import com.lanwan.sentinel.engine.lan.MeshNetworkAnalyzer
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.lan.PortVulnerabilityScanner
import com.lanwan.sentinel.engine.lan.PrivilegedKernelBridge
import com.lanwan.sentinel.engine.lan.UpnpIgdAuditor
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.mgmt.*
import com.lanwan.sentinel.engine.soc.AutomationPlaybookEngine
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.net.URI
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs

/**
 * Ancestor-aware coroutine job containment check. Prevents self-cancellation when a profile
 * transition is triggered from a nested child/grandchild coroutine (e.g. `withContext(Dispatchers.IO)`
 * inside `executeAiLiveTool` running under `fullSweepJob`).
 */
fun Job?.isOrContainsJob(target: Job?): Boolean =
    this != null && target != null && (this === target || children.any { it.isOrContainsJob(target) })

class MainViewModel(application: Application) : AndroidViewModel(application) {

    val repo = SentinelApplication.instance.repository

    private val _scanProgress = MutableStateFlow(0f)
    val scanProgress: StateFlow<Float> = _scanProgress.asStateFlow()

    private val _scanStatus = MutableStateFlow("Sẵn sàng quét toàn bộ LAN")
    val scanStatus: StateFlow<String> = _scanStatus.asStateFlow()

    private val _isScanningLan = MutableStateFlow(false)
    val isScanningLan: StateFlow<Boolean> = _isScanningLan.asStateFlow()

    private val _isScanningPorts = MutableStateFlow(false)
    val isScanningPorts: StateFlow<Boolean> = _isScanningPorts.asStateFlow()

    private val _portScanProgress = MutableStateFlow(0f)
    val portScanProgress: StateFlow<Float> = _portScanProgress.asStateFlow()

    private val _mikrotikState = MutableStateFlow<MikroTikResourceInfo?>(null)
    val mikrotikState: StateFlow<MikroTikResourceInfo?> = _mikrotikState.asStateFlow()

    private val _mikrotikBusy = MutableStateFlow(false)
    val mikrotikBusy: StateFlow<Boolean> = _mikrotikBusy.asStateFlow()

    private val _sshOutput = MutableStateFlow("Sẵn sàng kết nối SSHv2 (MikroTik / Cisco / OpenWrt / Linux)...")
    val sshOutput: StateFlow<String> = _sshOutput.asStateFlow()

    private val _sshBusy = MutableStateFlow(false)
    val sshBusy: StateFlow<Boolean> = _sshBusy.asStateFlow()

    private val _snmpResults = MutableStateFlow<List<SnmpVarBind>>(emptyList())
    val snmpResults: StateFlow<List<SnmpVarBind>> = _snmpResults.asStateFlow()

    private val _snmpStatus = MutableStateFlow("")
    val snmpStatus: StateFlow<String> = _snmpStatus.asStateFlow()

    private val _snmpBusy = MutableStateFlow(false)
    val snmpBusy: StateFlow<Boolean> = _snmpBusy.asStateFlow()

    private var lastDetailDeviceIp: String = ""

    private val _onvifResult = MutableStateFlow<OnvifProbeResult?>(null)
    val onvifResult: StateFlow<OnvifProbeResult?> = _onvifResult.asStateFlow()

    private val _onvifBusy = MutableStateFlow(false)
    val onvifBusy: StateFlow<Boolean> = _onvifBusy.asStateFlow()

    private val _sslAuditResult = MutableStateFlow<SslCertAuditResult?>(null)
    val sslAuditResult: StateFlow<SslCertAuditResult?> = _sslAuditResult.asStateFlow()

    private val _sslBusy = MutableStateFlow(false)
    val sslBusy: StateFlow<Boolean> = _sslBusy.asStateFlow()

    private val _speedTestBusy = MutableStateFlow(false)
    val speedTestBusy: StateFlow<Boolean> = _speedTestBusy.asStateFlow()

    private val _exportReportBusy = MutableStateFlow(false)
    val exportReportBusy: StateFlow<Boolean> = _exportReportBusy.asStateFlow()

    private val _slaMonitoring = MutableStateFlow(false)
    val slaMonitoring: StateFlow<Boolean> = _slaMonitoring.asStateFlow()

    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()

    private val _toastChannel = Channel<String>(Channel.BUFFERED)
    val toastEvents: Flow<String> = _toastChannel.receiveAsFlow()

    // IT Toolbox states
    private val _pingToolLog = MutableStateFlow<List<String>>(emptyList())
    val pingToolLog: StateFlow<List<String>> = _pingToolLog.asStateFlow()

    private val _pingToolHistory = MutableStateFlow<List<Long>>(emptyList())
    val pingToolHistory: StateFlow<List<Long>> = _pingToolHistory.asStateFlow()

    private val _pingRunning = MutableStateFlow(false)
    val pingRunning: StateFlow<Boolean> = _pingRunning.asStateFlow()

    private val _tracerouteHops = MutableStateFlow<List<WanMonitorEngine.TracerouteHop>>(emptyList())
    val tracerouteHops: StateFlow<List<WanMonitorEngine.TracerouteHop>> = _tracerouteHops.asStateFlow()

    private val _tracerouteRunning = MutableStateFlow(false)
    val tracerouteRunning: StateFlow<Boolean> = _tracerouteRunning.asStateFlow()

    private val _dnsDigResult = MutableStateFlow<DnsWhoisSubnetTools.DnsDigResult?>(null)
    val dnsDigResult: StateFlow<DnsWhoisSubnetTools.DnsDigResult?> = _dnsDigResult.asStateFlow()

    private val _whoisOutput = MutableStateFlow("")
    val whoisOutput: StateFlow<String> = _whoisOutput.asStateFlow()

    private val _rawSocketOutput = MutableStateFlow("")
    val rawSocketOutput: StateFlow<String> = _rawSocketOutput.asStateFlow()

    private val _toolboxPortResults = MutableStateFlow<List<PortFinding>>(emptyList())
    val toolboxPortResults: StateFlow<List<PortFinding>> = _toolboxPortResults.asStateFlow()

    private val _toolBusy = MutableStateFlow(false)
    val toolBusy: StateFlow<Boolean> = _toolBusy.asStateFlow()

    private val _forensicsBusy = MutableStateFlow(false)
    val forensicsBusy: StateFlow<Boolean> = _forensicsBusy.asStateFlow()

    private val _meshBusy = MutableStateFlow(false)
    val meshBusy: StateFlow<Boolean> = _meshBusy.asStateFlow()

    private val _deepAuditBusy = MutableStateFlow(false)
    val deepAuditBusy: StateFlow<Boolean> = _deepAuditBusy.asStateFlow()

    private val _deepAuditStatus = MutableStateFlow("Sẵn sàng Kiểm Toán Tư Thế Phòng Thủ (Kernel • UPnP NAT • Gateway TLS/HTTP • Port Posture)")
    val deepAuditStatus: StateFlow<String> = _deepAuditStatus.asStateFlow()

    private val _hostAuditBusy = MutableStateFlow(false)
    val hostAuditBusy: StateFlow<Boolean> = _hostAuditBusy.asStateFlow()

    private val _hostAuditFindings = MutableStateFlow<Map<String, List<ExploitFinding>>>(emptyMap())
    val hostAuditFindings: StateFlow<Map<String, List<ExploitFinding>>> = _hostAuditFindings.asStateFlow()

    private val _customPortScanOutput = MutableStateFlow("")
    val customPortScanOutput: StateFlow<String> = _customPortScanOutput.asStateFlow()

    private val _liveAiToolEvents = MutableStateFlow<List<AiToolExecutionRecord>>(emptyList())
    val liveAiToolEvents: StateFlow<List<AiToolExecutionRecord>> = _liveAiToolEvents.asStateFlow()

    private val _toolboxGwAudit = MutableStateFlow<GatewayHardwareSignature?>(null)
    val toolboxGwAudit: StateFlow<GatewayHardwareSignature?> = _toolboxGwAudit.asStateFlow()

    // AI & RouterOS REST & Wi-Fi Spectrum states
    private val _aiBusy = MutableStateFlow(false)
    val aiBusy: StateFlow<Boolean> = _aiBusy.asStateFlow()

    private val _aiStatusNote = MutableStateFlow("")
    val aiStatusNote: StateFlow<String> = _aiStatusNote.asStateFlow()

    private val _wifiScanning = MutableStateFlow(false)
    val wifiScanning: StateFlow<Boolean> = _wifiScanning.asStateFlow()

    private val _mikrotikRestState = MutableStateFlow<MikroTikRestSnapshot?>(null)
    val mikrotikRestState: StateFlow<MikroTikRestSnapshot?> = _mikrotikRestState.asStateFlow()

    private val _mikrotikRestBusy = MutableStateFlow(false)
    val mikrotikRestBusy: StateFlow<Boolean> = _mikrotikRestBusy.asStateFlow()

    private val _lastConfigDiff = MutableStateFlow("")
    val lastConfigDiff: StateFlow<String> = _lastConfigDiff.asStateFlow()

    private val _enterpriseConnectorState = MutableStateFlow<EnterpriseConnectorSnapshot?>(null)
    val enterpriseConnectorState: StateFlow<EnterpriseConnectorSnapshot?> = _enterpriseConnectorState.asStateFlow()

    private val _vpsBusy = MutableStateFlow(false)
    val vpsBusy: StateFlow<Boolean> = _vpsBusy.asStateFlow()

    private val _vpsStatusNote = MutableStateFlow("")
    val vpsStatusNote: StateFlow<String> = _vpsStatusNote.asStateFlow()

    // In-App OTA Online Update states
    private val _otaUpdateInfo = MutableStateFlow<OtaUpdateInfo?>(null)
    val otaUpdateInfo: StateFlow<OtaUpdateInfo?> = _otaUpdateInfo.asStateFlow()

    private val _otaStatus = MutableStateFlow("Cập nhật Online qua soc.tuannguyenminh.com")
    val otaStatus: StateFlow<String> = _otaStatus.asStateFlow()

    private val _otaBusy = MutableStateFlow(false)
    val otaBusy: StateFlow<Boolean> = _otaBusy.asStateFlow()

    private val _otaChecking = MutableStateFlow(false)
    val otaChecking: StateFlow<Boolean> = _otaChecking.asStateFlow()

    private val _otaDownloading = MutableStateFlow(false)
    val otaDownloading: StateFlow<Boolean> = _otaDownloading.asStateFlow()

    private val _otaDownloadProgress = MutableStateFlow(0f)
    val otaDownloadProgress: StateFlow<Float> = _otaDownloadProgress.asStateFlow()

    // 360° Full Network Sweep + Autonomous AI Guardian states
    private val _fullSweepBusy = MutableStateFlow(false)
    val fullSweepBusy: StateFlow<Boolean> = _fullSweepBusy.asStateFlow()

    private val _fullSweepStatus = MutableStateFlow("Sẵn sàng để AI kiểm tra & xử lý mạng")
    val fullSweepStatus: StateFlow<String> = _fullSweepStatus.asStateFlow()

    private val _autopilotProgress = MutableStateFlow(0f)
    val autopilotProgress: StateFlow<Float> = _autopilotProgress.asStateFlow()

    private val _routerActionBusy = MutableStateFlow(false)
    val routerActionBusy: StateFlow<Boolean> = _routerActionBusy.asStateFlow()

    // Built-in Enterprise Router/Modem Admin Browser + AI Co-Pilot states
    private val _browserUrl = MutableStateFlow("http://192.168.1.1")
    val browserUrl: StateFlow<String> = _browserUrl.asStateFlow()

    private val _browserAiBusy = MutableStateFlow(false)
    val browserAiBusy: StateFlow<Boolean> = _browserAiBusy.asStateFlow()

    private val _browserAiReply = MutableStateFlow("")
    val browserAiReply: StateFlow<String> = _browserAiReply.asStateFlow()

    private val _browserWebActions = MutableStateFlow<List<WebDomAction>>(emptyList())
    val browserWebActions: StateFlow<List<WebDomAction>> = _browserWebActions.asStateFlow()

    private val _browserRouterActions = MutableStateFlow<List<AiRouterAction>>(emptyList())
    val browserRouterActions: StateFlow<List<AiRouterAction>> = _browserRouterActions.asStateFlow()

    private val _browserLastSnapshot = MutableStateFlow<WebPageSnapshot?>(null)
    val browserLastSnapshot: StateFlow<WebPageSnapshot?> = _browserLastSnapshot.asStateFlow()

    private val _uiEvents = MutableSharedFlow<AiUiEvent>(extraBufferCapacity = 8)
    val uiEvents: SharedFlow<AiUiEvent> = _uiEvents.asSharedFlow()

    private val _appCommandBusy = MutableStateFlow(false)
    val appCommandBusy: StateFlow<Boolean> = _appCommandBusy.asStateFlow()

    private data class AiConfigSnapshot(
        val profileId: String,
        val sessionId: String,
        val aiConfig: AiProviderConfig,
        val advancedSettings: AiAdvancedSettings
    )

    private val profileTransitionGuard = ProfileTransitionGuard(repo.currentProfileEpoch())

    private val aiConfigSnapshots = BoundedLruMap<String, AiConfigSnapshot>(maxEntries = 64)

    // E2: Atomic replaceable profileScope cancelling ALL profile-scoped coroutines on switch without self-cancelling
    private val profileScopeLock = Any()
    @Volatile
    private var profileJob: CompletableJob = SupervisorJob(viewModelScope.coroutineContext[Job])
    @Volatile
    private var profileScope: CoroutineScope = CoroutineScope(viewModelScope.coroutineContext + profileJob)
    private val profileMutationMutex = Mutex()

    private var slaJob: Job? = null
    private var pingToolJob: Job? = null
    private var lanScanJob: Job? = null
    private var fullSweepJob: Job? = null
    private var wifiScanJob: Job? = null
    private var aiAnalysisJob: Job? = null
    private var deepAuditJob: Job? = null
    private var forensicsJob: Job? = null
    private var meshJob: Job? = null
    private var hostAuditJob: Job? = null
    private var portScanJob: Job? = null
    private var speedTestJob: Job? = null
    private var exportReportJob: Job? = null
    private var mikrotikRestJob: Job? = null
    private var mikrotikBinaryJob: Job? = null
    private var sshJob: Job? = null
    private var snmpJob: Job? = null
    private var onvifJob: Job? = null
    private var sslJob: Job? = null
    private var tracerouteJob: Job? = null
    private var toolJob: Job? = null
    private var browserAiJob: Job? = null
    private var routerActionJob: Job? = null
    private var vpsJob: Job? = null
    private var otaJob: Job? = null
    private var appCommandJob: Job? = null
    private var appCommandAiJob: Job? = null
    private val refreshNetworkJobRef = AtomicReference<Job?>(null)
    private val networkChangeDebounceJobRef = AtomicReference<Job?>(null)
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null

    private fun launchProfileJob(
        start: CoroutineStart = CoroutineStart.DEFAULT,
        block: suspend CoroutineScope.(epoch: Long) -> Unit
    ): Job {
        val (scope, epoch) = synchronized(profileScopeLock) {
            profileScope to repo.currentProfileEpoch()
        }
        return scope.launch(start = start) {
            block(epoch)
        }
    }

    private fun resetProfileScope(excludeJob: Job? = null) {
        val oldJob: CompletableJob
        synchronized(profileScopeLock) {
            oldJob = profileJob
            val nextJob = SupervisorJob(viewModelScope.coroutineContext[Job])
            profileJob = nextJob
            profileScope = CoroutineScope(viewModelScope.coroutineContext + nextJob)
        }
        cancelOrCompleteJobTree(oldJob, excludeJob)
    }

    private inline fun <T> runLocalProfileMutation(block: () -> T): T =
        profileTransitionGuard.withLocalMutation(
            currentEpochProvider = { repo.currentProfileEpoch() },
            onDeferredExternalTransition = {
                viewModelScope.launch {
                    val curEpoch = repo.currentProfileEpoch()
                    if (profileTransitionGuard.tryClaimExternalTransition(curEpoch)) {
                        handleProfileTransition(repo.localNetwork.value, cancelLanScan = true, cancelFullSweep = true)
                    }
                }
            },
            block = block
        )

    init {
        viewModelScope.launch {
            repo.activeProfileId.collect {
                val curEpoch = repo.currentProfileEpoch()
                if (profileTransitionGuard.tryClaimExternalTransition(curEpoch)) {
                    handleProfileTransition(repo.localNetwork.value, cancelLanScan = true, cancelFullSweep = true)
                }
            }
        }
        registerLiveNetworkObserver()
        refreshNetworkAndWan(autoScanIfSwitched = true)
        checkOtaUpdate(silent = true)
    }

    /**
     * Real-time OS listener for Wi-Fi switch, subnet/gateway change, Ethernet plug-in,
     * or Wi-Fi <-> 4G/5G handoff. Uses FLAG_INCLUDE_LOCATION_INFO on Android 12+ (API 31+)
     * so real WifiInfo (SSID/BSSID) is captured accurately without stale legacy WifiManager data.
     */
    private fun registerLiveNetworkObserver() {
        val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return
        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = scheduleNetworkReconcile()
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = scheduleNetworkReconcile()
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    LocalNetworkInfoProvider.updateLiveTransportInfo(networkCapabilities)
                    scheduleNetworkReconcile()
                }
                override fun onLost(network: Network) {
                    LocalNetworkInfoProvider.updateLiveTransportInfo(null)
                    scheduleNetworkReconcile()
                }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = scheduleNetworkReconcile()
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = scheduleNetworkReconcile()
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    LocalNetworkInfoProvider.updateLiveTransportInfo(networkCapabilities)
                    scheduleNetworkReconcile()
                }
                override fun onLost(network: Network) {
                    LocalNetworkInfoProvider.updateLiveTransportInfo(null)
                    scheduleNetworkReconcile()
                }
            }
        }
        runCatching {
            cm.registerDefaultNetworkCallback(cb)
            defaultNetworkCallback = cb
        }
    }

    private fun scheduleNetworkReconcile() {
        val next = viewModelScope.launch {
            delay(1_200L)
            refreshNetworkAndWan(autoScanIfSwitched = true)
        }
        networkChangeDebounceJobRef.getAndSet(next)?.cancel()
    }

    /**
     * Cancels ALL in-flight scans/tools from the previous profile (without ever self-cancelling [callerJob]),
     * atomically recreates [profileScope], clears every transient ViewModel state & busy spinner,
     * resets the VPN service's in-memory FirewallDlpEngine flow map, and updates default browser/SLA targets.
     */
    private fun handleProfileTransition(
        newSnap: LocalNetworkSnapshot,
        cancelLanScan: Boolean = true,
        cancelFullSweep: Boolean = true,
        cancelRefreshJob: Boolean = false,
        callerJob: Job? = null
    ) {
        profileTransitionGuard.markEpochHandled(repo.currentProfileEpoch())
        resetProfileScope(excludeJob = callerJob)

        if (cancelRefreshJob) {
            val prevRefresh = refreshNetworkJobRef.get()
            if (!prevRefresh.isOrContainsJob(callerJob)) {
                if (refreshNetworkJobRef.compareAndSet(prevRefresh, null)) prevRefresh?.cancel()
            }
            val prevDebounce = networkChangeDebounceJobRef.get()
            if (!prevDebounce.isOrContainsJob(callerJob)) {
                if (networkChangeDebounceJobRef.compareAndSet(prevDebounce, null)) prevDebounce?.cancel()
            }
        }
        if (cancelLanScan && !lanScanJob.isOrContainsJob(callerJob)) {
            lanScanJob?.cancel()
            lanScanJob = null
            _isScanningLan.value = false
        }
        if (cancelFullSweep && !fullSweepJob.isOrContainsJob(callerJob)) {
            fullSweepJob?.cancel()
            fullSweepJob = null
            _fullSweepBusy.value = false
        }
        if (!aiAnalysisJob.isOrContainsJob(callerJob)) {
            aiAnalysisJob?.cancel()
            aiAnalysisJob = null
        }
        if (!deepAuditJob.isOrContainsJob(callerJob)) {
            deepAuditJob?.cancel()
            deepAuditJob = null
            _deepAuditBusy.value = false
        }
        if (!forensicsJob.isOrContainsJob(callerJob)) {
            forensicsJob?.cancel()
            forensicsJob = null
            _forensicsBusy.value = false
        }
        if (!meshJob.isOrContainsJob(callerJob)) {
            meshJob?.cancel()
            meshJob = null
            _meshBusy.value = false
        }
        if (!hostAuditJob.isOrContainsJob(callerJob)) {
            hostAuditJob?.cancel()
            hostAuditJob = null
            _hostAuditBusy.value = false
        }
        if (!portScanJob.isOrContainsJob(callerJob)) {
            portScanJob?.cancel()
            portScanJob = null
            _isScanningPorts.value = false
            _portScanProgress.value = 0f
        }
        if (!speedTestJob.isOrContainsJob(callerJob)) {
            speedTestJob?.cancel()
            speedTestJob = null
            _speedTestBusy.value = false
        }
        if (!exportReportJob.isOrContainsJob(callerJob)) {
            exportReportJob?.cancel()
            exportReportJob = null
            _exportReportBusy.value = false
        }
        if (!slaJob.isOrContainsJob(callerJob)) {
            slaJob?.cancel()
            slaJob = null
            _slaMonitoring.value = false
        }
        if (!wifiScanJob.isOrContainsJob(callerJob)) {
            wifiScanJob?.cancel()
            wifiScanJob = null
            _wifiScanning.value = false
        }
        if (!pingToolJob.isOrContainsJob(callerJob)) {
            pingToolJob?.cancel()
            pingToolJob = null
            _pingRunning.value = false
        }

        // Clear all profile-scoped tool job references & busy spinners
        if (!mikrotikRestJob.isOrContainsJob(callerJob)) {
            mikrotikRestJob = null
            _mikrotikRestBusy.value = false
        }
        if (!mikrotikBinaryJob.isOrContainsJob(callerJob)) {
            mikrotikBinaryJob = null
            _mikrotikBusy.value = false
        }
        if (!sshJob.isOrContainsJob(callerJob)) {
            sshJob = null
            _sshBusy.value = false
        }
        if (!snmpJob.isOrContainsJob(callerJob)) {
            snmpJob = null
            _snmpBusy.value = false
        }
        if (!onvifJob.isOrContainsJob(callerJob)) {
            onvifJob = null
            _onvifBusy.value = false
        }
        if (!sslJob.isOrContainsJob(callerJob)) {
            sslJob = null
            _sslBusy.value = false
        }
        if (!tracerouteJob.isOrContainsJob(callerJob)) {
            tracerouteJob = null
            _tracerouteRunning.value = false
        }
        if (!toolJob.isOrContainsJob(callerJob)) {
            toolJob = null
            _toolBusy.value = false
        }
        if (!browserAiJob.isOrContainsJob(callerJob)) {
            browserAiJob = null
            _browserAiBusy.value = false
        }
        if (!routerActionJob.isOrContainsJob(callerJob)) {
            routerActionJob = null
            _routerActionBusy.value = false
        }
        if (!vpsJob.isOrContainsJob(callerJob)) {
            vpsJob = null
            _vpsBusy.value = false
        }
        if (!appCommandJob.isOrContainsJob(callerJob)) {
            appCommandJob?.cancel()
            appCommandJob = null
            appCommandAiJob = null
            _appCommandBusy.value = false
        }
        if (fullSweepJob?.isActive != true && aiAnalysisJob?.isActive != true && appCommandAiJob?.isActive != true) {
            _aiBusy.value = false
        }

        if (cancelLanScan && !lanScanJob.isOrContainsJob(callerJob)) _scanProgress.value = 0f
        if (cancelFullSweep && !fullSweepJob.isOrContainsJob(callerJob)) _autopilotProgress.value = 0f
        if (!lanScanJob.isOrContainsJob(callerJob)) _scanStatus.value = "Sẵn sàng quét toàn bộ LAN"
        if (cancelFullSweep && !fullSweepJob.isOrContainsJob(callerJob)) _fullSweepStatus.value = "Sẵn sàng để AI kiểm tra & xử lý mạng"
        if (!deepAuditJob.isOrContainsJob(callerJob)) _deepAuditStatus.value = "Sẵn sàng Kiểm Toán Tư Thế Phòng Thủ (Kernel • UPnP NAT • Gateway TLS/HTTP • Port Posture)"
        _aiStatusNote.value = ""
        lastDetailDeviceIp = ""

        _mikrotikRestState.value = null
        _mikrotikState.value = null
        _enterpriseConnectorState.value = null
        _onvifResult.value = null
        _snmpResults.value = emptyList()
        _snmpStatus.value = ""
        _sslAuditResult.value = null
        _sshOutput.value = "Sẵn sàng kết nối SSHv2 (MikroTik / Cisco / OpenWrt / Linux)..."
        _pingToolLog.value = emptyList()
        _pingToolHistory.value = emptyList()
        _tracerouteHops.value = emptyList()
        _dnsDigResult.value = null
        _whoisOutput.value = ""
        _rawSocketOutput.value = ""
        _toolboxPortResults.value = emptyList()
        _hostAuditFindings.value = emptyMap()
        _customPortScanOutput.value = ""
        _toolboxGwAudit.value = null
        if (!fullSweepJob.isOrContainsJob(callerJob)) _liveAiToolEvents.value = emptyList()
        _lastConfigDiff.value = ""
        _browserAiReply.value = ""
        _browserWebActions.value = emptyList()
        _browserRouterActions.value = emptyList()
        _browserLastSnapshot.value = null
        if (newSnap.isConnected && !newSnap.transportType.equals("CELLULAR", ignoreCase = true) && newSnap.gatewayIp.isNotBlank()) {
            _browserUrl.value = "http://${newSnap.gatewayIp}"
        }

        // Immediately clear any lingering Android status-bar alert notifications from the previous profile
        BackgroundWatchdogService.cancelAllAlertNotifications(getApplication())

        // Purge VPN service's in-memory FirewallDlpEngine flow stats so old network DLP NEVER writes back!
        if (repo.vpnRunning.value) {
            runCatching {
                val ctx = getApplication<Application>()
                ctx.startService(
                    Intent(ctx, NetSentinelVpnService::class.java).apply {
                        action = NetSentinelVpnService.ACTION_RESET_NETWORK_STATE
                    }
                )
            }
        }
    }

    // --- v2.0 Network Profile User Actions ---
    private suspend fun switchNetworkProfileInternal(
        profileId: String,
        callerJob: Job? = null
    ): NetworkProfile? = profileMutationMutex.withLock {
        val snap = withContext(Dispatchers.IO) {
            LocalNetworkInfoProvider.readSnapshot(getApplication())
        }
        val prevRefresh = refreshNetworkJobRef.get()
        if (!prevRefresh.isOrContainsJob(callerJob)) {
            if (refreshNetworkJobRef.compareAndSet(prevRefresh, null)) prevRefresh?.cancel()
        }
        val prevDebounce = networkChangeDebounceJobRef.get()
        if (!prevDebounce.isOrContainsJob(callerJob)) {
            if (networkChangeDebounceJobRef.compareAndSet(prevDebounce, null)) prevDebounce?.cancel()
        }
        val (switched, epoch) = runLocalProfileMutation {
            val res = repo.switchToProfile(profileId) ?: return@runLocalProfileMutation (null to repo.currentProfileEpoch())
            val ep = repo.currentProfileEpoch()
            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = callerJob)
            res to ep
        }
        if (switched == null) return@withLock null
        val matchesLiveNetwork = snap.isConnected && (
            (switched.networkKey.isNotBlank() && switched.networkKey == NetworkContextManager.computeNetworkKey(snap)) ||
                NetworkContextManager.scoreProfileMatch(switched, snap) >= 50
            )
        if (matchesLiveNetwork) {
            initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch)
            scanWifiSpectrum()
        }
        switched
    }

    fun switchNetworkProfile(profileId: String) {
        viewModelScope.launch {
            val switched = switchNetworkProfileInternal(profileId, callerJob = currentCoroutineContext()[Job])
                ?: return@launch
            postToast("Đã chuyển sang Profile: ${switched.name} (${switched.devices.size} thiết bị • ${switched.alerts.size} cảnh báo)")
        }
    }

    fun createFreshNetworkProfile(name: String, bindCurrentNetwork: Boolean = true) {
        viewModelScope.launch {
            val created = profileMutationMutex.withLock {
                refreshNetworkJobRef.getAndSet(null)?.cancel()
                networkChangeDebounceJobRef.getAndSet(null)?.cancel()
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val newProfile = runLocalProfileMutation {
                    val createdProfile = repo.createNewProfile(name, bindCurrentNetwork, liveSnapshot = snap)
                    val caller = currentCoroutineContext()[Job]
                    handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                    createdProfile
                }
                if (bindCurrentNetwork && snap.isConnected) {
                    val epoch0 = repo.currentProfileEpoch()
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch0)
                    scanWifiSpectrum()
                    // Enrich the brand-new profile with fresh WAN/router info without pulling old profile state
                    val freshJob = viewModelScope.launch {
                        var epoch = epoch0
                        val (freshWan, gwSig) = coroutineScope {
                            val wanJob = async { WanMonitorEngine.fetchPublicWanInfo(WanTelemetry()) }
                            val gwJob = async {
                                if (!snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                                    DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                                } else null
                            }
                            wanJob.await() to gwJob.await()
                        }
                        if (epoch != repo.currentProfileEpoch()) return@launch
                        val hwWanSwitched = runLocalProfileMutation {
                            val didSwitch = repo.reconcileActiveProfileWithHardwareAndWan(gwSig, freshWan, snap, expectedEpoch = epoch)
                            if (didSwitch) {
                                handleProfileTransition(snap, cancelRefreshJob = false, callerJob = currentCoroutineContext()[Job])
                            }
                            didSwitch
                        }
                        if (hwWanSwitched) {
                            epoch = repo.currentProfileEpoch()
                            initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch)
                            scanWifiSpectrum()
                        }
                        val (ok, note) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                        if (epoch != repo.currentProfileEpoch()) return@launch
                        repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                            it.copy(dnsIntegrityOk = ok, dnsIntegrityNote = note)
                        }
                        if (!ok && epoch == repo.currentProfileEpoch()) {
                            repo.addAlert(
                                severity = AlertSeverity.HIGH,
                                category = AlertCategory.DNS_TUNNEL,
                                title = "Cảnh báo bất thường DNS / DNS Hijack",
                                detail = note,
                                expectedEpoch = epoch
                            )
                        }
                    }
                    refreshNetworkJobRef.getAndSet(freshJob)?.cancel()
                }
                newProfile
            }
            postToast("Đã tạo Profile mới sạch trắng: ${created.name}")
        }
    }

    fun renameNetworkProfile(profileId: String, newName: String) {
        if (repo.renameProfile(profileId, newName)) {
            postToast("Đã đổi tên Profile thành '${newName.trim()}'")
        }
    }

    fun deleteNetworkProfile(profileId: String) {
        viewModelScope.launch {
            val deleted = profileMutationMutex.withLock {
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val wasActive = repo.activeProfileId.value == profileId
                val ok = runLocalProfileMutation {
                    val deletedOk = repo.deleteProfile(profileId)
                    if (deletedOk && wasActive) {
                        val epoch = repo.currentProfileEpoch()
                        handleProfileTransition(snap, cancelRefreshJob = true, callerJob = currentCoroutineContext()[Job])
                        initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch)
                    }
                    deletedOk
                }
                ok
            }
            if (deleted) {
                postToast("Đã xóa Profile Mạng khỏi bộ nhớ")
            }
        }
    }

    fun bindCurrentNetworkToProfile(profileId: String) {
        viewModelScope.launch {
            val bound = profileMutationMutex.withLock {
                val prevProfileId = repo.activeProfileId.value
                val prevEpoch = repo.currentProfileEpoch()
                val res = runLocalProfileMutation {
                    val boundProfile = repo.bindCurrentNetworkToProfile(profileId)
                    if (boundProfile != null) {
                        val snap = repo.localNetwork.value
                        val epochNow = repo.currentProfileEpoch()
                        // M3: Only trigger full profile transition when activeProfileId or profileEpoch actually changed
                        if (repo.activeProfileId.value != prevProfileId || epochNow != prevEpoch) {
                            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = currentCoroutineContext()[Job])
                            initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epochNow)
                        }
                    }
                    boundProfile
                }
                res
            }
            if (bound != null) {
                postToast("Đã gắn mạng hiện tại vào Profile '${bound.name}'")
            } else {
                postToast("Cần kết nối mạng trước khi gắn vào Profile")
            }
        }
    }

    fun setAutoProfileSwitch(enabled: Boolean) {
        repo.setAutoProfileSwitch(enabled)
        postToast(
            if (enabled) "Đã bật tự động chuyển Profile khi đổi mạng"
            else "Đã tắt tự động chuyển — giữ nguyên Profile bạn chọn"
        )
    }

    fun setAppExperienceMode(mode: AppExperienceMode) {
        repo.setAppMode(mode)
        postToast(
            if (mode == AppExperienceMode.SIMPLE) "Đã chuyển sang Giao diện Phổ thông (Đơn giản)"
            else "Đã mở Chế độ Kỹ sư IT (Đầy đủ 5 tab chuyên sâu)"
        )
    }

    fun resetCurrentNetworkWorkspace() {
        viewModelScope.launch {
            profileMutationMutex.withLock {
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val epoch = runLocalProfileMutation {
                    repo.resetCurrentNetworkData()
                    val caller = currentCoroutineContext()[Job]
                    handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                    if (repo.updateLocalNetwork(snap)) {
                        handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                    }
                    repo.currentProfileEpoch()
                }
                initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch)
                scanWifiSpectrum()
                refreshNetworkAndWan(autoScanIfSwitched = false)
            }
            postToast("Đã làm sạch toàn bộ dữ liệu của Profile hiện tại — sẵn sàng quét mới!")
        }
    }

    fun checkOtaUpdate(silent: Boolean = false) {
        if (_otaBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _otaBusy.value = true
            _otaChecking.value = true
            try {
                repo.awaitHydrated()
                val url = repo.vpsConfig.value.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }
                val res = OtaUpdater.checkForUpdate(url)
                _otaStatus.value = res.statusMessage
                _otaUpdateInfo.value = if (res.hasUpdate) res.info else null
                if (!silent) {
                    postToast(res.statusMessage)
                }
            } finally {
                if (otaJob === currentCoroutineContext()[Job]) {
                    _otaChecking.value = false
                    _otaBusy.value = false
                }
            }
        }
        otaJob?.cancel()
        otaJob = newJob
        newJob.start()
    }

    fun downloadAndInstallOta(onReadyToInstall: (File) -> Unit) {
        val info = _otaUpdateInfo.value ?: return
        if (_otaBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _otaBusy.value = true
            _otaDownloading.value = true
            _otaDownloadProgress.value = 0f
            try {
                _otaStatus.value = "Đang tải NetSentinel OS v${info.versionName} & kiểm tra SHA-256..."
                val res = OtaUpdater.downloadAndVerifyApk(getApplication(), info) { pct ->
                    _otaDownloadProgress.value = pct
                }
                res.fold(
                    onSuccess = { apkFile ->
                        _otaStatus.value = "Tải xong & xác thực SHA-256 hợp lệ — đang mở trình cài đặt..."
                        onReadyToInstall(apkFile)
                    },
                    onFailure = { err ->
                        _otaStatus.value = "Lỗi cập nhật OTA: ${err.message}"
                        postToast("Lỗi tải bản cập nhật: ${err.message}")
                    }
                )
            } finally {
                if (otaJob === currentCoroutineContext()[Job]) {
                    _otaDownloading.value = false
                    _otaBusy.value = false
                }
            }
        }
        otaJob?.cancel()
        otaJob = newJob
        newJob.start()
    }

    // --- Wi-Fi Spectrum & Channel Overlap ---
    fun scanWifiSpectrum() {
        if (_wifiScanning.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _wifiScanning.value = true
            try {
                val bssid = repo.localNetwork.value.wifiBssid
                val snap = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), bssid)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                repo.updateWifiScan(snap, expectedEpoch = epoch)
                val currentInsecure = snap.accessPoints.firstOrNull { it.isCurrentAp && it.isInsecure }
                if (currentInsecure != null) {
                    repo.addAlert(
                        severity = AlertSeverity.HIGH,
                        category = AlertCategory.VULNERABILITY,
                        title = "Wi-Fi hiện tại dùng bảo mật yếu (${currentInsecure.securitySummary})",
                        detail = "SSID ${currentInsecure.ssid} (${currentInsecure.bssid}) — nên nâng cấp lên WPA2-AES hoặc WPA3 và tắt WPS.",
                        expectedEpoch = epoch
                    )
                }
            } finally {
                if (wifiScanJob === currentCoroutineContext()[Job]) {
                    _wifiScanning.value = false
                }
            }
        }
        wifiScanJob?.cancel()
        wifiScanJob = newJob
        newJob.start()
    }

    // --- MikroTik REST HTTPS & Router Vault ---
    fun saveRouterProfileValidated(profile: RouterProfile): Boolean {
        val check = SecurityConfigValidator.validateRouterProfile(profile)
        if (!check.ok) {
            postToast(check.error)
            return false
        }
        val epoch = repo.currentProfileEpoch()
        val scoped = profile.copy(networkProfileId = profile.networkProfileId.ifBlank { repo.activeProfileId.value })
        val saved = repo.saveRouterProfile(scoped, expectedEpoch = epoch)
        if (!saved) {
            postToast("Lỗi lưu kho khóa Keystore: ${repo.vault.lastVaultError ?: "không thể mã hóa"}")
            return false
        }
        val profName = repo.activeProfile()?.name
        postToast(
            if (!profName.isNullOrBlank()) "Đã lưu mã hóa Router '${scoped.name}' cho Profile '$profName'"
            else "Đã lưu mã hóa Router '${scoped.name}' vào Android Keystore"
        )
        return true
    }

    fun fetchMikroTikRest(profile: RouterProfile) {
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _mikrotikRestBusy.value = true
            try {
                val snap = MikroTikRestClient.fetchRouterSnapshot(
                    baseUrl = profile.urlOrHost,
                    username = profile.username,
                    password = profile.password,
                    allowSelfSignedLan = profile.allowSelfSignedLan,
                    pinnedCertSha256 = profile.pinnedCertSha256
                )
                if (epoch == repo.currentProfileEpoch()) {
                    _mikrotikRestState.value = snap
                    if (snap.error != null) {
                        postToast("RouterOS REST: ${snap.error}")
                    } else {
                        repo.updateMikroTikRestSnapshot(snap, expectedEpoch = epoch)
                        val fused = repo.fuseRouterLeases(snap.dhcpLeaseEntries, expectedEpoch = epoch)
                        postToast("Đọc RouterOS ${snap.identity.ifBlank { snap.boardName }} OK • Gộp $fused MAC/Host • ${snap.enabledInsecureServices.size} dịch vụ rủi ro!")
                    }
                }
            } finally {
                if (mikrotikRestJob === currentCoroutineContext()[Job]) {
                    _mikrotikRestBusy.value = false
                }
            }
        }
        mikrotikRestJob?.cancel()
        mikrotikRestJob = newJob
        newJob.start()
    }

    fun fetchEnterpriseConnector(profile: RouterProfile) {
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _mikrotikRestBusy.value = true
            try {
                val (snap, leases) = when (profile.connectorType) {
                    RouterConnectorType.UNIFI_REST_HTTPS -> EnterpriseConnectors.fetchUniFiSnapshot(
                        baseUrl = profile.urlOrHost,
                        username = profile.username,
                        password = profile.password,
                        allowSelfSignedLan = profile.allowSelfSignedLan,
                        pinnedCertSha256 = profile.pinnedCertSha256
                    )
                    RouterConnectorType.OPENWRT_SSH -> EnterpriseConnectors.fetchOpenWrtSnapshot(
                        host = profile.urlOrHost,
                        port = profile.port,
                        username = profile.username,
                        password = profile.password
                    )
                    else -> EnterpriseConnectorSnapshot(profile.vendor, profile.urlOrHost, "", error = "Hãy mở bảng điều khiển thiết bị") to emptyList()
                }
                if (epoch == repo.currentProfileEpoch()) {
                    _enterpriseConnectorState.value = snap
                    if (snap.error != null) {
                        postToast("${snap.vendorLabel}: ${snap.error}")
                    } else {
                        repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                        val fused = repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                        postToast("${snap.vendorLabel} OK • Gộp $fused thiết bị/MAC vào LAN!")
                    }
                }
            } finally {
                if (mikrotikRestJob === currentCoroutineContext()[Job]) {
                    _mikrotikRestBusy.value = false
                }
            }
        }
        mikrotikRestJob?.cancel()
        mikrotikRestJob = newJob
        newJob.start()
    }

    fun toggleWatchdogService() {
        val ctx = getApplication<Application>()
        val running = repo.watchdogRunning.value
        val result = runCatching {
            if (running) {
                ctx.stopService(Intent(ctx, BackgroundWatchdogService::class.java))
                repo.setWatchdogRunning(false)
            } else {
                val intent = Intent(ctx, BackgroundWatchdogService::class.java).apply {
                    action = BackgroundWatchdogService.ACTION_START
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.startForegroundService(intent)
                } else {
                    ctx.startService(intent)
                }
            }
        }
        if (result.isFailure) {
            postToast("Không thể thay đổi trạng thái Watchdog: ${result.exceptionOrNull()?.message}")
            return
        }
        postToast(if (running) "Đã tắt Watchdog chạy nền 24/7" else "Đã bật Watchdog giám sát 24/7 & đẩy cảnh báo")
    }

    // --- VPS Sync (https://tuannguyenminh.com) ---
    fun saveVpsSettings(baseUrl: String, token: String, agentName: String, autoSync: Boolean): Boolean {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL VPS Sync")
        if (!check.ok) {
            _vpsStatusNote.value = check.error
            postToast(check.error)
            return false
        }
        val tokCheck = SecurityConfigValidator.validateVpsToken(token.trim())
        if (!tokCheck.ok) {
            _vpsStatusNote.value = tokCheck.error
            postToast(tokCheck.error)
            return false
        }
        val curr = repo.vpsConfig.value
        val saved = repo.updateVpsConfig(
            curr.copy(
                baseUrl = SecurityConfigValidator.normalizeBaseUrl(baseUrl),
                apiToken = token.trim(),
                agentName = agentName.trim().ifBlank { "Android-SOC-Admin" },
                autoSyncOnWatchdog = autoSync
            )
        )
        if (!saved) {
            val err = "Lỗi lưu VPS vào Keystore: ${repo.vault.lastVaultError ?: "không thể mã hóa"}"
            _vpsStatusNote.value = err
            postToast(err)
            return false
        }
        _vpsStatusNote.value = "Đã lưu cấu hình VPS vào Android Keystore (vps-sync.enc)"
        postToast("Đã lưu cấu hình đồng bộ VPS an toàn")
        return true
    }

    fun testVpsHealth(baseUrl: String, token: String, agentName: String, autoSync: Boolean) {
        if (_vpsBusy.value) return
        if (!saveVpsSettings(baseUrl, token, agentName, autoSync)) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _vpsBusy.value = true
            try {
                _vpsStatusNote.value = "Đang kiểm tra kết nối HTTPS tới ${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}..."
                val res = VpsSyncClient.testHealth(repo.vpsConfig.value)
                _vpsStatusNote.value = res.message
                postToast(res.message)
            } finally {
                if (vpsJob === currentCoroutineContext()[Job]) {
                    _vpsBusy.value = false
                }
            }
        }
        vpsJob?.cancel()
        vpsJob = newJob
        newJob.start()
    }

    fun syncTelemetryToVpsNow() {
        if (_vpsBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _vpsBusy.value = true
            try {
                val cfg = repo.vpsConfig.value
                val corr = withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = epoch) }
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                _vpsStatusNote.value = "Đang đẩy snapshot mã hóa đường truyền (đã ẩn mật khẩu) lên ${cfg.baseUrl}..."
                val res = VpsSyncClient.pushRedactedTelemetry(
                    config = cfg,
                    siteName = repo.activeSite()?.name.orEmpty(),
                    localNet = repo.localNetwork.value,
                    wan = repo.wanTelemetry.value,
                    correlation = corr,
                    devices = repo.devices.value,
                    alerts = repo.alerts.value,
                    wifiScan = repo.wifiScan.value,
                    networkProfileId = repo.activeProfileId.value,
                    networkKey = repo.currentNetworkKey.value
                )
                val latestVps = repo.vpsConfig.value
                if (canCommitPostAwaitVpsConfig(latestVps)) {
                    repo.updateVpsConfig(latestVps.copy(lastSyncMs = System.currentTimeMillis(), lastSyncStatus = res.message))
                }
                if (epoch == repo.currentProfileEpoch()) {
                    _vpsStatusNote.value = res.message
                    postToast(res.message)
                }
            } finally {
                if (vpsJob === currentCoroutineContext()[Job]) {
                    _vpsBusy.value = false
                }
            }
        }
        vpsJob?.cancel()
        vpsJob = newJob
        newJob.start()
    }

    fun pullFirewallPolicyFromVps() {
        if (_vpsBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _vpsBusy.value = true
            try {
                val cfg = repo.vpsConfig.value
                val res = VpsSyncClient.pullFirewallPolicy(cfg)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                if (res.ok && res.pulledRules.isNotEmpty()) {
                    res.pulledRules.forEach { r ->
                        repo.addFirewallRule(r.type, r.value, r.reason, expectedEpoch = epoch)
                    }
                }
                _vpsStatusNote.value = res.message
                postToast(res.message)
            } finally {
                if (vpsJob === currentCoroutineContext()[Job]) {
                    _vpsBusy.value = false
                }
            }
        }
        vpsJob?.cancel()
        vpsJob = newJob
        newJob.start()
    }

    fun backupDeviceConfigViaSsh(ip: String, deviceName: String, port: Int, user: String, pass: String, exportCmd: String) {
        if (_sshBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _sshBusy.value = true
            try {
                val res = SshClientManager.executeCommand(ip, port, user, pass, exportCmd)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                res.fold(
                    onSuccess = { cfg ->
                        repo.addConfigBackup(ip, deviceName, "SSH: $exportCmd", cfg, expectedEpoch = epoch)
                        _sshOutput.value = "=== ĐÃ SAO LƯU CẤU HÌNH (${cfg.lines().size} dòng) ===\n\n$cfg"
                        postToast("Đã sao lưu cấu hình $deviceName (${cfg.lines().size} dòng)")
                    },
                    onFailure = { err ->
                        _sshOutput.value = "Lỗi sao lưu cấu hình SSH: ${err.message}"
                        postToast("Lỗi sao lưu SSH: ${err.message}")
                    }
                )
            } finally {
                if (sshJob === currentCoroutineContext()[Job]) {
                    _sshBusy.value = false
                }
            }
        }
        sshJob?.cancel()
        sshJob = newJob
        newJob.start()
    }

    fun compareConfigBackups(older: ConfigBackupRecord, newer: ConfigBackupRecord) {
        launchProfileJob { epoch ->
            val diffText = withContext(Dispatchers.Default) {
                ConfigDiffEngine.computeDiff(older.content, newer.content).toUnifiedText()
            }
            if (epoch == repo.currentProfileEpoch()) {
                _lastConfigDiff.value = diffText
            }
        }
    }

    // --- AI Provider Management & Real End-to-End Analysis ---
    fun saveAiProviderSettings(baseUrl: String, apiKey: String, selectedModel: String): Boolean {
        val check = SecurityConfigValidator.validateAiProvider(baseUrl, apiKey, selectedModel)
        if (!check.ok) {
            _aiStatusNote.value = check.error
            postToast(check.error)
            return false
        }
        val curr = repo.aiConfig.value
        val updated = curr.copy(
            baseUrl = SecurityConfigValidator.normalizeBaseUrl(baseUrl),
            apiKey = apiKey.trim(),
            selectedModel = selectedModel.trim()
        )
        val saved = repo.updateAiConfig(updated)
        if (!saved) {
            val err = "Lỗi lưu Keystore AI: ${repo.vault.lastVaultError ?: "không thể mã hóa"}"
            _aiStatusNote.value = err
            postToast(err)
            return false
        }
        _aiStatusNote.value = "Đã mã hóa và lưu cấu hình AI vào Android Keystore (noBackupFilesDir/ai-provider.enc)"
        postToast("Đã lưu cấu hình AI an toàn vào Keystore")
        return true
    }

    fun scanAiModelsFromApi(baseUrl: String, apiKey: String) {
        if (_aiBusy.value) return
        val hadKeyBefore = repo.aiConfig.value.apiKey.isNotBlank()
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _aiBusy.value = true
            try {
                _aiStatusNote.value = "Đang quét danh sách model từ ${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}/models..."
                val res = AiNetworkAnalyzer.fetchAvailableModels(baseUrl, apiKey)
                res.fold(
                    onSuccess = { models ->
                        val curr = repo.aiConfig.value
                        if (hadKeyBefore && !canCommitPostAwaitAiConfig(curr)) {
                            _aiStatusNote.value = "API Key đã bị xóa trong lúc quét — hủy ghi đè cấu hình"
                            return@fold
                        }
                        val chosen = if (curr.selectedModel in models) curr.selectedModel else models.firstOrNull().orEmpty()
                        val updated = curr.copy(
                            baseUrl = SecurityConfigValidator.normalizeBaseUrl(baseUrl),
                            apiKey = apiKey.trim(),
                            availableModels = models,
                            selectedModel = chosen,
                            lastTestedMs = System.currentTimeMillis(),
                            lastTestStatus = "Quét thành công ${models.size} model"
                        )
                        repo.updateAiConfig(updated)
                        _aiStatusNote.value = "Tìm thấy ${models.size} model từ API. Đang chọn: ${chosen.ifBlank { "Chưa chọn" }}"
                        postToast("Đã quét được ${models.size} model AI!")
                    },
                    onFailure = { err ->
                        _aiStatusNote.value = "Lỗi quét model: ${err.message}"
                        postToast("Lỗi quét /models: ${err.message}")
                    }
                )
            } finally {
                if (aiAnalysisJob === currentCoroutineContext()[Job]) {
                    _aiBusy.value = false
                }
            }
        }
        aiAnalysisJob?.cancel()
        aiAnalysisJob = newJob
        newJob.start()
    }

    fun testAiProvider(baseUrl: String, apiKey: String, selectedModel: String) {
        if (_aiBusy.value) return
        if (!saveAiProviderSettings(baseUrl, apiKey, selectedModel)) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _aiBusy.value = true
            try {
                _aiStatusNote.value = "Đang kiểm tra kết nối HTTPS & chạy thử model..."
                val cfg = repo.aiConfig.value
                val res = AiNetworkAnalyzer.testProviderConnection(cfg)
                val latest = repo.aiConfig.value
                if (res.success) {
                    val models = AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey).getOrDefault(latest.availableModels)
                    val latestAfterModels = repo.aiConfig.value
                    if (canCommitPostAwaitAiConfig(latestAfterModels)) {
                        repo.updateAiConfig(
                            latestAfterModels.copy(
                                availableModels = models,
                                selectedModel = res.modelUsed.ifBlank { latestAfterModels.selectedModel },
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "OK (${res.latencyMs}ms • ${res.modelUsed})"
                            )
                        )
                    }
                    _aiStatusNote.value = res.content
                    postToast("AI Provider hoạt động tốt (${res.latencyMs}ms)")
                } else {
                    if (canCommitPostAwaitAiConfig(latest)) {
                        repo.updateAiConfig(
                            latest.copy(
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "Lỗi: ${res.error}"
                            )
                        )
                    }
                    _aiStatusNote.value = "Kiểm tra thất bại: ${res.error}"
                    postToast("Lỗi kiểm tra AI: ${res.error}")
                }
            } finally {
                if (aiAnalysisJob === currentCoroutineContext()[Job]) {
                    _aiBusy.value = false
                }
            }
        }
        aiAnalysisJob?.cancel()
        aiAnalysisJob = newJob
        newJob.start()
    }

    fun runAiNetworkAnalysis(mode: AiAnalysisMode, customQuestion: String = "") {
        if (_aiBusy.value) return
        val cfg = repo.aiConfig.value
        if (!cfg.isConfigured) {
            postToast("Chưa cấu hình API Key trong Cài đặt -> Tùy chỉnh AI")
            return
        }
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _aiBusy.value = true
            try {
                val snapshot = withContext(Dispatchers.Default) {
                    val siteName = repo.activeSite()?.name.orEmpty()
                    val riskyPkts = repo.packets.value.filter {
                        it.action != PacketAction.ALLOWED || it.risk.weight >= RiskLevel.MEDIUM.weight || it.protocol == PacketProtocol.SYSLOG
                    }
                    val corr = repo.recomputeCorrelation(expectedEpoch = epoch)
                    AiNetworkAnalyzer.buildRedactedSnapshot(
                        siteName = siteName,
                        localNet = repo.localNetwork.value,
                        wan = repo.wanTelemetry.value,
                        wifiScan = repo.wifiScan.value,
                        roamingHistory = repo.roamingHistory.value,
                        correlation = corr,
                        devices = repo.devices.value,
                        alerts = repo.alerts.value,
                        dlpStats = repo.dlpStats.value,
                        recentRiskyPackets = riskyPkts,
                        pingTargets = repo.pingTargets.value,
                        mikrotikRest = _mikrotikRestState.value,
                        mikrotikBinary = _mikrotikState.value,
                        enterpriseConnector = _enterpriseConnectorState.value,
                        savedRouters = repo.routers.value,
                        activeProfileId = repo.activeProfileId.value,
                        activeProfileName = repo.activeProfile()?.name.orEmpty(),
                        forensics = repo.lastForensicsReport.value,
                        meshReport = repo.lastMeshReport.value,
                        deepAudit = repo.lastDeepAuditReport.value
                    )
                }
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob

                val priorHistory = repo.aiMessages.value
                val userLabel = if (customQuestion.isNotBlank()) "[${mode.labelVi}] $customQuestion" else "Phân tích toàn mạng chế độ: ${mode.labelVi}"
                repo.appendAiMessage(role = "user", content = userLabel, modeLabel = mode.labelVi, expectedEpoch = epoch)
                _aiStatusNote.value = "Đang phân tích sâu bằng ${cfg.selectedModel.ifBlank { "AI" }}..."

                val res = AiNetworkAnalyzer.analyzeSnapshot(
                    config = cfg,
                    mode = mode,
                    snapshotText = snapshot,
                    history = priorHistory,
                    customQuestion = customQuestion,
                    advanced = repo.aiAdvancedSettings.value,
                    onModelSwitched = { oldM, newM, reason ->
                        handleAiModelAutoSwitched(oldM, newM, reason, epoch)
                    },
                    appStateSummary = buildRedactedAppStateSummary()
                )
                if (epoch == repo.currentProfileEpoch()) {
                    if (res.success) {
                        val primaryRouterId = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                        val stampedRouterActions = res.suggestedRouterActions
                            .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                            .map { stampRouterActionIdentity(it, epoch) }
                        val stampedAppCmds = res.suggestedAppCommands
                            .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                            .map { cmd ->
                                stampCommandIdentity(cmd, epoch, if (cmd.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else "")
                            }
                        val displayContent = AiUserReportParser.stripAllControlTags(res.content).ifBlank { res.content }
                        repo.appendAiMessage(
                            role = "assistant",
                            content = displayContent,
                            modeLabel = "${mode.labelVi} • ${res.latencyMs}ms",
                            modelUsed = res.modelUsed,
                            suggestedRules = res.suggestedRules,
                            suggestedRouterActions = stampedRouterActions,
                            suggestedAppCommands = stampedAppCmds,
                            expectedEpoch = epoch
                        )
                        val extras = buildList {
                            if (stampedAppCmds.isNotEmpty()) add("${stampedAppCmds.size} lệnh App/AI")
                            if (stampedRouterActions.isNotEmpty()) add("${stampedRouterActions.size} lệnh Router")
                            if (res.suggestedRules.isNotEmpty()) add("${res.suggestedRules.size} luật DPI")
                        }.joinToString(", ")
                        _aiStatusNote.value = "Phân tích xong (${res.latencyMs}ms • ${res.modelUsed})" +
                            if (extras.isNotBlank()) " • Đề xuất $extras!" else ""
                    } else {
                        repo.appendAiMessage(
                            role = "assistant",
                            content = "⚠ Không thể phân tích AI: ${res.error}",
                            modeLabel = "Lỗi API",
                            expectedEpoch = epoch
                        )
                        _aiStatusNote.value = "Lỗi AI: ${res.error}"
                    }
                }
            } finally {
                if (aiAnalysisJob === currentCoroutineContext()[Job]) {
                    _aiBusy.value = false
                }
            }
        }
        aiAnalysisJob?.cancel()
        aiAnalysisJob = newJob
        newJob.start()
    }

    // --- Autonomous AI Guardian: 360° Full Sweep, Auto-Observer & 1-Tap Alert Diagnosis ---
    fun toggleAiAutoObserver(enabled: Boolean) {
        if (enabled && !repo.aiConfig.value.isConfigured) {
            postToast("Hãy nhập API Key & Quét Model trong Cài đặt -> Tùy chỉnh AI trước khi bật AI Tự động!")
            return
        }
        val curr = repo.aiAutoObserver.value
        repo.updateAiAutoObserver(curr.copy(enabled = enabled))
        if (enabled) {
            if (!repo.watchdogRunning.value) {
                toggleWatchdogService()
            }
            postToast("Đã bật AI Guardian Tự động quan sát & cảnh báo mỗi ${curr.cooldownMinutes} phút")
            if (repo.aiExecutiveVerdict.value == null && !_fullSweepBusy.value) {
                runFull360SweepAndAiObserve(triggerAi = true)
            }
        } else {
            postToast("Đã tắt chế độ AI Guardian tự động chạy nền")
        }
    }

    fun setAiAutoCooldown(minutes: Int) {
        val clamped = minutes.coerceIn(2, 120)
        repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(cooldownMinutes = clamped))
        postToast("Chu kỳ AI Guardian: tối thiểu mỗi $clamped phút (sự cố Khẩn cấp phá chốt sau 90 giây)")
    }

    fun toggleAiAutoNotify(notify: Boolean) {
        repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(notifyOnHighRisk = notify))
    }

    fun toggleAiAutoFixSafe(enabled: Boolean) {
        repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(aiAutoFixSafeEnabled = enabled))
        val curAdv = repo.aiAdvancedSettings.value
        val nextAuth = if (enabled) {
            if (curAdv.authorityLevel == AiAuthorityLevel.ADVISORY_ONLY) AiAuthorityLevel.SAFE_AUTO else curAdv.authorityLevel
        } else {
            AiAuthorityLevel.ADVISORY_ONLY
        }
        repo.updateAiAdvancedSettings(curAdv.copy(authorityLevel = nextAuth))
        postToast(
            if (enabled) "AI tự động xử lý: ${nextAuth.labelVi}"
            else "Đã chuyển AI sang chế độ Chỉ tư vấn (không tự sửa)"
        )
    }

    fun updateAiAdvancedSettings(settings: AiAdvancedSettings) {
        repo.updateAiAdvancedSettings(settings)
        val autoEnabled = settings.authorityLevel != AiAuthorityLevel.ADVISORY_ONLY
        if (repo.aiAutoObserver.value.aiAutoFixSafeEnabled != autoEnabled) {
            repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(aiAutoFixSafeEnabled = autoEnabled))
        }
    }

    fun selectAiModelQuick(model: String) {
        val clean = model.trim()
        if (clean.isBlank()) return
        val curr = repo.aiConfig.value
        repo.updateAiConfig(curr.copy(selectedModel = clean))
        postToast("Đã chuyển sang Model AI: $clean")
    }

    fun openInAdminBrowser(url: String) {
        val clean = url.trim()
        if (clean.isBlank()) return
        val normalized = if (clean.startsWith("http://", true) || clean.startsWith("https://", true)) clean else "http://$clean"
        _browserUrl.value = normalized
    }

    fun runBrowserAiAssist(
        snapshot: WebPageSnapshot,
        userGoal: String,
        onAutoDriveWebActions: (List<WebDomAction>) -> Unit = {}
    ) {
        if (_browserAiBusy.value) return
        val cfg = repo.aiConfig.value
        if (!cfg.isConfigured) {
            postToast("Hãy nhập API Key AI trong mục Cài đặt -> Tùy chỉnh AI trước!")
            return
        }
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _browserAiBusy.value = true
            _browserLastSnapshot.value = snapshot
            try {
                val netCtx = withContext(Dispatchers.Default) {
                    val corr = repo.recomputeCorrelation(expectedEpoch = epoch)
                    AiNetworkAnalyzer.buildRedactedSnapshot(
                        siteName = repo.activeSite()?.name.orEmpty(),
                        localNet = repo.localNetwork.value,
                        wan = repo.wanTelemetry.value,
                        wifiScan = repo.wifiScan.value,
                        roamingHistory = repo.roamingHistory.value,
                        correlation = corr,
                        devices = repo.devices.value,
                        alerts = repo.alerts.value,
                        dlpStats = repo.dlpStats.value,
                        recentRiskyPackets = emptyList(),
                        pingTargets = repo.pingTargets.value,
                        mikrotikRest = _mikrotikRestState.value,
                        mikrotikBinary = _mikrotikState.value,
                        enterpriseConnector = _enterpriseConnectorState.value,
                        savedRouters = repo.routers.value,
                        activeProfileId = repo.activeProfileId.value,
                        activeProfileName = repo.activeProfile()?.name.orEmpty(),
                        forensics = repo.lastForensicsReport.value,
                        meshReport = repo.lastMeshReport.value,
                        deepAudit = repo.lastDeepAuditReport.value
                    )
                }
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                val adv = repo.aiAdvancedSettings.value
                val res = AiNetworkAnalyzer.analyzeWebAdminPage(
                    config = cfg,
                    page = snapshot,
                    networkContext = netCtx,
                    userGoal = userGoal,
                    advanced = adv,
                    onModelSwitched = { oldM, newM, reason ->
                        handleAiModelAutoSwitched(oldM, newM, reason, epoch)
                    }
                )
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                if (res.success) {
                    val primaryRouterId = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                    val allowlistedWebActions = res.suggestedWebActions.filter {
                        WebViewAiBridge.isAllowlistedWebAction(it, snapshot.url)
                    }
                    val stampedRouterActions = res.suggestedRouterActions
                        .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                        .map { stampRouterActionIdentity(it, epoch) }
                    _browserAiReply.value = AiUserReportParser.stripAllControlTags(res.content)
                    _browserWebActions.value = allowlistedWebActions
                    _browserRouterActions.value = stampedRouterActions
                    if (res.suggestedAppCommands.isNotEmpty()) {
                        val (autoAppRaw, confirmAppRaw) = AiCommandOsEngine.splitAppCommandsByAuthority(res.content, adv.authorityLevel)
                        val autoApp = autoAppRaw.map { cmd ->
                            stampCommandIdentity(cmd, epoch, if (cmd.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else "")
                        }
                        val confirmApp = confirmAppRaw.map { cmd ->
                            stampCommandIdentity(cmd, epoch, if (cmd.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else "")
                        }
                        confirmApp.filter { it.requiresExplicitConfirm }.forEach { cmd ->
                            repo.enqueuePendingHighRiskCommand(cmd, expectedEpoch = epoch)
                        }
                        if (adv.authorityLevel != AiAuthorityLevel.ADVISORY_ONLY) {
                            autoApp.forEach { cmd ->
                                executeAiAppCommandInternal(cmd, epoch, autoExecuted = true)
                            }
                        }
                    }
                    // Zero browser auto-drive: ALWAYS present allowlisted suggestions for explicit user tap only.
                    postToast(
                        if (allowlistedWebActions.isNotEmpty()) {
                            "AI đã đọc xong trang (${res.latencyMs}ms • ${allowlistedWebActions.size} thao tác đề xuất — bấm từng thao tác để chạy)"
                        } else {
                            "AI đã đọc xong trang (${res.latencyMs}ms)"
                        }
                    )
                } else {
                    _browserAiReply.value = "Lỗi gọi AI: ${res.error}"
                    postToast("Lỗi AI Trình duyệt: ${res.error}")
                }
            } finally {
                if (browserAiJob === currentCoroutineContext()[Job]) {
                    _browserAiBusy.value = false
                }
            }
        }
        browserAiJob?.cancel()
        browserAiJob = newJob
        newJob.start()
    }

    /**
     * Full End-to-End Plain-Vietnamese AI Autopilot:
     * User simply states what they want (or taps 1 quick action); AI automatically runs ALL scans,
     * checks Internet/DNS/Wi-Fi/Router, correlates faults, safely auto-fixes confirmed low-risk hazards
     * (when enabled), and returns ONLY a crystal-clear, jargon-free final result card!
     */
    fun runAiAutopilotRequest(userRequest: String) {
        if (_fullSweepBusy.value) return
        val cleanRequest = userRequest.trim().ifBlank { "Kiểm tra toàn bộ mạng, tìm lỗi và xử lý giúp tôi" }
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            val autopilotStartedAtMs = System.currentTimeMillis()
            _fullSweepBusy.value = true
            _autopilotProgress.value = 0.08f
            try {
                // 1. Local network state
                _fullSweepStatus.value = "AI đang kiểm tra kết nối Wi-Fi và mạng hiện tại..."
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val switched = runLocalProfileMutation {
                    val didSwitch = repo.updateLocalNetwork(snap)
                    if (didSwitch) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                    didSwitch
                }
                var epoch = repo.currentProfileEpoch()
                initDefaultSlaTargets(snap, forceReplaceDefaults = switched, expectedEpoch = epoch)

                // 2. Deep LAN discovery & device identification (skip LAN subnet scan on Cellular 4G/5G)
                _autopilotProgress.value = 0.22f
                if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                    _isScanningLan.value = true
                    _fullSweepStatus.value = "AI đang tìm toàn bộ thiết bị, máy tính, camera trong mạng..."
                    val found = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, _ ->
                        _scanProgress.value = pct
                        _autopilotProgress.value = 0.22f + pct * 0.34f
                    }
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    repo.upsertDevices(found, markMissingOffline = true, expectedEpoch = epoch)
                    _isScanningLan.value = false
                }

                // 3. Wi-Fi RF quality & fake AP scan
                _autopilotProgress.value = 0.60f
                _fullSweepStatus.value = "AI đang kiểm tra sóng Wi-Fi, độ nhiễu và bảo mật..."
                val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), snap.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateWifiScan(wifi, expectedEpoch = epoch)

                // 4. Parallel Deep Under-the-Surface Forensics + Hardware/ISP Auto-Profile Reconciliation
                _autopilotProgress.value = 0.62f
                _fullSweepStatus.value = "Đang đo độ trễ đa tầng, kiểm tra Double NAT/DNS & dò phần cứng cục phát..."
                val (updatedWan, gwSigQuick) = coroutineScope {
                    val wanJob = async { WanMonitorEngine.fetchPublicWanInfo(WanTelemetry()) }
                    val gwJob = async {
                        if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        } else null
                    }
                    wanJob.await() to gwJob.await()
                }
                val wanSwitched = runLocalProfileMutation {
                    val didSwitch = repo.reconcileActiveProfileWithHardwareAndWan(gwSigQuick, updatedWan, snap, expectedEpoch = epoch)
                    if (didSwitch) {
                        handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                    }
                    didSwitch
                }
                if (wanSwitched) {
                    epoch = repo.currentProfileEpoch()
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch)
                    if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                        val refound = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, _ ->
                            _scanProgress.value = pct
                        }
                        if (epoch != repo.currentProfileEpoch()) return@launch
                        repo.upsertDevices(refound, markMissingOffline = true, expectedEpoch = epoch)
                    }
                    // M2: Refresh Wi-Fi spectrum scan for the newly reconciled profile
                    val refreshedWifi = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), snap.wifiBssid)
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    repo.updateWifiScan(refreshedWifi, expectedEpoch = epoch)
                }
                val (dnsOk, dnsNote) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                    it.copy(dnsIntegrityOk = dnsOk, dnsIntegrityNote = dnsNote)
                }
                if (!dnsOk && epoch == repo.currentProfileEpoch()) {
                    repo.addAlert(
                        severity = AlertSeverity.HIGH,
                        category = AlertCategory.DNS_TUNNEL,
                        title = "Bất thường hệ thống tên miền (DNS)",
                        detail = dnsNote,
                        expectedEpoch = epoch
                    )
                }

                // Full 10-sensor under-the-surface forensics (5-burst bottleneck isolation, Bufferbloat, Path-MTU, IPv6 Leak, Double NAT/CGNAT, DNS speed/hijack, targeted vuln scan)
                _autopilotProgress.value = 0.72f
                val (forensicsReport, auditedDevices) = DeepNetworkForensicsEngine.runDeepForensics(
                    localNet = snap,
                    wan = repo.wanTelemetry.value,
                    wifiScan = repo.wifiScan.value,
                    devices = repo.devices.value,
                    existingGatewaySig = gwSigQuick,
                    vpnRunning = repo.vpnRunning.value
                ) { st -> _fullSweepStatus.value = st }
                if (epoch != repo.currentProfileEpoch()) return@launch
                if (auditedDevices.isNotEmpty()) {
                    repo.upsertDevices(auditedDevices, markMissingOffline = false, expectedEpoch = epoch)
                }
                repo.updateForensicsReport(forensicsReport, expectedEpoch = epoch)

                // Sync multi-burst latency measurements into SLA targets (preserving user's custom SLA targets & deduplicating hosts)
                val defaultLabels = setOf("LAN Gateway", "Company/ISP DNS", "Cloudflare WAN", "Google WAN")
                val existingCustom = repo.pingTargets.value.filterNot { it.label in defaultLabels }
                val syncedTargets = buildList {
                    val gwHost = forensicsReport.gatewayLatency.host.trim()
                    if (forensicsReport.gatewayLatency.sent > 0 && gwHost.isNotBlank()) {
                        val g = forensicsReport.gatewayLatency
                        add(PingTargetStats("LAN Gateway", gwHost, g.avgMs.toLong(), g.minMs, g.avgMs, g.maxMs, g.jitterMs, g.sent, g.lost))
                    }
                    val dnsHost = forensicsReport.ispDnsLatency.host.trim()
                    if (forensicsReport.ispDnsLatency.sent > 0 && dnsHost.isNotBlank() &&
                        dnsHost !in setOf(gwHost, "1.1.1.1", "8.8.8.8")
                    ) {
                        val d = forensicsReport.ispDnsLatency
                        add(PingTargetStats("Company/ISP DNS", dnsHost, d.avgMs.toLong(), d.minMs, d.avgMs, d.maxMs, d.jitterMs, d.sent, d.lost))
                    }
                    if (forensicsReport.cloudflareLatency.sent > 0) {
                        val c = forensicsReport.cloudflareLatency
                        add(PingTargetStats("Cloudflare WAN", c.host, c.avgMs.toLong(), c.minMs, c.avgMs, c.maxMs, c.jitterMs, c.sent, c.lost))
                    }
                    if (forensicsReport.googleLatency.sent > 0) {
                        val gg = forensicsReport.googleLatency
                        add(PingTargetStats("Google WAN", gg.host, gg.avgMs.toLong(), gg.minMs, gg.avgMs, gg.maxMs, gg.jitterMs, gg.sent, gg.lost))
                    }
                    addAll(existingCustom)
                }.distinctBy { it.host.lowercase() }
                if (syncedTargets.isNotEmpty() && epoch == repo.currentProfileEpoch()) {
                    repo.updatePingTargets(syncedTargets, expectedEpoch = epoch)
                }

                // Auto-sync ONLY the saved Router matching the CURRENT connected LAN subnet/gateway
                val primaryRouter = repo.findMatchingRouterForCurrentNetwork()
                if (primaryRouter != null) {
                    try {
                        when (primaryRouter.connectorType) {
                            RouterConnectorType.MIKROTIK_REST_HTTPS -> {
                                val mk = MikroTikRestClient.fetchRouterSnapshot(
                                    baseUrl = primaryRouter.urlOrHost,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password,
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan,
                                    pinnedCertSha256 = primaryRouter.pinnedCertSha256
                                )
                                if (epoch == repo.currentProfileEpoch()) {
                                    _mikrotikRestState.value = mk
                                    if (mk.error == null) {
                                        repo.updateMikroTikRestSnapshot(mk, expectedEpoch = epoch)
                                        repo.fuseRouterLeases(mk.dhcpLeaseEntries, expectedEpoch = epoch)
                                    }
                                }
                            }
                            RouterConnectorType.UNIFI_REST_HTTPS -> {
                                val (uSnap, leases) = EnterpriseConnectors.fetchUniFiSnapshot(
                                    baseUrl = primaryRouter.urlOrHost,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password,
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan,
                                    pinnedCertSha256 = primaryRouter.pinnedCertSha256
                                )
                                if (epoch == repo.currentProfileEpoch()) {
                                    _enterpriseConnectorState.value = uSnap
                                    if (uSnap.error == null) {
                                        repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                                        repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                                    }
                                }
                            }
                            RouterConnectorType.OPENWRT_SSH -> {
                                val (owSnap, leases) = EnterpriseConnectors.fetchOpenWrtSnapshot(
                                    host = primaryRouter.urlOrHost,
                                    port = primaryRouter.port,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password
                                )
                                if (epoch == repo.currentProfileEpoch()) {
                                    _enterpriseConnectorState.value = owSnap
                                    if (owSnap.error == null) {
                                        repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                                        repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                                    }
                                }
                            }
                            else -> Unit
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                    }
                }

                // 5. Mesh Topology + Full Deep Active Audit (offloaded onto Dispatchers.Default)
                val meshReport = withContext(Dispatchers.Default) {
                    MeshNetworkAnalyzer.analyzeMeshTopology(
                        localNet = repo.localNetwork.value,
                        wifiScan = repo.wifiScan.value,
                        devices = repo.devices.value,
                        roamingHistory = repo.roamingHistory.value
                    )
                }
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateMeshReport(meshReport, expectedEpoch = epoch)

                val deepAuditReport = repo.lastDeepAuditReport.value

                val corr = withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = epoch) }
                val aiCfg = repo.aiConfig.value
                val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled

                if (!aiCfg.isConfigured) {
                    _autopilotProgress.value = 1f
                    val fallback = stampUserReportIdentity(
                        AiUserReportParser.buildLocalFallbackUserReport(
                            userRequest = cleanRequest,
                            localNet = repo.localNetwork.value,
                            wan = repo.wanTelemetry.value,
                            devices = repo.devices.value,
                            wifiScan = repo.wifiScan.value,
                            correlation = corr,
                            forensics = forensicsReport,
                            meshReport = meshReport,
                            deepAudit = deepAuditReport,
                            alerts = repo.alerts.value,
                            activePacks = repo.activeShieldPacks.value
                        ),
                        epoch = epoch
                    )
                    repo.updateFinalUserReport(fallback, expectedEpoch = epoch)
                    _fullSweepStatus.value = "Đã hoàn tất điều tra sâu trên máy (nhập Khóa AI trong Cài đặt để AI suy luận 3 vòng)"
                    postToast("Đã kiểm tra sâu toàn bộ mạng!")
                    return@launch
                }

                // 6. APEX Multi-Stage Agentic Deep AI Investigation (ReAct Live Tool-Calling + Cross-Audit + Plain Result)
                _aiBusy.value = true
                _liveAiToolEvents.value = emptyList()
                _autopilotProgress.value = 0.80f
                _fullSweepStatus.value = "Vòng 1/3 • AI Apex đang điều tra 10 tầng (Lỗ hổng thực chiến • Mesh • TV • Kernel)..."
                val redacted = withContext(Dispatchers.Default) {
                    val riskyPkts = repo.packets.value.filter {
                        it.action != PacketAction.ALLOWED ||
                            it.risk.weight >= RiskLevel.MEDIUM.weight ||
                            it.protocol == PacketProtocol.SYSLOG
                    }
                    AiNetworkAnalyzer.buildRedactedSnapshot(
                        siteName = repo.activeSite()?.name.orEmpty(),
                        localNet = repo.localNetwork.value,
                        wan = repo.wanTelemetry.value,
                        wifiScan = repo.wifiScan.value,
                        roamingHistory = repo.roamingHistory.value,
                        correlation = corr,
                        devices = repo.devices.value,
                        alerts = repo.alerts.value,
                        dlpStats = repo.dlpStats.value,
                        recentRiskyPackets = riskyPkts,
                        pingTargets = repo.pingTargets.value,
                        mikrotikRest = _mikrotikRestState.value,
                        mikrotikBinary = _mikrotikState.value,
                        enterpriseConnector = _enterpriseConnectorState.value,
                        savedRouters = repo.routers.value,
                        activeProfileId = repo.activeProfileId.value,
                        activeProfileName = repo.activeProfile()?.name.orEmpty(),
                        forensics = forensicsReport,
                        meshReport = meshReport,
                        deepAudit = deepAuditReport
                    )
                }

                val advSettings = repo.aiAdvancedSettings.value
                val executedToolsLog = mutableListOf<AiToolExecutionRecord>()
                val aiRes = AiNetworkAnalyzer.runTwoPassDeepInvestigation(
                    config = aiCfg,
                    snapshotText = redacted,
                    userRequest = cleanRequest,
                    autoFixEnabled = autoFixOn,
                    advanced = advSettings,
                    onModelSwitched = { oldM, newM, reason ->
                        handleAiModelAutoSwitched(oldM, newM, reason, epoch)
                    },
                    appStateSummary = buildRedactedAppStateSummary(),
                    onExecuteTool = { call -> executeAiLiveTool(call, epoch) },
                    onToolRecorded = { rec ->
                        executedToolsLog += rec
                        _liveAiToolEvents.update { (it + rec).takeLast(64) }
                    },
                    currentConfigProvider = { repo.aiConfig.value to repo.aiAdvancedSettings.value }
                ) { stage ->
                    _fullSweepStatus.value = stage
                    if (stage.contains("Vòng 2")) _autopilotProgress.value = 0.89f
                }
                if (epoch != repo.currentProfileEpoch()) return@launch

                if (aiRes.success) {
                    // 7. Authority-aware Autonomous Execution (ADVISORY_ONLY / SAFE_AUTO / FULL_AUTOPILOT!)
                    val autoFixedLog = mutableListOf<String>()
                    val appliedSuggestedRules = mutableListOf<AiSuggestedRule>()
                    val succeededActions = mutableListOf<AiRouterAction>()
                    val succeededAppCmds = mutableListOf<AiAppCommand>()
                    val primaryRouterId = primaryRouter?.id.orEmpty()
                    val effectiveAuthority = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else advSettings.authorityLevel
                    val (autoExecActionsRaw, remainingActionsRaw) = AiUserReportParser.splitActionsByAuthority(aiRes.content, effectiveAuthority)
                    val (autoAppCmdsRaw, confirmAppCmdsRaw) = AiCommandOsEngine.splitAppCommandsByAuthority(aiRes.content, effectiveAuthority)
                    val autoExecActions = autoExecActionsRaw.map { stampRouterActionIdentity(it, epoch) }
                    val autoAppCmds = autoAppCmdsRaw.map { cmd ->
                        stampCommandIdentity(cmd, epoch, if (cmd.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else "")
                    }
                    val pendingActionsList = remainingActionsRaw.map { stampRouterActionIdentity(it, epoch) }.toMutableList()
                    val pendingRulesList = aiRes.suggestedRules.toMutableList()
                    val pendingAppCmdsList = mutableListOf<AiAppCommand>()
                    var prevRouterDnsServers: String? = null

                    // High-risk/destructive [APP_CMD:...] ALWAYS go to pendingHighRiskCommands (never auto-executed!)
                    confirmAppCmdsRaw.map { cmd ->
                        stampCommandIdentity(cmd, epoch, if (cmd.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else "")
                    }.forEach { cmd ->
                        if (cmd.requiresExplicitConfirm) {
                            repo.enqueuePendingHighRiskCommand(cmd, expectedEpoch = epoch)
                        }
                        pendingAppCmdsList += cmd
                    }

                    if (effectiveAuthority != AiAuthorityLevel.ADVISORY_ONLY) {
                        _autopilotProgress.value = 0.93f
                        _fullSweepStatus.value = if (effectiveAuthority == AiAuthorityLevel.FULL_AUTOPILOT) {
                            "AI Command OS đang tự cấu hình & xử lý lỗi giúp bạn..."
                        } else {
                            "AI đang tự động xử lý các lỗi an toàn giúp bạn..."
                        }
                        val remainingRulesAfterAuto = mutableListOf<AiSuggestedRule>()
                        for (rule in aiRes.suggestedRules) {
                            if (repo.addFirewallRule(rule.type, rule.value, "[AI Tự xử lý] ${rule.reason}", expectedEpoch = epoch)) {
                                appliedSuggestedRules += rule
                                val createdId = repo.rules.value.firstOrNull {
                                    it.type == rule.type && it.value.equals(rule.value.trim(), ignoreCase = true)
                                }?.id.orEmpty()
                                val ruleUndo = if (createdId.isNotBlank()) "APP_FIREWALL_RULE_ID:$createdId" else "APP_FIREWALL_RULE:${rule.value.trim()}"
                                autoFixedLog += "Đã tự động bật chặn ${rule.value} (${rule.reason})"
                                recordAiAudit(
                                    subsystem = AiCommandSubsystem.SECURITY_VPN,
                                    commandName = "APP_FIREWALL_RULE",
                                    targetLabel = "${rule.type.name}:${rule.value}",
                                    summary = "Tự động bật luật chặn ${rule.value} (${rule.reason})",
                                    success = true,
                                    riskLevel = CommandRiskLevel.SAFE,
                                    autoExecuted = true,
                                    rollbackHint = "Xóa/tắt luật '${rule.value}' trong Firewall & DLP",
                                    undoToken = ruleUndo,
                                    epoch = epoch
                                )
                            } else {
                                remainingRulesAfterAuto += rule
                            }
                        }
                        pendingRulesList.clear()
                        pendingRulesList.addAll(remainingRulesAfterAuto)

                        // Auto-execute safe/moderate [APP_CMD:...] directives
                        for (appCmd in autoAppCmds) {
                            if (epoch != repo.currentProfileEpoch()) break
                            val (okApp, msgApp, _) = executeAiAppCommandInternal(appCmd, epoch, autoExecuted = true)
                            if (okApp) {
                                succeededAppCmds += appCmd
                                val friendly = AiCommandOsEngine.toPlainVietnameseAppCommandLabel(appCmd)
                                autoFixedLog += "Đã tự động thực hiện: $friendly ($msgApp)"
                            } else {
                                pendingAppCmdsList.add(0, appCmd)
                            }
                        }

                        // Auto-backup router config once before FULL_AUTOPILOT mutations when enabled (preserves CancellationException!)
                        if (advSettings.autoBackupBeforeRouterWrite && primaryRouter != null && autoExecActions.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE }) {
                            val hostOnly = primaryRouter.urlOrHost.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
                            val bkCmd = if (primaryRouter.connectorType == RouterConnectorType.OPENWRT_SSH) "uci export" else "/export terse"
                            runSuspendCatching {
                                val bk = SshClientManager.executeCommand(hostOnly, if (primaryRouter.connectorType == RouterConnectorType.SSH_CLI || primaryRouter.connectorType == RouterConnectorType.OPENWRT_SSH) primaryRouter.port else 22, primaryRouter.username, primaryRouter.password, bkCmd)
                                bk.getOrNull()?.takeIf { it.isNotBlank() }?.let { content ->
                                    repo.addConfigBackup(hostOnly, primaryRouter.name, "Auto-Backup trước AI Autopilot", content, expectedEpoch = epoch)
                                }
                            }
                        }

                        // Pre-mutation DNS snapshot before MIKROTIK_DNS_HARDEN on MikroTik REST HTTPS
                        if (primaryRouter != null &&
                            primaryRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS &&
                            autoExecActions.any { it.target == RouterCommandTarget.MIKROTIK_DNS_HARDEN }
                        ) {
                            prevRouterDnsServers = MikroTikRestClient.fetchDnsServers(
                                baseUrl = primaryRouter.urlOrHost,
                                username = primaryRouter.username,
                                password = primaryRouter.password,
                                allowSelfSignedLan = primaryRouter.allowSelfSignedLan,
                                pinnedCertSha256 = primaryRouter.pinnedCertSha256
                            ).getOrNull()
                        }

                        for (act in autoExecActions) {
                            if (epoch != repo.currentProfileEpoch() || !isValidCurrentExecutionIdentity(act)) {
                                pendingActionsList.add(0, act)
                                continue
                            }
                            if (act.target == RouterCommandTarget.LOCAL_DPI_RULE || primaryRouter != null) {
                                val execRes = RouterAutomationEngine.executeAction(
                                    cmd = act,
                                    router = primaryRouter,
                                    onApplyLocalDpiRuleChecked = { type, v, desc ->
                                        repo.addFirewallRule(type, v, desc, expectedEpoch = epoch)
                                    }
                                )
                                execRes.fold(
                                    onSuccess = { out ->
                                        succeededActions += act
                                        val friendly = AiUserReportParser.toPlainVietnameseActionLabel(act)
                                        autoFixedLog += "Đã tự động thực hiện: $friendly"
                                        val effectiveRollback = if (act.target == RouterCommandTarget.MIKROTIK_DNS_HARDEN && prevRouterDnsServers != null) {
                                            "/ip dns set servers=${prevRouterDnsServers.ifBlank { "\"\"" }}"
                                        } else act.rollbackHint
                                        repo.addRouterExecutionLog(
                                            routerName = primaryRouter?.name ?: "Tường lửa máy",
                                            commandSummary = "[AI ${effectiveAuthority.labelVi}] $friendly",
                                            success = true,
                                            output = out,
                                            rollbackHint = effectiveRollback,
                                            expectedEpoch = epoch
                                        )
                                        if (act.target == RouterCommandTarget.LOCAL_DPI_RULE) {
                                            val createdId = repo.rules.value.firstOrNull {
                                                it.value.equals(act.payload.trim(), ignoreCase = true)
                                            }?.id.orEmpty()
                                            val ruleUndo = if (createdId.isNotBlank()) "APP_FIREWALL_RULE_ID:$createdId" else "APP_FIREWALL_RULE:${act.payload.trim()}"
                                            recordAiAudit(
                                                subsystem = AiCommandSubsystem.SECURITY_VPN,
                                                commandName = "APP_FIREWALL_RULE",
                                                targetLabel = "${act.action}:${act.payload}",
                                                summary = "Tự động áp dụng luật DPI ${act.payload}",
                                                success = true,
                                                riskLevel = CommandRiskLevel.SAFE,
                                                autoExecuted = true,
                                                rollbackHint = act.rollbackHint,
                                                undoToken = ruleUndo,
                                                epoch = epoch
                                            )
                                        }
                                    },
                                    onFailure = { err ->
                                        val friendly = AiUserReportParser.toPlainVietnameseActionLabel(act)
                                        repo.addRouterExecutionLog(
                                            routerName = primaryRouter?.name ?: "Tường lửa máy",
                                            commandSummary = "[AI ${effectiveAuthority.labelVi}] $friendly",
                                            success = false,
                                            output = err.message ?: "Lỗi thực thi tự động",
                                            rollbackHint = act.rollbackHint,
                                            expectedEpoch = epoch
                                        )
                                        pendingActionsList.add(0, act)
                                    }
                                )
                            } else {
                                pendingActionsList.add(0, act)
                            }
                        }
                    } else {
                        pendingActionsList.addAll(0, autoExecActions)
                        pendingAppCmdsList.addAll(0, autoAppCmds)
                    }

                    // Stage 3: Truthful Closed-Loop Post-Fix Verification + Automatic Rollback on Post-Check Failure
                    val verifiedAfterFix = mutableListOf<String>()
                    val ranAiModelMutation = executedToolsLog.any {
                        it.success && it.toolName in setOf("AI_MODEL_SELECT", "AI_MODEL_AUTO_FALLBACK", "AI_MODEL_CONFIGURE")
                    } || succeededAppCmds.any {
                        it.target in setOf(
                            AiAppCommandTarget.AI_MODEL_SELECT,
                            AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK,
                            AiAppCommandTarget.AI_MODEL_CONFIGURE
                        )
                    }
                    val ranAppStateMutation = executedToolsLog.any { it.success && (it.toolName.startsWith("APP_") || it.toolName == "BLOCK_FIREWALL") } ||
                        succeededAppCmds.isNotEmpty()
                    if ((autoFixedLog.isNotEmpty() || ranAiModelMutation || ranAppStateMutation) && epoch == repo.currentProfileEpoch()) {
                        _autopilotProgress.value = 0.96f
                        _fullSweepStatus.value = "Vòng 3/3 • AI đang kiểm chứng thực tế sau khi xử lý..."
                        val executedTargets = succeededActions.map { it.target }.toSet()
                        if (appliedSuggestedRules.isNotEmpty() ||
                            RouterCommandTarget.LOCAL_DPI_RULE in executedTargets ||
                            succeededAppCmds.any { it.target == AiAppCommandTarget.APP_FIREWALL_RULE } ||
                            executedToolsLog.any { it.success && it.toolName == "BLOCK_FIREWALL" }
                        ) {
                            val activeValues = repo.rules.value.filter { it.enabled }.map { it.value.lowercase() }.toSet()
                            val expectedRuleValues = buildSet {
                                appliedSuggestedRules.forEach { add(it.value.trim().lowercase()) }
                                succeededActions.filter { it.target == RouterCommandTarget.LOCAL_DPI_RULE }
                                    .forEach { add(it.payload.trim().lowercase()) }
                                succeededAppCmds.filter {
                                    it.target == AiAppCommandTarget.APP_FIREWALL_RULE &&
                                        !it.action.equals("TOGGLE", true) && !it.action.equals("DISABLE", true)
                                }.forEach {
                                    add(it.payload.trim().substringAfter("::", it.payload.trim()).trim().lowercase())
                                }
                                executedToolsLog.filter { it.success && it.toolName == "BLOCK_FIREWALL" }
                                    .forEach {
                                        val parts = it.target.trim().split(Regex("\\s+"))
                                        val ruleVal = if (parts.size >= 2) parts[1] else it.target.trim()
                                        if (ruleVal.isNotBlank()) add(ruleVal.lowercase())
                                    }
                            }.filter { it.isNotBlank() }
                            val missingRules = expectedRuleValues.filter { it !in activeValues }
                            if (missingRules.isNotEmpty()) {
                                var rolledBackCount = 0
                                for (missingVal in missingRules) {
                                    val ruleAudit = findFirewallRuleAuditForRollback(
                                        logs = repo.aiCommandAuditLogs.value,
                                        missingVal = missingVal,
                                        sinceMs = autopilotStartedAtMs
                                    )
                                    if (ruleAudit != null) {
                                        val (rbOk, _) = performRollbackByUndoToken(ruleAudit.undoToken)
                                        if (rbOk) {
                                            repo.markAiCommandAuditUndone(ruleAudit.id, expectedEpoch = epoch)
                                            rolledBackCount++
                                        }
                                        recordAiAudit(
                                            subsystem = AiCommandSubsystem.SECURITY_VPN,
                                            commandName = "AUTO_ROLLBACK_FIREWALL_RULE",
                                            targetLabel = missingVal,
                                            summary = "Kiểm chứng luật DPI '$missingVal' không hoạt động sau áp dụng — ${if (rbOk) "đã tự động hoàn tác" else "hoàn tác thất bại"}",
                                            success = rbOk,
                                            riskLevel = CommandRiskLevel.SAFE,
                                            autoExecuted = true,
                                            epoch = epoch
                                        )
                                    }
                                }
                                verifiedAfterFix += "✗ Phát hiện ${missingRules.size} luật DPI chưa kích hoạt đúng (${missingRules.joinToString()}) — đã tự động hoàn tác $rolledBackCount mục"
                            } else if (expectedRuleValues.isNotEmpty()) {
                                verifiedAfterFix += "Đã xác nhận ${expectedRuleValues.size} luật chặn DPI đang hoạt động trong bộ lọc tường lửa (tổng ${activeValues.size} luật bật)"
                            }
                        }
                        if (RouterCommandTarget.MIKROTIK_DNS_HARDEN in executedTargets) {
                            val (reDnsOk, reDnsNote) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                            if (!reDnsOk && prevRouterDnsServers != null && primaryRouter != null && primaryRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS) {
                                val rbRes = MikroTikRestClient.configureSecureDns(
                                    baseUrl = primaryRouter.urlOrHost,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password,
                                    serversCsv = prevRouterDnsServers,
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan,
                                    allowRemoteRequests = null,
                                    pinnedCertSha256 = primaryRouter.pinnedCertSha256
                                )
                                val rbOk = rbRes.isSuccess
                                val rbSummary = if (rbOk) {
                                    "✗ Kiểm chứng DNS sau tối ưu thất bại ($reDnsNote) — Đã tự động hoàn tác DNS Router về '${prevRouterDnsServers.ifBlank { "ISP mặc định" }}'"
                                } else {
                                    "✗ Kiểm chứng DNS thất bại ($reDnsNote) — Tự động hoàn tác DNS thất bại: ${rbRes.exceptionOrNull()?.message}"
                                }
                                recordAiAudit(
                                    subsystem = AiCommandSubsystem.MODEM_ROUTER,
                                    commandName = "AUTO_ROLLBACK_ROUTER_DNS",
                                    targetLabel = prevRouterDnsServers.ifBlank { "default" },
                                    summary = rbSummary,
                                    success = rbOk,
                                    riskLevel = CommandRiskLevel.MODERATE,
                                    autoExecuted = true,
                                    epoch = epoch
                                )
                                repo.addRouterExecutionLog(
                                    routerName = primaryRouter.name,
                                    commandSummary = "[AUTO-ROLLBACK] Khôi phục DNS Router",
                                    success = rbOk,
                                    output = rbSummary,
                                    expectedEpoch = epoch
                                )
                                verifiedAfterFix += rbSummary
                            } else {
                                verifiedAfterFix += if (reDnsOk) {
                                    "Kiểm chứng lại DNS sau tối ưu: Thông suốt ($reDnsNote)"
                                } else {
                                    "✗ Kiểm chứng lại DNS sau tối ưu thất bại: $reDnsNote"
                                }
                            }
                        }
                        val touchedRouterPorts = executedTargets.any {
                            it == RouterCommandTarget.MIKROTIK_DISABLE_SERVICE ||
                                it == RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT ||
                                it == RouterCommandTarget.MIKROTIK_BLOCK_IP
                        }
                        val reprobedGateway = if (touchedRouterPorts && snap.gatewayIp.isNotBlank() && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        } else null
                        val mutatedViaMikroTikRest = primaryRouter != null &&
                            primaryRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS &&
                            succeededActions.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE }
                        var postMikroTikSnap: MikroTikRestSnapshot? = null
                        val mkRouter = primaryRouter?.takeIf { mutatedViaMikroTikRest }
                        if (mkRouter != null) {
                            runSuspendCatching {
                                val postMk = MikroTikRestClient.fetchRouterSnapshot(
                                    baseUrl = mkRouter.urlOrHost,
                                    username = mkRouter.username,
                                    password = mkRouter.password,
                                    allowSelfSignedLan = mkRouter.allowSelfSignedLan,
                                    pinnedCertSha256 = mkRouter.pinnedCertSha256
                                )
                                postMikroTikSnap = postMk
                                if (postMk.error == null && epoch == repo.currentProfileEpoch()) {
                                    _mikrotikRestState.value = postMk
                                    repo.updateMikroTikRestSnapshot(postMk, expectedEpoch = epoch)
                                }
                            }
                        }
                        if (touchedRouterPorts || mutatedViaMikroTikRest) {
                            verifiedAfterFix += evaluateRouterPostFixVerification(
                                succeededActions = succeededActions,
                                reprobedGateway = reprobedGateway,
                                postMikroTikSnap = postMikroTikSnap,
                                routerMutatedViaMikroTikRest = mutatedViaMikroTikRest
                            )
                        }
                        if (ranAiModelMutation && repo.aiConfig.value.isConfigured) {
                            val postAiCfg = repo.aiConfig.value
                            val modelTest = AiNetworkAnalyzer.testProviderConnection(postAiCfg)
                            if (modelTest.success) {
                                verifiedAfterFix += "Kiểm chứng lại Model AI (${postAiCfg.selectedModel}): Sẵn sàng (${modelTest.latencyMs}ms)"
                            } else {
                                // Roll back ALL AI_MODEL mutations since autopilotStartedAtMs in reverse order (audit list is newest-first)
                                val modelAudits = repo.aiCommandAuditLogs.value.filter {
                                    it.timestampMs >= autopilotStartedAtMs &&
                                        !it.undone &&
                                        it.subsystem == AiCommandSubsystem.AI_MODEL &&
                                        it.undoToken.isNotBlank()
                                }
                                if (modelAudits.isNotEmpty()) {
                                    var rolledBackCount = 0
                                    var lastRbMsg = ""
                                    for (modelAudit in modelAudits) {
                                        val (rbOk, rbMsg) = performRollbackByUndoToken(modelAudit.undoToken)
                                        lastRbMsg = rbMsg
                                        if (rbOk) {
                                            repo.markAiCommandAuditUndone(modelAudit.id, expectedEpoch = epoch)
                                            rolledBackCount++
                                        }
                                    }
                                    val rbSummary = "✗ Kiểm chứng Model AI (${postAiCfg.selectedModel}) thất bại (${modelTest.error}) — Tự động hoàn tác $rolledBackCount/${modelAudits.size} bước: $lastRbMsg"
                                    recordAiAudit(
                                        subsystem = AiCommandSubsystem.AI_MODEL,
                                        commandName = "AUTO_ROLLBACK_AI_MODEL",
                                        targetLabel = postAiCfg.selectedModel,
                                        summary = rbSummary,
                                        success = rolledBackCount > 0,
                                        riskLevel = CommandRiskLevel.SAFE,
                                        autoExecuted = true,
                                        epoch = epoch
                                    )
                                    verifiedAfterFix += rbSummary
                                } else {
                                    verifiedAfterFix += "✗ Kiểm chứng Model AI (${postAiCfg.selectedModel}) thất bại: ${modelTest.error ?: "Cần kiểm tra lại"}"
                                }
                            }
                        }
                        if (ranAppStateMutation) {
                            val failedAppCmds = succeededAppCmds.filter { cmd ->
                                (cmd.target.subsystem == AiCommandSubsystem.APP_CONTROL ||
                                    cmd.target in setOf(
                                        AiAppCommandTarget.APP_VPN_CONTROL,
                                        AiAppCommandTarget.APP_DLP_THRESHOLD,
                                        AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH
                                    )) && !verifyAppControlPostState(cmd)
                            }
                            for (failedCmd in failedAppCmds) {
                                val appAudit = repo.aiCommandAuditLogs.value.firstOrNull {
                                    it.timestampMs >= autopilotStartedAtMs &&
                                        !it.undone &&
                                        it.commandName == failedCmd.target.name &&
                                        it.undoToken.isNotBlank()
                                }
                                if (appAudit != null) {
                                    val (rbOk, rbMsg) = performRollbackByUndoToken(appAudit.undoToken)
                                    if (rbOk) repo.markAiCommandAuditUndone(appAudit.id, expectedEpoch = epoch)
                                    val rbSummary = "✗ Kiểm chứng ${failedCmd.target.name} không đạt — Tự động hoàn tác: $rbMsg"
                                    recordAiAudit(
                                        subsystem = failedCmd.target.subsystem,
                                        commandName = "AUTO_ROLLBACK_APP_CONTROL",
                                        targetLabel = failedCmd.target.name,
                                        summary = rbSummary,
                                        success = rbOk,
                                        riskLevel = CommandRiskLevel.SAFE,
                                        autoExecuted = true,
                                        epoch = epoch
                                    )
                                    verifiedAfterFix += rbSummary
                                } else {
                                    verifiedAfterFix += "✗ Kiểm chứng trạng thái ${failedCmd.target.name} chưa đạt sau khi thực thi"
                                }
                            }
                            verifiedAfterFix += "Kiểm chứng trạng thái App: mode=${repo.appMode.value.name}, VPN=${repo.vpnRunning.value}, Watchdog=${repo.watchdogRunning.value}, Collector=${repo.collectorRunning.value}, AI-Observer=${repo.aiAutoObserver.value.enabled}, Profile=${repo.activeProfile()?.name ?: "-"}"
                        }
                    }

                    if (epoch != repo.currentProfileEpoch()) return@launch

                    val postCorr = withContext(Dispatchers.Default) {
                        repo.recomputeCorrelation(expectedEpoch = epoch)
                    }
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    val overallScore = minOf(repo.computeSecurityScore(), postCorr.healthScore).coerceIn(0, 100)
                    val fallbackStatus = when {
                        postCorr.findings.any { it.severity == AlertSeverity.CRITICAL } || overallScore < 55 -> SimpleHealthStatus.NGUY_HIEM
                        postCorr.findings.isNotEmpty() || overallScore < 85 -> SimpleHealthStatus.CAN_CHU_Y
                        else -> SimpleHealthStatus.AN_TOAN
                    }

                    val activeCfgNow = repo.aiConfig.value
                    val modelStatusStr = buildString {
                        append(activeCfgNow.selectedModel.ifBlank { aiRes.modelUsed })
                        if (activeCfgNow.lastTestStatus.isNotBlank()) append(" • ${activeCfgNow.lastTestStatus}")
                    }
                    val finalReport = AiUserReportParser.parseFinalUserReport(
                        aiText = aiRes.content,
                        userRequest = cleanRequest,
                        modelUsed = aiRes.modelUsed,
                        autoFixedItems = autoFixedLog,
                        pendingActions = pendingActionsList,
                        pendingRules = pendingRulesList,
                        devicesChecked = repo.devices.value.size,
                        wifiApsChecked = repo.wifiScan.value.accessPoints.size,
                        fallbackStatus = fallbackStatus,
                        deepDossier = aiRes.deepDossier,
                        forensics = forensicsReport,
                        verifiedAfterFixItems = verifiedAfterFix,
                        overallScore = overallScore,
                        aiToolHistory = aiRes.toolHistory,
                        pendingAppCommands = pendingAppCmdsList.distinctBy { it.id },
                        modelUsedStatus = modelStatusStr
                    )
                    repo.updateFinalUserReport(finalReport, expectedEpoch = epoch)

                    // Sync also to Executive Verdict & IT AI history
                    val mappedSev = when (finalReport.status) {
                        SimpleHealthStatus.NGUY_HIEM -> AlertSeverity.CRITICAL
                        SimpleHealthStatus.CAN_CHU_Y -> AlertSeverity.WARNING
                        SimpleHealthStatus.AN_TOAN -> AlertSeverity.INFO
                    }
                    repo.updateAiExecutiveVerdict(
                        AiExecutiveVerdict(
                            generatedAtMs = finalReport.generatedAtMs,
                            severity = mappedSev,
                            headline = finalReport.headline,
                            summary = finalReport.plainSummary,
                            immediateAction = finalReport.foundIssues.firstOrNull()?.howToFix
                                ?: finalReport.bestAdvice.firstOrNull()
                                ?: "Mạng ổn định, không cần thao tác thêm.",
                            modelUsed = aiRes.modelUsed,
                            suggestedRules = pendingRulesList,
                            suggestedRouterActions = pendingActionsList,
                            suggestedAppCommands = pendingAppCmdsList.distinctBy { it.id }
                        ),
                        expectedEpoch = epoch
                    )
                    repo.appendAiMessage(role = "user", content = cleanRequest, modeLabel = "Trợ lý AI", expectedEpoch = epoch)
                    repo.appendAiMessage(
                        role = "assistant",
                        content = "**${finalReport.headline}**\n\n${finalReport.plainSummary}\n\n${finalReport.technicalReport}",
                        modeLabel = "AI Tự xử lý • ${aiRes.latencyMs}ms",
                        modelUsed = aiRes.modelUsed,
                        suggestedRules = pendingRulesList,
                        suggestedRouterActions = pendingActionsList,
                        suggestedAppCommands = pendingAppCmdsList.distinctBy { it.id },
                        expectedEpoch = epoch
                    )

                    if (finalReport.status == SimpleHealthStatus.NGUY_HIEM) {
                        BackgroundWatchdogService.postAlertNotification(
                            getApplication(),
                            "Cảnh báo Mạng: ${finalReport.headline}",
                            finalReport.foundIssues.firstOrNull()?.howToFix ?: finalReport.plainSummary,
                            notifId = BackgroundWatchdogService.NOTIF_AUTOPILOT_ALERT,
                            expectedEpoch = epoch
                        )
                    }
                    _autopilotProgress.value = 1f
                    _fullSweepStatus.value = "Hoàn tất! Đã kiểm tra xong toàn bộ mạng."
                    postToast(finalReport.headline)
                } else {
                    val fallback = stampUserReportIdentity(
                        AiUserReportParser.buildLocalFallbackUserReport(
                            userRequest = cleanRequest,
                            localNet = repo.localNetwork.value,
                            wan = repo.wanTelemetry.value,
                            devices = repo.devices.value,
                            wifiScan = repo.wifiScan.value,
                            correlation = corr,
                            forensics = forensicsReport,
                            meshReport = meshReport,
                            deepAudit = deepAuditReport,
                            aiConfigured = true,
                            aiErrorNote = aiRes.error.orEmpty(),
                            alerts = repo.alerts.value,
                            activePacks = repo.activeShieldPacks.value
                        ).copy(
                            plainSummary = "Đã hoàn tất điều tra sâu trên máy, nhưng không gọi được máy chủ AI (${aiRes.error}). Dưới đây là kết quả đo đạc trực tiếp:"
                        ),
                        epoch = epoch
                    )
                    repo.updateFinalUserReport(fallback, expectedEpoch = epoch)
                    _fullSweepStatus.value = "Không gọi được AI (${aiRes.error}) — đã hiển thị kết quả quét trực tiếp"
                    postToast("AI tạm lỗi: ${aiRes.error}")
                }
            } finally {
                if (fullSweepJob === currentCoroutineContext()[Job]) {
                    _isScanningLan.value = false
                    _aiBusy.value = false
                    _fullSweepBusy.value = false
                }
            }
        }
        fullSweepJob?.cancel()
        fullSweepJob = newJob
        newJob.start()
    }

    fun runFull360SweepAndAiObserve(triggerAi: Boolean = true) {
        if (_fullSweepBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            _fullSweepBusy.value = true
            try {
                // 1. Local network snapshot
                _fullSweepStatus.value = "1/5 • Đọc trạng thái LAN, Gateway, DNS & Wi-Fi..."
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val switched = runLocalProfileMutation {
                    val didSwitch = repo.updateLocalNetwork(snap)
                    if (didSwitch) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                    didSwitch
                }
                var epoch = repo.currentProfileEpoch()
                initDefaultSlaTargets(snap, forceReplaceDefaults = switched, expectedEpoch = epoch)

                // 2. Active LAN subnet discovery (skip on Cellular 4G/5G)
                if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                    _isScanningLan.value = true
                    _fullSweepStatus.value = "2/5 • Quét toàn bộ thiết bị trên subnet ${snap.subnetCidr}..."
                    val found = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, msg ->
                        _scanProgress.value = pct
                        _scanStatus.value = msg
                        _fullSweepStatus.value = "2/5 • $msg"
                    }
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    repo.upsertDevices(found, markMissingOffline = true, expectedEpoch = epoch)
                    _isScanningLan.value = false
                }

                // 3. Wi-Fi RF Spectrum scan
                _fullSweepStatus.value = "3/5 • Quét phổ Wi-Fi RF, chồng kênh & Evil Twin..."
                val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), snap.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateWifiScan(wifi, expectedEpoch = epoch)

                // 4. WAN + Gateway hardware signature + DNS integrity + primary Router DHCP lease fusion (M2)
                _fullSweepStatus.value = "4/5 • Kiểm tra WAN, phần cứng Gateway, DNS Hijack & đồng bộ Router..."
                val (updatedWan, gwSig) = coroutineScope {
                    val wanJob = async { WanMonitorEngine.fetchPublicWanInfo(WanTelemetry()) }
                    val gwJob = async {
                        if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        } else null
                    }
                    wanJob.await() to gwJob.await()
                }
                val wanSwitched = runLocalProfileMutation {
                    val didSwitch = repo.reconcileActiveProfileWithHardwareAndWan(gwSig, updatedWan, snap, expectedEpoch = epoch)
                    if (didSwitch) {
                        handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                    }
                    didSwitch
                }
                if (wanSwitched) {
                    epoch = repo.currentProfileEpoch()
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch)
                    if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                        val refound = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, msg ->
                            _scanProgress.value = pct
                            _scanStatus.value = msg
                        }
                        if (epoch != repo.currentProfileEpoch()) return@launch
                        repo.upsertDevices(refound, markMissingOffline = true, expectedEpoch = epoch)
                    }
                    // M2: Re-run Wi-Fi scan on the newly reconciled profile
                    val refreshedWifi = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), snap.wifiBssid)
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    repo.updateWifiScan(refreshedWifi, expectedEpoch = epoch)
                }
                val (dnsOk, dnsNote) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                    it.copy(dnsIntegrityOk = dnsOk, dnsIntegrityNote = dnsNote)
                }
                if (!dnsOk && epoch == repo.currentProfileEpoch()) {
                    repo.addAlert(
                        severity = AlertSeverity.HIGH,
                        category = AlertCategory.DNS_TUNNEL,
                        title = "Cảnh báo bất thường DNS / DNS Hijack",
                        detail = dnsNote,
                        expectedEpoch = epoch
                    )
                }

                // Auto-pull ONLY the saved router profile matching CURRENT connected LAN subnet/gateway
                val primaryRouter = repo.findMatchingRouterForCurrentNetwork()
                if (primaryRouter != null) {
                    try {
                        when (primaryRouter.connectorType) {
                            RouterConnectorType.MIKROTIK_REST_HTTPS -> {
                                val mk = MikroTikRestClient.fetchRouterSnapshot(
                                    baseUrl = primaryRouter.urlOrHost,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password,
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan,
                                    pinnedCertSha256 = primaryRouter.pinnedCertSha256
                                )
                                if (epoch == repo.currentProfileEpoch()) {
                                    _mikrotikRestState.value = mk
                                    if (mk.error == null) {
                                        repo.updateMikroTikRestSnapshot(mk, expectedEpoch = epoch)
                                        repo.fuseRouterLeases(mk.dhcpLeaseEntries, expectedEpoch = epoch)
                                    }
                                }
                            }
                            RouterConnectorType.UNIFI_REST_HTTPS -> {
                                val (uSnap, leases) = EnterpriseConnectors.fetchUniFiSnapshot(
                                    baseUrl = primaryRouter.urlOrHost,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password,
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan,
                                    pinnedCertSha256 = primaryRouter.pinnedCertSha256
                                )
                                if (epoch == repo.currentProfileEpoch()) {
                                    _enterpriseConnectorState.value = uSnap
                                    if (uSnap.error == null) {
                                        repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                                        repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                                    }
                                }
                            }
                            RouterConnectorType.OPENWRT_SSH -> {
                                val (owSnap, leases) = EnterpriseConnectors.fetchOpenWrtSnapshot(
                                    host = primaryRouter.urlOrHost,
                                    port = primaryRouter.port,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password
                                )
                                if (epoch == repo.currentProfileEpoch()) {
                                    _enterpriseConnectorState.value = owSnap
                                    if (owSnap.error == null) {
                                        repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                                        repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                                    }
                                }
                            }
                            else -> Unit
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Exception) {
                    }
                }

                // 4.5 Deep Under-the-Surface 10-Sensor Forensics (5-burst latency, Bufferbloat, Path-MTU, IPv6 Leak, Double NAT/CGNAT, DNS speed/hijack, Gateway & target vuln audit)
                val (sweepForensics, sweepAudited) = DeepNetworkForensicsEngine.runDeepForensics(
                    localNet = snap,
                    wan = repo.wanTelemetry.value,
                    wifiScan = repo.wifiScan.value,
                    devices = repo.devices.value,
                    existingGatewaySig = gwSig,
                    vpnRunning = repo.vpnRunning.value
                ) { st -> _fullSweepStatus.value = "4/5 • $st" }
                if (epoch != repo.currentProfileEpoch()) return@launch
                if (sweepAudited.isNotEmpty()) {
                    repo.upsertDevices(sweepAudited, markMissingOffline = false, expectedEpoch = epoch)
                }
                repo.updateForensicsReport(sweepForensics, expectedEpoch = epoch)

                // 4.8 Defensive posture report from latest profile state (never autonomous exploit probing)
                val sweepDeepAudit = repo.lastDeepAuditReport.value

                // 5. Cross-layer correlation + Autonomous AI Guardian Verdict
                val corr = withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = epoch) }
                val aiCfg = repo.aiConfig.value
                if (triggerAi && aiCfg.isConfigured) {
                    _aiBusy.value = true
                    _fullSweepStatus.value = "5/5 • AI Guardian đang tổng hợp toàn bộ 10 tầng cảm biến & hồ sơ lỗ hổng..."
                    val redacted = withContext(Dispatchers.Default) {
                        val riskyPkts = repo.packets.value.filter {
                            it.action != PacketAction.ALLOWED ||
                                it.risk.weight >= RiskLevel.MEDIUM.weight ||
                                it.protocol == PacketProtocol.SYSLOG
                        }
                        AiNetworkAnalyzer.buildRedactedSnapshot(
                            siteName = repo.activeSite()?.name.orEmpty(),
                            localNet = repo.localNetwork.value,
                            wan = repo.wanTelemetry.value,
                            wifiScan = repo.wifiScan.value,
                            roamingHistory = repo.roamingHistory.value,
                            correlation = corr,
                            devices = repo.devices.value,
                            alerts = repo.alerts.value,
                            dlpStats = repo.dlpStats.value,
                            recentRiskyPackets = riskyPkts,
                            pingTargets = repo.pingTargets.value,
                            mikrotikRest = _mikrotikRestState.value,
                            mikrotikBinary = _mikrotikState.value,
                            enterpriseConnector = _enterpriseConnectorState.value,
                            savedRouters = repo.routers.value,
                            activeProfileId = repo.activeProfileId.value,
                            activeProfileName = repo.activeProfile()?.name.orEmpty(),
                            forensics = sweepForensics,
                            meshReport = repo.lastMeshReport.value,
                            deepAudit = sweepDeepAudit
                        )
                    }
                    val prompt = AiAutoSentinelEngine.buildAutonomousObserverPrompt("Quét toàn mạng 360° theo lệnh quản trị viên IT")
                    val aiRes = AiNetworkAnalyzer.analyzeSnapshot(
                        config = aiCfg,
                        mode = AiAnalysisMode.DEEP_ROOT_CAUSE_FIX,
                        snapshotText = redacted,
                        history = emptyList(),
                        customQuestion = prompt,
                        advanced = repo.aiAdvancedSettings.value,
                        onModelSwitched = { oldM, newM, reason ->
                            handleAiModelAutoSwitched(oldM, newM, reason, epoch)
                        },
                        appStateSummary = buildRedactedAppStateSummary()
                    )
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    if (aiRes.success) {
                        val fallbackSev = when {
                            corr.findings.any { it.severity == AlertSeverity.CRITICAL } -> AlertSeverity.CRITICAL
                            corr.findings.any { it.severity == AlertSeverity.HIGH } -> AlertSeverity.HIGH
                            corr.findings.isNotEmpty() -> AlertSeverity.WARNING
                            else -> AlertSeverity.INFO
                        }
                        val rawVerdict = AiAutoSentinelEngine.parseExecutiveVerdict(
                            aiText = aiRes.content,
                            modelUsed = aiRes.modelUsed,
                            fallbackSeverity = fallbackSev
                        )
                        val primaryRouterId = primaryRouter?.id.orEmpty()
                        val verdict = rawVerdict.copy(
                            suggestedRouterActions = rawVerdict.suggestedRouterActions
                                .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                                .map { stampRouterActionIdentity(it, epoch) },
                            suggestedAppCommands = rawVerdict.suggestedAppCommands
                                .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                                .map { cmd ->
                                    stampCommandIdentity(cmd, epoch, if (cmd.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else "")
                                }
                        )
                        val fp = AiAutoSentinelEngine.computePostureFingerprint(
                            localNet = repo.localNetwork.value,
                            devices = repo.devices.value,
                            alerts = repo.alerts.value,
                            correlation = corr,
                            dlpStats = repo.dlpStats.value,
                            wan = repo.wanTelemetry.value,
                            forensics = sweepForensics
                        )
                        repo.updateAiExecutiveVerdict(verdict, expectedEpoch = epoch)
                        repo.updateAiAutoObserver(
                            repo.aiAutoObserver.value.copy(
                                lastObservedFingerprint = fp,
                                lastRunEpochMs = System.currentTimeMillis()
                            )
                        )
                        repo.appendAiMessage(
                            role = "assistant",
                            content = "**[AI Guardian 360° • ${verdict.severity.labelVi}]** ${verdict.headline}\n\n${verdict.summary}\n\n**Ưu tiên #1:** ${verdict.immediateAction}",
                            modeLabel = "AI Quan sát 360° • ${aiRes.latencyMs}ms",
                            modelUsed = aiRes.modelUsed,
                            suggestedRules = verdict.suggestedRules,
                            suggestedRouterActions = verdict.suggestedRouterActions,
                            suggestedAppCommands = verdict.suggestedAppCommands,
                            expectedEpoch = epoch
                        )
                        if (verdict.severity == AlertSeverity.HIGH || verdict.severity == AlertSeverity.CRITICAL) {
                            repo.addAlert(
                                severity = verdict.severity,
                                category = AlertCategory.VULNERABILITY,
                                title = "AI Guardian [${verdict.severity.labelVi}]: ${verdict.headline}",
                                detail = verdict.immediateAction,
                                expectedEpoch = epoch
                            )
                            BackgroundWatchdogService.postAlertNotification(
                                getApplication(),
                                "AI Guardian [${verdict.severity.labelVi}]: ${verdict.headline}",
                                verdict.immediateAction,
                                notifId = BackgroundWatchdogService.NOTIF_AI_GUARDIAN,
                                expectedEpoch = epoch
                            )
                        }
                        _fullSweepStatus.value = "Hoàn tất 360° + AI Guardian (${aiRes.latencyMs}ms) • ${verdict.severity.labelVi}"
                        _aiStatusNote.value = "AI 360° xong (${aiRes.latencyMs}ms): ${verdict.headline}"
                        postToast("AI Guardian 360° xong: ${verdict.headline}")
                    } else {
                        _fullSweepStatus.value = "Quét 360° xong • Lỗi gọi AI: ${aiRes.error}"
                        _aiStatusNote.value = "Lỗi AI: ${aiRes.error}"
                        postToast("Quét mạng xong nhưng AI lỗi: ${aiRes.error}")
                    }
                    _aiBusy.value = false
                } else {
                    _fullSweepStatus.value = "Quét 360° hoàn tất (${repo.devices.value.count { it.isOnline }} máy • ${repo.wifiScan.value.accessPoints.size} AP)"
                    if (triggerAi && !aiCfg.isConfigured) {
                        postToast("Đã quét 360° xong! Nhập API Key trong Cài đặt -> Tùy chỉnh AI để AI tự động đánh giá.")
                    } else {
                        postToast("Hoàn tất quét toàn mạng 360°")
                    }
                }
            } finally {
                if (fullSweepJob === currentCoroutineContext()[Job]) {
                    _isScanningLan.value = false
                    _aiBusy.value = false
                    _fullSweepBusy.value = false
                }
            }
        }
        fullSweepJob?.cancel()
        fullSweepJob = newJob
        newJob.start()
    }

    fun analyzeSpecificAlertWithAi(alert: SecurityAlert) {
        val question = buildString {
            appendLine("Phân tích CHUYÊN SÂU riêng cảnh báo an ninh sau đây:")
            appendLine("- Mức độ: ${alert.severity.labelVi} (${alert.severity.name})")
            appendLine("- Phân loại: ${alert.category.labelVi}")
            appendLine("- Tiêu đề: ${alert.title}")
            appendLine("- Chi tiết: ${alert.detail}")
            if (alert.sourceIp.isNotBlank()) appendLine("- IP nguồn: ${alert.sourceIp}")
            if (alert.targetIp.isNotBlank()) appendLine("- IP đích: ${alert.targetIp}")
            appendLine()
            appendLine("Hãy trả lời gọn và sắc bén:")
            appendLine("1. Khả năng tấn công thật vs cảnh báo giả (False Positive) dựa trên toàn bộ Snapshot LAN/WAN.")
            appendLine("2. Nguyên nhân gốc và phạm vi ảnh hưởng tới thiết bị trong công ty.")
            appendLine("3. Các bước cô lập & kiểm tra an toàn ngay lập tức (kèm thẻ [RULE:...] nếu cần chặn IP/Domain/Port).")
        }
        runAiNetworkAnalysis(AiAnalysisMode.THREAT_HUNT, question)
    }

    fun diagnoseSpecificDeviceWithAi(device: NetworkDevice) {
        val question = buildString {
            appendLine("Phân tích CHUYÊN SÂU & HƯỚNG DẪN FIX CHUẨN NHẤT cho đúng thiết bị sau:")
            appendLine("- Tên hiển thị: ${device.displayName}")
            appendLine("- IP: ${device.ip} | MAC: ${device.mac.ifBlank { "chưa xác định từ Android" }}")
            appendLine("- Hãng: ${device.vendor} | Model: ${device.modelName.ifBlank { "chưa rõ" }} | OS/FW: ${device.osHint.ifBlank { "chưa rõ" }}")
            appendLine("- Nguồn nhận diện: ${device.fingerprintSource.ifBlank { "TCP/ARP" }} | Loại: ${device.category.labelVi} | Tin cậy: ${device.isTrusted}")
            appendLine("- Cổng mở & Banner: ${device.openPorts.joinToString("; ") { "${it.port}/${it.service} (${it.risk.labelVi}) ${it.banner}" }.ifBlank { "không có cổng mở" }}")
            if (device.detectedFaults.isNotEmpty()) {
                appendLine("- Lỗi đã phát hiện trực tiếp: ${device.detectedFaults.joinToString(" | ")}")
            }
            if (device.discoveredServices.isNotEmpty()) {
                appendLine("- Dịch vụ nhận diện được: ${device.discoveredServices.take(6).joinToString(" | ")}")
            }
            appendLine()
            appendLine("Hãy chỉ rõ: (1) Xác nhận chính xác vai trò & model thiết bị, (2) Phân tích kỹ từng lỗi/lỗ hổng thực tế, (3) Lời khuyên cấu hình tốt nhất, (4) Hướng dẫn Fix từng bước chuẩn theo đúng hãng thiết bị này, (5) Sinh thẻ [ROUTER_CMD:...] và [RULE:...] nếu cần cô lập hoặc vá ngay trên Router.")
        }
        runAiNetworkAnalysis(AiAnalysisMode.DEEP_ROOT_CAUSE_FIX, question)
    }

    fun executeAiRouterAction(action: AiRouterAction, routerId: String? = null) {
        if (_routerActionBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _routerActionBusy.value = true
            try {
                if (!isValidCurrentExecutionIdentity(action)) {
                    val msg = "Lệnh Router không hợp lệ, đã hết hạn hoặc thuộc Profile/phiên khác — từ chối thực thi"
                    repo.addRouterExecutionLog(
                        routerName = "Bảo vệ Profile/Phiên",
                        commandSummary = "${action.target.labelVi}: ${action.description}",
                        success = false,
                        output = msg,
                        rollbackHint = action.rollbackHint,
                        expectedEpoch = epoch
                    )
                    _aiStatusNote.value = msg
                    postToast(msg)
                    return@launchProfileJob
                }

                val routers = repo.routers.value
                val activeProfId = repo.activeProfileId.value
                val targetRouter = if (routerId != null) {
                    routers.firstOrNull { it.id == routerId }
                } else {
                    repo.findMatchingRouterForCurrentNetwork()
                }
                if (action.target != RouterCommandTarget.LOCAL_DPI_RULE && targetRouter == null) {
                    val profName = repo.activeProfile()?.name ?: "mạng hiện tại"
                    val msg = "Không có Router nào khớp với Profile '$profName' (đã chặn tự chạy nhầm lên Router mạng khác). Hãy thêm hoặc chọn đúng Router của mạng này!"
                    _aiStatusNote.value = msg
                    postToast(msg)
                    return@launchProfileJob
                }
                if (action.target != RouterCommandTarget.LOCAL_DPI_RULE && targetRouter != null &&
                    targetRouter.networkProfileId.isNotBlank() &&
                    targetRouter.networkProfileId != activeProfId
                ) {
                    val msg = "Router '${targetRouter.name}' thuộc Profile khác — từ chối thực thi chéo Profile!"
                    repo.addRouterExecutionLog(
                        routerName = targetRouter.name,
                        commandSummary = "${action.target.labelVi}: ${action.description}",
                        success = false,
                        output = msg,
                        rollbackHint = action.rollbackHint,
                        expectedEpoch = epoch
                    )
                    _aiStatusNote.value = msg
                    postToast(msg)
                    return@launchProfileJob
                }
                val routerLabel = if (action.target == RouterCommandTarget.LOCAL_DPI_RULE) {
                    "DPI Firewall cục bộ"
                } else {
                    targetRouter?.name ?: "Chưa chọn Router"
                }

                // Auto-backup config via SSH before router mutation when enabled (preserves CancellationException!)
                if (repo.aiAdvancedSettings.value.autoBackupBeforeRouterWrite &&
                    action.target != RouterCommandTarget.LOCAL_DPI_RULE && targetRouter != null
                ) {
                    val hostOnly = targetRouter.urlOrHost.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
                    val sshPort = if (targetRouter.connectorType == RouterConnectorType.SSH_CLI || targetRouter.connectorType == RouterConnectorType.OPENWRT_SSH) {
                        targetRouter.port
                    } else 22
                    val backupCmd = when (targetRouter.connectorType) {
                        RouterConnectorType.OPENWRT_SSH -> "uci export"
                        else -> "/export terse"
                    }
                    runSuspendCatching {
                        val bk = SshClientManager.executeCommand(hostOnly, sshPort, targetRouter.username, targetRouter.password, backupCmd)
                        bk.getOrNull()?.takeIf { it.isNotBlank() }?.let { content ->
                            repo.addConfigBackup(hostOnly, targetRouter.name, "Auto-Backup trước AI Action", content, expectedEpoch = epoch)
                        }
                    }
                }

                // Re-check epoch & identity after SSH auto-backup BEFORE mutating Router
                if (epoch != repo.currentProfileEpoch() || !isValidCurrentExecutionIdentity(action)) {
                    val abortMsg = "Profile mạng đã thay đổi trong lúc chuẩn bị — hủy thực thi lệnh Router"
                    _aiStatusNote.value = abortMsg
                    postToast(abortMsg)
                    return@launchProfileJob
                }

                val res = RouterAutomationEngine.executeAction(
                    cmd = action,
                    router = targetRouter,
                    onApplyLocalDpiRuleChecked = { type, value, desc ->
                        repo.addFirewallRule(type, value, desc, expectedEpoch = epoch)
                    }
                )
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                res.fold(
                    onSuccess = { msg ->
                        repo.addRouterExecutionLog(
                            routerName = routerLabel,
                            commandSummary = "${action.target.labelVi}: ${action.description}",
                            success = true,
                            output = msg,
                            rollbackHint = action.rollbackHint,
                            expectedEpoch = epoch
                        )
                        _aiStatusNote.value = "Thực thi Router thành công: $msg"
                        postToast("Thành công ($routerLabel): $msg")
                        // Refresh MikroTik REST state to reflect applied changes immediately!
                        if (targetRouter != null && targetRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS && action.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                            fetchMikroTikRest(targetRouter)
                        }
                    },
                    onFailure = { err ->
                        val errMsg = err.message ?: "Lỗi thực thi lệnh Router"
                        repo.addRouterExecutionLog(
                            routerName = routerLabel,
                            commandSummary = "${action.target.labelVi}: ${action.description}",
                            success = false,
                            output = errMsg,
                            rollbackHint = action.rollbackHint,
                            expectedEpoch = epoch
                        )
                        _aiStatusNote.value = "Lỗi thực thi Router: $errMsg"
                        postToast("Lỗi thực thi ($routerLabel): $errMsg")
                    }
                )
            } finally {
                if (routerActionJob === currentCoroutineContext()[Job]) {
                    _routerActionBusy.value = false
                }
            }
        }
        routerActionJob?.cancel()
        routerActionJob = newJob
        newJob.start()
    }

    fun wipeAllEncryptedCredentials() {
        repo.wipeAllVaultCredentials()
        _aiStatusNote.value = "Đã xóa sạch toàn bộ API Key & mật khẩu Router trong Android Keystore Vault."
        postToast("Đã xóa sạch toàn bộ credential mã hóa!")
    }

    fun consumeToast() {
        _toastMessage.value = null
    }

    fun postToast(msg: String) {
        _toastMessage.value = msg
        _toastChannel.trySend(msg)
    }

    fun refreshNetworkAndWan(autoScanIfSwitched: Boolean = false) {
        val next = viewModelScope.launch {
            val myJob = currentCoroutineContext()[Job]
            val snap = withContext(Dispatchers.IO) {
                LocalNetworkInfoProvider.readSnapshot(getApplication())
            }
            repo.awaitHydrated()
            val switched = runLocalProfileMutation {
                val didSwitch = repo.updateLocalNetwork(snap)
                if (didSwitch) {
                    handleProfileTransition(snap, callerJob = myJob)
                }
                didSwitch
            }
            if (switched) {
                val profName = repo.activeProfile()?.name ?: NetworkContextManager.describeNetworkLabel(snap)
                postToast("Đã chuyển Profile mạng: $profName — tách riêng dữ liệu mạng cũ")
                scanWifiSpectrum()
            } else {
                if (snap.gatewayIp.isNotBlank() && !snap.transportType.equals("CELLULAR", ignoreCase = true) && _browserUrl.value == "http://192.168.1.1") {
                    _browserUrl.value = "http://${snap.gatewayIp}"
                }
                if (repo.wifiScan.value.accessPoints.isEmpty()) {
                    scanWifiSpectrum()
                }
            }
            var epoch = repo.currentProfileEpoch()
            initDefaultSlaTargets(snap, forceReplaceDefaults = switched, expectedEpoch = epoch)

            if (snap.isConnected) {
                val (updatedWan, gwSig) = coroutineScope {
                    val wanJob = async { WanMonitorEngine.fetchPublicWanInfo(WanTelemetry()) }
                    val gwJob = async {
                        if (!snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        } else null
                    }
                    wanJob.await() to gwJob.await()
                }
                val hwWanSwitched = runLocalProfileMutation {
                    val didSwitch = repo.reconcileActiveProfileWithHardwareAndWan(gwSig, updatedWan, snap, expectedEpoch = epoch)
                    if (didSwitch) {
                        handleProfileTransition(snap, callerJob = myJob)
                    }
                    didSwitch
                }
                if (hwWanSwitched) {
                    epoch = repo.currentProfileEpoch()
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = epoch)
                    val profName = repo.activeProfile()?.name ?: NetworkContextManager.describeNetworkLabel(snap)
                    val hwTag = gwSig?.friendlyRouterLabel?.takeIf { it.isNotBlank() } ?: updatedWan.isp
                    postToast("Tự nhận diện mạng khác ($hwTag) → Profile: $profName")
                    scanWifiSpectrum()
                }
                val (ok, note) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                    it.copy(dnsIntegrityOk = ok, dnsIntegrityNote = note)
                }
                if (!ok && epoch == repo.currentProfileEpoch()) {
                    repo.addAlert(
                        severity = AlertSeverity.HIGH,
                        category = AlertCategory.DNS_TUNNEL,
                        title = "Cảnh báo bất thường DNS / DNS Hijack",
                        detail = note,
                        expectedEpoch = epoch
                    )
                }
                if ((switched || hwWanSwitched) && autoScanIfSwitched && !snap.transportType.equals("CELLULAR", ignoreCase = true) && !_isScanningLan.value && !_fullSweepBusy.value) {
                    startLanDiscovery()
                }
            }
        }
        refreshNetworkJobRef.getAndSet(next)?.cancel()
    }

    private fun initDefaultSlaTargets(
        snap: LocalNetworkSnapshot,
        forceReplaceDefaults: Boolean = false,
        expectedEpoch: Long = repo.currentProfileEpoch()
    ) {
        if (expectedEpoch != repo.currentProfileEpoch()) return
        val current = repo.pingTargets.value
        if (current.any { it.label in DEFAULT_SLA_LABELS } && !forceReplaceDefaults) return
        val profileCustom = repo.activeProfile()?.customSlaTargets.orEmpty().take(MAX_CUSTOM_SLA_TARGETS)

        val targets = mutableListOf<PingTargetStats>()
        if (snap.gatewayIp.isNotBlank() && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
            targets += PingTargetStats("LAN Gateway", snap.gatewayIp)
        }
        snap.dnsServers.firstOrNull()?.trim()?.let { dns ->
            if (dns.isNotBlank() && dns !in setOf(snap.gatewayIp, "1.1.1.1", "8.8.8.8")) {
                targets += PingTargetStats("Company/ISP DNS", dns)
            }
        }
        targets += PingTargetStats("Cloudflare WAN", "1.1.1.1")
        targets += PingTargetStats("Google WAN", "8.8.8.8")
        targets += profileCustom
        repo.updatePingTargets(targets.distinctBy { it.host.lowercase() }, expectedEpoch = expectedEpoch)
    }

    fun addCustomSlaTarget(label: String, host: String) {
        val cleanHost = host.trim()
        if (cleanHost.isBlank() || cleanHost.startsWith("-") || cleanHost.any { it.isWhitespace() || it in ";|&`$" }) {
            postToast("Địa chỉ IP hoặc tên miền SLA không hợp lệ")
            return
        }
        val epoch = repo.currentProfileEpoch()
        val existing = repo.pingTargets.value
        if (existing.any { it.host.equals(cleanHost, ignoreCase = true) }) {
            postToast("Mục tiêu '$cleanHost' đã có trong danh sách SLA")
            return
        }
        val customCount = existing.count { it.label !in DEFAULT_SLA_LABELS }
        if (customCount >= MAX_CUSTOM_SLA_TARGETS) {
            postToast("Đã đạt giới hạn tối đa $MAX_CUSTOM_SLA_TARGETS mục tiêu SLA tùy chỉnh")
            return
        }
        repo.updatePingTargets(existing + PingTargetStats(label.ifBlank { cleanHost }, cleanHost), expectedEpoch = epoch)
        repo.savePersistedState()
        postToast("Đã thêm mục tiêu SLA: $cleanHost")
    }

    fun removeCustomSlaTarget(host: String) {
        val clean = host.trim()
        val epoch = repo.currentProfileEpoch()
        val updated = repo.pingTargets.value.filterNot { it.host.equals(clean, ignoreCase = true) }
        repo.updatePingTargets(updated, expectedEpoch = epoch)
        repo.savePersistedState()
        postToast("Đã gỡ mục tiêu SLA: $clean")
    }

    fun prepareForDeviceDetail(ip: String) {
        if (lastDetailDeviceIp == ip) return
        lastDetailDeviceIp = ip
        _mikrotikState.value = null
        _sshOutput.value = "Sẵn sàng kết nối SSHv2 tới $ip (MikroTik / Cisco / OpenWrt / Linux)..."
        _snmpResults.value = emptyList()
        _snmpStatus.value = ""
        _lastConfigDiff.value = ""
    }

    fun toggleSlaMonitor() {
        if (_slaMonitoring.value) {
            slaJob?.cancel()
            slaJob = null
            _slaMonitoring.value = false
            return
        }
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { _ ->
            _slaMonitoring.value = true
            try {
                while (isActive) {
                    val epoch = repo.currentProfileEpoch()
                    val list = repo.pingTargets.value
                    val measuredByHost = LinkedHashMap<String, PingTargetStats>()
                    for (target in list) {
                        val rtt = WanMonitorEngine.pingOnce(target.host, timeoutSec = 1)
                        val sent = target.sent + 1
                        val lost = if (rtt < 0) target.lost + 1 else target.lost
                        val hist = (target.historyMs + rtt).takeLast(24)
                        val valid = hist.filter { it >= 0 }
                        val min = valid.minOrNull() ?: -1L
                        val max = valid.maxOrNull() ?: -1L
                        val avg = if (valid.isEmpty()) -1.0 else valid.average()
                        val jitter = if (valid.size >= 2) {
                            valid.zipWithNext { a, b -> abs(a - b) }.average()
                        } else 0.0

                        if (lost >= 3 && sent >= 3 && rtt < 0 && epoch == repo.currentProfileEpoch()) {
                            repo.addAlert(
                                severity = AlertSeverity.HIGH,
                                category = AlertCategory.WAN_OUTAGE,
                                title = "Mất gói / Gián đoạn kết nối ${target.label}",
                                detail = "Host ${target.host} mất $lost/$sent gói tin!",
                                targetIp = target.host,
                                expectedEpoch = epoch
                            )
                        }
                        measuredByHost[target.host.lowercase()] = target.copy(
                            lastRttMs = rtt,
                            minRttMs = min,
                            avgRttMs = avg,
                            maxRttMs = max,
                            jitterMs = jitter,
                            sent = sent,
                            lost = lost,
                            historyMs = hist
                        )
                    }
                    if (epoch == repo.currentProfileEpoch()) {
                        // Merge by host onto latest repo list so newly added/removed custom targets are preserved
                        val latest = repo.pingTargets.value
                        val merged = latest.map { curr -> measuredByHost[curr.host.lowercase()] ?: curr }
                        repo.updatePingTargets(merged, expectedEpoch = epoch)
                    }
                    delay(2500L)
                }
            } finally {
                if (slaJob === currentCoroutineContext()[Job]) {
                    _slaMonitoring.value = false
                }
            }
        }
        slaJob?.cancel()
        slaJob = newJob
        newJob.start()
    }

    fun startLanDiscovery() {
        if (_isScanningLan.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            _isScanningLan.value = true
            _scanProgress.value = 0.02f
            try {
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val switched = runLocalProfileMutation {
                    val didSwitch = repo.updateLocalNetwork(snap)
                    if (didSwitch) {
                        handleProfileTransition(snap, cancelLanScan = false, cancelFullSweep = true, callerJob = myJob)
                    }
                    didSwitch
                }
                if (switched) {
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = repo.currentProfileEpoch())
                }
                val epoch = repo.currentProfileEpoch()
                if (!snap.isConnected || snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                    _scanStatus.value = if (snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                        "Đang dùng mạng di động 4G/5G — không có mạng nội bộ LAN để quét!"
                    } else {
                        "Chưa kết nối Wi-Fi hoặc Ethernet LAN!"
                    }
                    return@launch
                }
                val found = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, msg ->
                    if (epoch == repo.currentProfileEpoch()) {
                        _scanProgress.value = pct
                        _scanStatus.value = msg
                    }
                }
                repo.upsertDevices(found, markMissingOffline = true, expectedEpoch = epoch)
            } finally {
                if (lanScanJob === currentCoroutineContext()[Job]) {
                    _isScanningLan.value = false
                }
            }
        }
        lanScanJob?.cancel()
        lanScanJob = newJob
        newJob.start()
    }

    fun addManualDevice(ip: String, label: String, category: DeviceCategory) {
        val cleanIp = ip.trim()
        if (cleanIp.isBlank()) return
        val device = NetworkDevice(
            ip = cleanIp,
            customLabel = label.trim(),
            category = category,
            vendor = "Quản trị thủ công (LAN/WAN)",
            isOnline = true,
            isTrusted = true,
            webAdminPort = 80
        )
        repo.upsertDevices(listOf(device), markMissingOffline = false)
        postToast("Đã thêm thiết bị $cleanIp vào danh sách giám sát")
    }

    fun deepScanDevicePorts(ip: String, profile: PortVulnerabilityScanner.ScanProfile) {
        if (_isScanningPorts.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _isScanningPorts.value = true
            _portScanProgress.value = 0f
            try {
                val findings = PortVulnerabilityScanner.scanHost(
                    ip = ip,
                    ports = profile.ports,
                    timeoutMs = 380,
                    grabBanner = true
                ) { pct ->
                    if (epoch == repo.currentProfileEpoch()) {
                        _portScanProgress.value = pct
                    }
                }

                if (epoch == repo.currentProfileEpoch()) {
                    val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(findings)
                    val webPort = findings.firstOrNull { it.port in listOf(443, 80, 8080, 8443, 8000, 8006, 5000, 5001) }?.port
                    val rtsp = if (findings.any { it.port == 554 || it.port == 8554 }) "rtsp://$ip:554/stream1" else ""

                    repo.updateSingleDevice(ip, expectedEpoch = epoch) { dev ->
                        dev.copy(
                            isOnline = findings.isNotEmpty() || dev.isOnline,
                            openPorts = findings,
                            riskLevel = risk,
                            riskReasons = reasons,
                            webAdminPort = webPort ?: dev.webAdminPort,
                            rtspUrl = rtsp.ifBlank { dev.rtspUrl }
                        )
                    }
                    if (risk == RiskLevel.CRITICAL || risk == RiskLevel.HIGH) {
                        repo.addAlert(
                            severity = if (risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH,
                            category = AlertCategory.VULNERABILITY,
                            title = "Phát hiện cổng dịch vụ rủi ro trên $ip",
                            detail = reasons.take(3).joinToString(" • "),
                            targetIp = ip,
                            expectedEpoch = epoch
                        )
                    }
                    postToast("Hoàn tất quét cổng $ip: ${findings.size} cổng mở")
                }
            } finally {
                if (portScanJob === currentCoroutineContext()[Job]) {
                    _isScanningPorts.value = false
                }
            }
        }
        portScanJob?.cancel()
        portScanJob = newJob
        newJob.start()
    }

    // --- VPN DPI & Collector Services ---
    fun setVpnModeAndNotify(mode: VpnInspectionMode) {
        val prev = repo.vpnMode.value
        repo.setVpnMode(mode)
        if (prev != mode && repo.vpnRunning.value) {
            val ctx = getApplication<Application>()
            runCatching {
                val intent = Intent(ctx, NetSentinelVpnService::class.java).apply {
                    action = NetSentinelVpnService.ACTION_RESTART_MODE
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.startForegroundService(intent)
                } else {
                    ctx.startService(intent)
                }
            }
            postToast("Đã áp dụng chế độ VPN: ${mode.labelVi}")
        }
    }

    fun startVpnService() {
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, NetSentinelVpnService::class.java).apply {
            action = NetSentinelVpnService.ACTION_START
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ctx.startForegroundService(intent)
            } else {
                ctx.startService(intent)
            }
        }.onFailure { err ->
            postToast("Không thể bật DPI VPN Shield: ${err.message}")
        }
    }

    fun stopVpnService() {
        val ctx = getApplication<Application>()
        runCatching {
            val intent = Intent(ctx, NetSentinelVpnService::class.java).apply {
                action = NetSentinelVpnService.ACTION_STOP
            }
            ctx.startService(intent)
        }.onFailure {
            runCatching { ctx.stopService(Intent(ctx, NetSentinelVpnService::class.java)) }
            repo.setVpnRunning(false)
        }
    }

    fun togglePcapRecording() {
        if (!repo.vpnRunning.value) {
            postToast("Hãy bật DPI Firewall Shield trước để ghi gói tin .pcap!")
            return
        }
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, NetSentinelVpnService::class.java).apply {
            action = NetSentinelVpnService.ACTION_TOGGLE_PCAP
        }
        runCatching { ctx.startService(intent) }
            .onFailure { postToast("Không thể bật/tắt ghi PCAP: ${it.message}") }
    }

    fun toggleCollectorService() {
        val ctx = getApplication<Application>()
        val running = repo.collectorRunning.value
        runCatching {
            if (running) {
                ctx.stopService(Intent(ctx, TelemetryCollectorService::class.java))
                repo.setCollectorRunning(false, "Syslog UDP:${TelemetryCollectorService.SYSLOG_PORT} • NetFlow UDP:${TelemetryCollectorService.NETFLOW_PORT} (Tắt)")
            } else {
                val intent = Intent(ctx, TelemetryCollectorService::class.java).apply {
                    action = TelemetryCollectorService.ACTION_START
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.startForegroundService(intent)
                } else {
                    ctx.startService(intent)
                }
            }
        }.onFailure { err ->
            postToast("Không thể thay đổi Collector Service: ${err.message}")
        }
    }

    private fun findPinnedCertSha256ForRouterHost(host: String): String {
        val cleanHost = RouterAutomationEngine.extractHostFromUrlOrHost(host).lowercase()
        if (cleanHost.isBlank()) return ""
        val activeProfId = repo.activeProfileId.value
        return repo.routers.value.firstOrNull { r ->
            r.pinnedCertSha256.isNotBlank() &&
                (activeProfId.isBlank() || r.networkProfileId.isBlank() || r.networkProfileId == activeProfId) &&
                RouterAutomationEngine.extractHostFromUrlOrHost(r.urlOrHost).equals(cleanHost, ignoreCase = true)
        }?.pinnedCertSha256.orEmpty()
    }

    // --- Infrastructure Management ---
    fun queryMikroTik(ip: String, port: Int, user: String, pass: String, useTls: Boolean) {
        if (_mikrotikBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _mikrotikBusy.value = true
            try {
                val creds = repo.getDeviceCredentials(ip).copy(
                    mikrotikApiPort = port,
                    mikrotikUser = user,
                    mikrotikPassword = pass,
                    mikrotikUseTls = useTls
                )
                repo.saveDeviceCredentials(creds, expectedEpoch = epoch)
                val pinnedSha = findPinnedCertSha256ForRouterHost(ip)
                val mkRes = MikroTikApiClient.fetchDashboard(
                    host = ip,
                    port = port,
                    username = user,
                    password = pass,
                    useTls = useTls,
                    allowSelfSignedLan = true,
                    pinnedCertSha256 = pinnedSha
                )
                if (epoch == repo.currentProfileEpoch()) {
                    _mikrotikState.value = mkRes
                    if (mkRes.error == null) repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                }
            } finally {
                if (mikrotikBinaryJob === currentCoroutineContext()[Job]) {
                    _mikrotikBusy.value = false
                }
            }
        }
        mikrotikBinaryJob?.cancel()
        mikrotikBinaryJob = newJob
        newJob.start()
    }

    fun blockIpOnMikroTik(routerIp: String, port: Int, user: String, pass: String, useTls: Boolean, ipToBlock: String) {
        if (_mikrotikBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _mikrotikBusy.value = true
            try {
                val pinnedSha = findPinnedCertSha256ForRouterHost(routerIp)
                val res = MikroTikApiClient.blockIpOnRouter(
                    host = routerIp,
                    port = port,
                    username = user,
                    password = pass,
                    useTls = useTls,
                    targetIp = ipToBlock,
                    allowSelfSignedLan = true,
                    pinnedCertSha256 = pinnedSha
                )
                if (epoch == repo.currentProfileEpoch()) {
                    postToast(res.fold({ it }, { "Lỗi MikroTik: ${it.message}" }))
                }
            } finally {
                if (mikrotikBinaryJob === currentCoroutineContext()[Job]) {
                    _mikrotikBusy.value = false
                }
            }
        }
        mikrotikBinaryJob?.cancel()
        mikrotikBinaryJob = newJob
        newJob.start()
    }

    fun runSshCommand(ip: String, port: Int, user: String, pass: String, command: String) {
        if (_sshBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _sshBusy.value = true
            try {
                val creds = repo.getDeviceCredentials(ip).copy(sshPort = port, sshUser = user, sshPassword = pass)
                repo.saveDeviceCredentials(creds, expectedEpoch = epoch)
                _sshOutput.value = "$ $user@$ip> $command\nĐang thực thi qua SSHv2..."
                val res = SshClientManager.executeCommand(ip, port, user, pass, command)
                if (epoch == repo.currentProfileEpoch()) {
                    _sshOutput.value = res.fold(
                        onSuccess = { "$ $user@$ip> $command\n\n$it" },
                        onFailure = { "Lỗi SSH ($ip:$port): ${it.message}" }
                    )
                }
            } finally {
                if (sshJob === currentCoroutineContext()[Job]) {
                    _sshBusy.value = false
                }
            }
        }
        sshJob?.cancel()
        sshJob = newJob
        newJob.start()
    }

    fun runSnmpWalk(ip: String, port: Int, community: String, rootOid: String) {
        if (_snmpBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _snmpBusy.value = true
            try {
                val creds = repo.getDeviceCredentials(ip).copy(snmpPort = port, snmpCommunity = community)
                repo.saveDeviceCredentials(creds, expectedEpoch = epoch)
                _snmpStatus.value = "Đang truy vấn SNMPv2c $rootOid..."
                val res = SnmpClient.snmpWalk(ip, port, community, rootOid)
                if (epoch == repo.currentProfileEpoch()) {
                    res.fold(
                        onSuccess = { list ->
                            _snmpResults.value = list
                            _snmpStatus.value = if (list.isEmpty()) "Không có bản ghi OID trả về (kiểm tra Community/SNMP agent)" else "Thu được ${list.size} giá trị MIB"
                        },
                        onFailure = { err ->
                            _snmpResults.value = emptyList()
                            _snmpStatus.value = "Lỗi SNMP: ${err.message}"
                        }
                    )
                }
            } finally {
                if (snmpJob === currentCoroutineContext()[Job]) {
                    _snmpBusy.value = false
                }
            }
        }
        snmpJob?.cancel()
        snmpJob = newJob
        newJob.start()
    }

    fun probeOnvifCamera(ip: String, port: Int, user: String, pass: String) {
        if (_onvifBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _onvifBusy.value = true
            try {
                val creds = repo.getDeviceCredentials(ip).copy(onvifPort = port, onvifUser = user, onvifPassword = pass)
                repo.saveDeviceCredentials(creds, expectedEpoch = epoch)
                val res = OnvifCameraClient.probeCamera(ip, port, user, pass)
                if (epoch == repo.currentProfileEpoch()) {
                    _onvifResult.value = res
                    if (res.securityFindings.any { it.contains("NGUY HIỂM") || it.contains("CẢNH BÁO") }) {
                        repo.addAlert(
                            severity = AlertSeverity.HIGH,
                            category = AlertCategory.VULNERABILITY,
                            title = "Lỗ hổng cấu hình Camera IP ($ip)",
                            detail = res.securityFindings.joinToString(" • "),
                            targetIp = ip,
                            expectedEpoch = epoch
                        )
                    }
                }
            } finally {
                if (onvifJob === currentCoroutineContext()[Job]) {
                    _onvifBusy.value = false
                }
            }
        }
        onvifJob?.cancel()
        onvifJob = newJob
        newJob.start()
    }

    fun sendWakeOnLan(mac: String) {
        launchProfileJob { epoch ->
            val res = WakeOnLanSender.send(mac)
            if (epoch == repo.currentProfileEpoch()) {
                postToast(res.fold({ it }, { "Lỗi WoL: ${it.message}" }))
            }
        }
    }

    // --- WAN & Security Audit ---
    fun runWanSpeedTest() {
        if (_speedTestBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _speedTestBusy.value = true
            try {
                val (down, up) = WanMonitorEngine.runWanSpeedTest { status ->
                    repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                        it.copy(speedTestStatus = status)
                    }
                }
                repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                    it.copy(
                        downloadMbps = down,
                        uploadMbps = up,
                        speedTestStatus = "Đo xong lúc ${com.lanwan.sentinel.ui.components.formatTimestamp(System.currentTimeMillis())}"
                    )
                }
            } finally {
                if (speedTestJob === currentCoroutineContext()[Job]) {
                    _speedTestBusy.value = false
                }
            }
        }
        speedTestJob?.cancel()
        speedTestJob = newJob
        newJob.start()
    }

    fun auditSslCertificate(host: String, port: Int) {
        if (_sslBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _sslBusy.value = true
            try {
                val res = WanMonitorEngine.inspectSslCertificate(host, port)
                if (epoch == repo.currentProfileEpoch()) {
                    _sslAuditResult.value = res
                }
            } finally {
                if (sslJob === currentCoroutineContext()[Job]) {
                    _sslBusy.value = false
                }
            }
        }
        sslJob?.cancel()
        sslJob = newJob
        newJob.start()
    }

    fun exportAuditReportFile(): File =
        DnsWhoisSubnetTools.exportSecurityAuditReport(
            context = getApplication(),
            localNet = repo.localNetwork.value,
            wan = repo.wanTelemetry.value,
            devices = repo.devices.value,
            alerts = repo.alerts.value
        )

    fun exportAuditReportAsync(
        onReady: (File) -> Unit,
        onFinished: () -> Unit = {}
    ) {
        if (_exportReportBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _exportReportBusy.value = true
            try {
                val res = runSuspendCatching {
                    withContext(Dispatchers.IO) { exportAuditReportFile() }
                }
                res.fold(
                    onSuccess = { file ->
                        if (epoch == repo.currentProfileEpoch()) {
                            onReady(file)
                        }
                    },
                    onFailure = { err ->
                        postToast("Lỗi xuất báo cáo: ${err.message ?: "không thể ghi tệp"}")
                    }
                )
            } finally {
                if (exportReportJob === currentCoroutineContext()[Job]) {
                    exportReportJob = null
                    _exportReportBusy.value = false
                }
                onFinished()
            }
        }
        exportReportJob?.cancel()
        exportReportJob = newJob
        newJob.start()
    }

    fun clearPingToolLog() {
        _pingToolLog.value = emptyList()
        _pingToolHistory.value = emptyList()
    }

    // --- IT Pro Toolbox ---
    fun togglePingTool(host: String) {
        if (_pingRunning.value) {
            pingToolJob?.cancel()
            pingToolJob = null
            _pingRunning.value = false
            return
        }
        val target = host.trim()
        if (target.isBlank()) return
        _pingToolLog.value = listOf("PING $target — đang chạy...")
        _pingToolHistory.value = emptyList()
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _pingRunning.value = true
            try {
                var seq = 1
                while (isActive && seq <= 60) {
                    val rtt = WanMonitorEngine.pingOnce(target, 1)
                    if (epoch != repo.currentProfileEpoch()) break
                    val line = if (rtt >= 0) {
                        "seq=$seq  reply from $target  time=${rtt} ms"
                    } else {
                        "seq=$seq  Request timed out (100% loss)"
                    }
                    _pingToolLog.update { (listOf(line) + it).take(40) }
                    _pingToolHistory.update { (it + rtt).takeLast(30) }
                    seq++
                    delay(1000L)
                }
            } finally {
                if (pingToolJob === currentCoroutineContext()[Job]) {
                    _pingRunning.value = false
                }
            }
        }
        pingToolJob?.cancel()
        pingToolJob = newJob
        newJob.start()
    }

    fun runTracerouteTool(host: String) {
        val target = host.trim()
        if (target.isBlank() || _tracerouteRunning.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _tracerouteRunning.value = true
            _tracerouteHops.value = emptyList()
            try {
                WanMonitorEngine.runTraceroute(target, 18) { hop ->
                    if (epoch == repo.currentProfileEpoch()) {
                        _tracerouteHops.update { it + hop }
                    }
                }
            } finally {
                if (tracerouteJob === currentCoroutineContext()[Job]) {
                    _tracerouteRunning.value = false
                }
            }
        }
        tracerouteJob?.cancel()
        tracerouteJob = newJob
        newJob.start()
    }

    fun runDnsDigTool(domain: String, type: String, server: String) {
        if (_toolBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _toolBusy.value = true
            try {
                val res = DnsWhoisSubnetTools.dnsDig(domain, type, server.ifBlank { "1.1.1.1" })
                if (epoch == repo.currentProfileEpoch()) {
                    _dnsDigResult.value = res
                }
            } finally {
                if (toolJob === currentCoroutineContext()[Job]) {
                    _toolBusy.value = false
                }
            }
        }
        toolJob?.cancel()
        toolJob = newJob
        newJob.start()
    }

    fun runWhoisTool(query: String) {
        if (_toolBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _toolBusy.value = true
            try {
                val res = DnsWhoisSubnetTools.whoisLookup(query)
                if (epoch == repo.currentProfileEpoch()) {
                    _whoisOutput.value = res.fold({ it }, { "Lỗi WHOIS: ${it.message}" })
                }
            } finally {
                if (toolJob === currentCoroutineContext()[Job]) {
                    _toolBusy.value = false
                }
            }
        }
        toolJob?.cancel()
        toolJob = newJob
        newJob.start()
    }

    fun runToolboxPortScan(ip: String, portsSpec: String) {
        if (_toolBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _toolBusy.value = true
            try {
                val ports = PortVulnerabilityScanner.parsePortRangeSpec(portsSpec, maxPorts = 2048)
                val results = PortVulnerabilityScanner.scanHost(ip.trim(), ports, 350, true)
                if (epoch == repo.currentProfileEpoch()) {
                    _toolboxPortResults.value = results
                }
            } finally {
                if (toolJob === currentCoroutineContext()[Job]) {
                    _toolBusy.value = false
                }
            }
        }
        toolJob?.cancel()
        toolJob = newJob
        newJob.start()
    }

    fun runStandaloneMeshAudit() {
        if (_meshBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            _meshBusy.value = true
            try {
                val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                runLocalProfileMutation {
                    val switched = repo.updateLocalNetwork(snap)
                    if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                }
                val epoch = repo.currentProfileEpoch()
                val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), snap.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateWifiScan(wifi, expectedEpoch = epoch)
                val mesh = withContext(Dispatchers.Default) {
                    MeshNetworkAnalyzer.analyzeMeshTopology(
                        localNet = snap,
                        wifiScan = wifi,
                        devices = repo.devices.value,
                        roamingHistory = repo.roamingHistory.value
                    )
                }
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateMeshReport(mesh, expectedEpoch = epoch)
                val msg = if (mesh.isMeshDetected) {
                    "Mesh '${mesh.ssid}': ${mesh.nodeCount} Node (${mesh.meshHealthScore}/100) • ${mesh.issues.size} vấn đề"
                } else {
                    "Wi-Fi '${mesh.ssid.ifBlank { "N/A" }}': ${mesh.nodeCount} AP (${mesh.radioCount} radio)"
                }
                postToast(msg)
            } finally {
                if (meshJob === currentCoroutineContext()[Job]) {
                    _meshBusy.value = false
                }
            }
        }
        meshJob?.cancel()
        meshJob = newJob
        newJob.start()
    }

    // ==================== AI COMMAND OS: APP CONTROL, MODEL FALLBACK & HIGH-RISK GATE ====================

    fun buildRedactedAppStateSummary(): String {
        val cfg = repo.aiConfig.value
        val adv = repo.aiAdvancedSettings.value
        val obs = repo.aiAutoObserver.value
        val prof = repo.activeProfile()
        val site = repo.activeSite()
        val vps = repo.vpsConfig.value
        val rules = repo.rules.value
        val domSnap = _browserLastSnapshot.value
        return buildString {
            appendLine("- App Mode: ${repo.appMode.value.name} (${repo.appMode.value.labelVi}) | DarkTheme=${repo.darkTheme.value} | FlagSecure=${repo.flagSecureEnabled.value} | BiometricLock=${repo.biometricLockEnabled.value}")
            appendLine("- AI Provider: baseUrl=${cfg.baseUrl} | apiKeyConfigured=${cfg.apiKey.isNotBlank()} | selectedModel=${cfg.selectedModel.ifBlank { "(chưa chọn)" }} | availableModels=${cfg.availableModels.size} [${cfg.availableModels.take(8).joinToString(", ")}] | status='${cfg.lastTestStatus}'")
            appendLine("- AI Settings: authority=${adv.authorityLevel.name} | depth=${adv.reasoningDepth.name} | persona=${adv.persona.name} | autoFallback=${adv.autoFallbackEnabled} | liveTools=${adv.enableLiveToolCalling} (maxRounds=${adv.maxToolRounds}) | temp=${adv.temperature} | maxTokens=${adv.maxTokens} | browserAutoDrive=${adv.browserAiAutoDrive} | autoBackup=${adv.autoBackupBeforeRouterWrite}")
            appendLine("- Services: vpnRunning=${repo.vpnRunning.value} (mode=${repo.vpnMode.value.name}, pcap=${repo.pcapRecording.value}) | watchdog=${repo.watchdogRunning.value} | collector=${repo.collectorRunning.value} | aiAutoObserver=${obs.enabled} (cooldown=${obs.cooldownMinutes}m, autoFixSafe=${obs.aiAutoFixSafeEnabled}) | slaMonitoring=${_slaMonitoring.value} (targets=${repo.pingTargets.value.size}) | dlpThresholdMb=${repo.dlpThresholdMb.value}")
            appendLine("- Profile & Site: activeProfile='${prof?.name ?: "none"}' (id=${repo.activeProfileId.value}, totalProfiles=${repo.networkProfiles.value.size}, autoSwitch=${repo.autoProfileSwitchEnabled.value}) | activeSite='${site?.name ?: "none"}' (id=${repo.activeSiteId.value}, totalSites=${repo.sites.value.size})")
            appendLine("- Firewall Rules: enabled=${rules.count { it.enabled }}/${rules.size} | VPS: baseUrl=${vps.baseUrl}, tokenConfigured=${vps.apiToken.isNotBlank()}, lastSync='${vps.lastSyncStatus}'")
            appendLine("- Modem Browser: url=${_browserUrl.value}, openSnapshot=${if (domSnap != null && domSnap.url.isNotBlank()) "YES (${domSnap.title})" else "CLOSED"} | PendingHighRisk=${repo.pendingHighRiskCommands.value.size}")
        }.trimEnd()
    }

    private fun handleAiModelAutoSwitched(
        oldModel: String,
        newModel: String,
        reason: String,
        expectedEpoch: Long?
    ) {
        val cleanNew = newModel.trim()
        if (cleanNew.isBlank()) return
        val curr = repo.aiConfig.value
        if (curr.apiKey.isNotBlank() && curr.selectedModel != cleanNew) {
            repo.updateAiConfig(
                curr.copy(
                    selectedModel = cleanNew,
                    availableModels = (listOf(cleanNew) + curr.availableModels).distinct(),
                    lastTestedMs = System.currentTimeMillis(),
                    lastTestStatus = "Auto-Fallback → $cleanNew"
                )
            )
        }
        recordAiAudit(
            subsystem = AiCommandSubsystem.AI_MODEL,
            commandName = "AI_MODEL_AUTO_FALLBACK",
            targetLabel = cleanNew,
            summary = "Tự chuyển Model từ '${oldModel.ifBlank { "chưa chọn" }}' sang '$cleanNew': ${reason.take(140)}",
            success = true,
            riskLevel = CommandRiskLevel.SAFE,
            autoExecuted = true,
            rollbackHint = if (oldModel.isNotBlank()) "Chuyển lại Model $oldModel" else "Chọn lại Model trong Cài đặt AI",
            undoToken = if (oldModel.isNotBlank()) "AI_MODEL_SELECT:$oldModel" else "",
            epoch = expectedEpoch
        )
    }

    private fun recordAiAudit(
        subsystem: AiCommandSubsystem,
        commandName: String,
        targetLabel: String,
        summary: String,
        success: Boolean,
        riskLevel: CommandRiskLevel = CommandRiskLevel.SAFE,
        autoExecuted: Boolean = false,
        requiresConfirm: Boolean = false,
        rollbackHint: String = "",
        undoToken: String = "",
        durationMs: Long = 0L,
        epoch: Long? = repo.currentProfileEpoch()
    ) {
        repo.addAiCommandAuditEntry(
            AiCommandAuditEntry(
                id = "aud-${UUID.randomUUID().toString().take(8)}",
                profileId = repo.activeProfileId.value,
                subsystem = subsystem,
                commandName = commandName,
                targetLabel = targetLabel,
                summary = summary.take(260),
                success = success,
                riskLevel = riskLevel,
                autoExecuted = autoExecuted,
                requiresConfirm = requiresConfirm,
                rollbackHint = rollbackHint,
                undoToken = undoToken,
                durationMs = durationMs
            ),
            expectedEpoch = epoch
        )
    }

    fun runAiModelDiagnosticsAndFallback() {
        if (_aiBusy.value || _appCommandBusy.value) return
        val cfg = repo.aiConfig.value
        if (!cfg.isConfigured) {
            _aiStatusNote.value = "Chưa nhập API Key AI — hãy cấu hình trong Cài đặt -> Tùy chỉnh AI"
            postToast("Chưa nhập API Key AI — mở Cài đặt để thiết lập!")
            _uiEvents.tryEmit(
                AiUiEvent(
                    tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "SETTINGS" else "WAN_TOOLS",
                    subTab = if (repo.appMode.value == AppExperienceMode.IT_PRO) 0 else null
                )
            )
            return
        }
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _aiBusy.value = true
            _appCommandBusy.value = true
            val epoch = repo.currentProfileEpoch()
            val t0 = System.nanoTime()
            try {
                _aiStatusNote.value = "Đang quét & dò thử Model AI hoạt động tốt nhất..."
                val discovered = AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey).getOrDefault(cfg.availableModels)
                val probeCfg = cfg.copy(availableModels = discovered)
                val fb = AiNetworkAnalyzer.probeAndSelectWorkingModel(probeCfg)
                val durMs = (System.nanoTime() - t0) / 1_000_000L
                val latest = repo.aiConfig.value
                if (fb.success && canCommitPostAwaitAiConfig(latest)) {
                    val prevModel = latest.selectedModel
                    repo.updateAiConfig(
                        latest.copy(
                            availableModels = discovered.ifEmpty { latest.availableModels },
                            selectedModel = fb.selectedModel,
                            lastTestedMs = System.currentTimeMillis(),
                            lastTestStatus = "Auto-Probe OK (${fb.latencyMs}ms • ${fb.selectedModel})"
                        )
                    )
                    val testedSummary = fb.testedCandidates.joinToString(", ") { "${it.modelId}:${if (it.ok) "OK(${it.latencyMs}ms)" else "FAIL"}" }
                    recordAiAudit(
                        subsystem = AiCommandSubsystem.AI_MODEL,
                        commandName = "AI_MODEL_AUTO_FALLBACK",
                        targetLabel = fb.selectedModel,
                        summary = "Auto-Probe thành công -> ${fb.selectedModel} (${fb.latencyMs}ms) [$testedSummary]",
                        success = true,
                        riskLevel = CommandRiskLevel.SAFE,
                        rollbackHint = if (prevModel.isNotBlank() && prevModel != fb.selectedModel) "Chuyển lại $prevModel" else "",
                        undoToken = if (prevModel.isNotBlank() && prevModel != fb.selectedModel) "AI_MODEL_SELECT:$prevModel" else "",
                        durationMs = durMs,
                        epoch = epoch
                    )
                    _aiStatusNote.value = "Model AI '${fb.selectedModel}' hoạt động tốt (${fb.latencyMs}ms)"
                    postToast("AI Model '${fb.selectedModel}' sẵn sàng (${fb.latencyMs}ms)!")
                } else {
                    if (canCommitPostAwaitAiConfig(latest)) {
                        repo.updateAiConfig(
                            latest.copy(
                                availableModels = discovered.ifEmpty { latest.availableModels },
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "Probe lỗi: ${fb.error}"
                            )
                        )
                    }
                    recordAiAudit(
                        subsystem = AiCommandSubsystem.AI_MODEL,
                        commandName = "AI_MODEL_AUTO_FALLBACK",
                        targetLabel = cfg.selectedModel.ifBlank { "AI" },
                        summary = "Auto-Probe thất bại: ${fb.error}",
                        success = false,
                        durationMs = durMs,
                        epoch = epoch
                    )
                    _aiStatusNote.value = "Lỗi kiểm tra Model AI: ${fb.error}"
                    postToast("Không kết nối được Model AI: ${fb.error}")
                }
            } finally {
                val me = currentCoroutineContext()[Job]
                if (appCommandJob === me) {
                    val clearAi = shouldClearAiBusyOnAppCommandFinally(me, appCommandJob, aiAnalysisJob, fullSweepJob)
                    appCommandJob = null
                    if (appCommandAiJob === me) appCommandAiJob = null
                    _appCommandBusy.value = false
                    if (clearAi) {
                        _aiBusy.value = false
                    }
                }
            }
        }
        appCommandJob?.cancel()
        appCommandJob = newJob
        appCommandAiJob = newJob
        newJob.start()
    }

    private fun stampCommandIdentity(
        cmd: AiAppCommand,
        epoch: Long = repo.currentProfileEpoch(),
        targetRouterId: String = ""
    ): AiAppCommand = cmd.copy(
        sessionId = repo.sessionId,
        profileId = repo.activeProfileId.value,
        profileEpoch = epoch,
        targetRouterId = cmd.targetRouterId.ifBlank { targetRouterId }
    )

    private fun stampRouterActionIdentity(
        act: AiRouterAction,
        epoch: Long = repo.currentProfileEpoch()
    ): AiRouterAction = act.copy(
        sessionId = repo.sessionId,
        profileId = repo.activeProfileId.value,
        profileEpoch = epoch
    )

    private fun stampUserReportIdentity(report: AiFinalUserReport, epoch: Long): AiFinalUserReport =
        stampOfflineReportIdentity(
            report = report,
            sessionId = repo.sessionId,
            profileId = repo.activeProfileId.value,
            profileEpoch = epoch,
            primaryRouterId = repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
        )

    fun isValidCurrentExecutionIdentity(sessionId: String, profileId: String, profileEpoch: Long): Boolean =
        isValidExecutionIdentity(
            cmdSessionId = sessionId,
            cmdProfileId = profileId,
            cmdProfileEpoch = profileEpoch,
            currentSessionId = repo.sessionId,
            currentProfileId = repo.activeProfileId.value,
            currentProfileEpoch = repo.currentProfileEpoch()
        )

    fun isValidCurrentExecutionIdentity(cmd: AiAppCommand): Boolean =
        isValidCurrentExecutionIdentity(cmd.sessionId, cmd.profileId, cmd.profileEpoch)

    fun isValidCurrentExecutionIdentity(act: AiRouterAction): Boolean =
        isValidCurrentExecutionIdentity(act.sessionId, act.profileId, act.profileEpoch)

    private suspend fun verifyAppControlPostState(cmd: AiAppCommand): Boolean {
        val raw = "${cmd.payload} ${cmd.action}".uppercase()
        return when (cmd.target) {
            AiAppCommandTarget.APP_SET_EXPERIENCE_MODE -> {
                val want = parseExperienceModeTarget(cmd.payload, cmd.action) ?: return false
                repo.appMode.value == want
            }
            AiAppCommandTarget.APP_THEME_CONTROL -> {
                val wantDark = raw.contains("DARK") || raw.contains("ON") || raw.contains("TRUE")
                val wantLight = raw.contains("LIGHT") || raw.contains("OFF") || raw.contains("FALSE")
                when {
                    wantDark -> repo.darkTheme.value
                    wantLight -> !repo.darkTheme.value
                    else -> false
                }
            }
            AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH -> {
                val wantOn = parseBooleanSetting(cmd.payload.ifBlank { cmd.action }) ?: return false
                repo.autoProfileSwitchEnabled.value == wantOn
            }
            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL -> {
                val wantOn = parseBooleanSetting(cmd.payload.ifBlank { cmd.action }) ?: return false
                repo.aiAutoObserver.value.enabled == wantOn
            }
            AiAppCommandTarget.APP_SLA_MONITOR_CONTROL -> {
                val wantOn = parseBooleanSetting(cmd.payload.ifBlank { cmd.action }) ?: return false
                _slaMonitoring.value == wantOn
            }
            AiAppCommandTarget.APP_WATCHDOG_CONTROL -> {
                val wantOn = parseBooleanSetting(cmd.payload.ifBlank { cmd.action }) ?: return false
                if (repo.watchdogRunning.value == wantOn) true
                else withTimeoutOrNull(450L) { repo.watchdogRunning.first { it == wantOn } } != null
            }
            AiAppCommandTarget.APP_COLLECTOR_CONTROL -> {
                val wantOn = parseBooleanSetting(cmd.payload.ifBlank { cmd.action }) ?: return false
                if (repo.collectorRunning.value == wantOn) true
                else withTimeoutOrNull(450L) { repo.collectorRunning.first { it == wantOn } } != null
            }
            AiAppCommandTarget.APP_DLP_THRESHOLD -> {
                val mb = cmd.payload.ifBlank { cmd.action }.removeSuffix("MB").removeSuffix("mb").trim().toIntOrNull() ?: return false
                repo.dlpThresholdMb.value == mb
            }
            AiAppCommandTarget.APP_VPN_CONTROL -> {
                val up = cmd.payload.ifBlank { cmd.action }.trim().uppercase()
                when {
                    up.startsWith("MODE:") || up == "FULL_DPI" || up == "DNS_GUARD" -> {
                        val wantMode = if (up.contains("DNS_GUARD")) VpnInspectionMode.DNS_GUARD else VpnInspectionMode.FULL_DPI
                        repo.vpnMode.value == wantMode
                    }
                    up == "START" || up == "ON" -> {
                        if (repo.vpnRunning.value) true
                        else if (VpnService.prepare(getApplication()) != null) true // OS consent dialog awaiting user tap
                        else withTimeoutOrNull(450L) { repo.vpnRunning.first { it } } != null
                    }
                    up == "STOP" || up == "OFF" -> {
                        if (!repo.vpnRunning.value) true
                        else withTimeoutOrNull(450L) { repo.vpnRunning.first { !it } } != null
                    }
                    up.startsWith("PCAP:") || up.startsWith("PCAP_") -> {
                        val wantPcap = up.endsWith("ON") || up.endsWith("TRUE")
                        if (repo.pcapRecording.value == wantPcap) true
                        else withTimeoutOrNull(450L) { repo.pcapRecording.first { it == wantPcap } } != null
                    }
                    else -> false
                }
            }
            AiAppCommandTarget.APP_SLA_TARGET -> {
                val spec = cmd.payload.ifBlank { cmd.action }.trim()
                val up = spec.uppercase()
                when {
                    up.startsWith("ADD:") -> {
                        val parts = spec.substringAfter(":").split(":", "|")
                        val host = (if (parts.size >= 2) parts[1] else parts.getOrNull(0).orEmpty()).trim()
                        host.isBlank() || repo.pingTargets.value.any { it.host.equals(host, ignoreCase = true) }
                    }
                    up.startsWith("REMOVE:") -> {
                        val host = spec.substringAfter(":").trim()
                        host.isBlank() || repo.pingTargets.value.none { it.host.equals(host, ignoreCase = true) }
                    }
                    else -> false
                }
            }
            else -> true
        }
    }

    fun executeAiAppCommand(cmd: AiAppCommand) {
        if (!isValidCurrentExecutionIdentity(cmd)) {
            val rejectMsg = "Lệnh AI không hợp lệ, đã hết hạn hoặc thuộc Profile/phiên khác — từ chối thực thi"
            recordAiAudit(
                subsystem = cmd.target.subsystem,
                commandName = cmd.target.name,
                targetLabel = cmd.payload.ifBlank { cmd.action }.take(60),
                summary = rejectMsg,
                success = false,
                riskLevel = cmd.riskLevel,
                requiresConfirm = cmd.requiresExplicitConfirm,
                epoch = repo.currentProfileEpoch()
            )
            _aiStatusNote.value = rejectMsg
            postToast(rejectMsg)
            return
        }
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) {
            postToast(cls.safetyReason)
            return
        }
        val epoch = repo.currentProfileEpoch()
        if (cmd.requiresExplicitConfirm || cls.requiresExplicitConfirm) {
            val primaryRouterId = if (cmd.target in ROUTER_HIGH_RISK_TARGETS) {
                repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
            } else ""
            val enforced = cmd.copy(
                riskLevel = CommandRiskLevel.HIGH_IMPACT,
                requiresExplicitConfirm = true,
                safetyReason = cmd.safetyReason.ifBlank { cls.safetyReason },
                rollbackHint = cmd.rollbackHint.ifBlank { cls.defaultRollbackHint },
                targetRouterId = cmd.targetRouterId.ifBlank { primaryRouterId }
            )
            repo.enqueuePendingHighRiskCommand(enforced, expectedEpoch = epoch)
            postToast("Thao tác rủi ro cao đã đưa vào cổng xác nhận an toàn!")
            return
        }
        if (_appCommandBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _appCommandBusy.value = true
            try {
                val (ok, msg, _) = executeAiAppCommandInternal(cmd, epoch, autoExecuted = false)
                _aiStatusNote.value = msg
                postToast(if (ok) msg else "Lỗi: $msg")
            } finally {
                if (appCommandJob === currentCoroutineContext()[Job]) {
                    appCommandJob = null
                    _appCommandBusy.value = false
                }
            }
        }
        appCommandJob?.cancel()
        appCommandJob = newJob
        newJob.start()
    }

    private suspend fun executeAiAppCommandInternal(
        cmd: AiAppCommand,
        epoch: Long,
        autoExecuted: Boolean,
        confirmedByUser: Boolean = false,
        recordAudit: Boolean = true
    ): Triple<Boolean, String, String> {
        if (!isValidCurrentExecutionIdentity(cmd) || epoch != repo.currentProfileEpoch()) {
            val rejectMsg = "Lệnh AI không hợp lệ, đã hết hạn hoặc thuộc Profile/phiên khác — từ chối thực thi"
            if (recordAudit) {
                recordAiAudit(
                    subsystem = cmd.target.subsystem,
                    commandName = cmd.target.name,
                    targetLabel = cmd.payload.ifBlank { cmd.action }.take(60),
                    summary = rejectMsg,
                    success = false,
                    riskLevel = cmd.riskLevel,
                    autoExecuted = autoExecuted,
                    epoch = repo.currentProfileEpoch()
                )
            }
            return Triple(false, rejectMsg, "")
        }
        val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) {
            return Triple(false, cls.safetyReason, "")
        }
        if (shouldRequireConfirmationGate(cmd.requiresExplicitConfirm, cls, confirmedByUser)) {
            val primaryRouterId = if (cmd.target in ROUTER_HIGH_RISK_TARGETS) {
                repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
            } else ""
            repo.enqueuePendingHighRiskCommand(
                cmd.copy(
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    requiresExplicitConfirm = true,
                    targetRouterId = cmd.targetRouterId.ifBlank { primaryRouterId }
                ),
                expectedEpoch = epoch
            )
            return Triple(false, "Thao tác '${cmd.target.labelVi}' yêu cầu xác nhận thủ công từ người dùng.", "")
        }

        val t0 = System.nanoTime()
        var undoToken = ""
        val (ok, msg) = when (cmd.target) {
            AiAppCommandTarget.AI_MODEL_SCAN -> {
                val cfg = repo.aiConfig.value
                if (!cfg.isConfigured) {
                    false to "Chưa nhập API Key AI"
                } else {
                    val res = AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey)
                    res.fold(
                        onSuccess = { models ->
                            val latest = repo.aiConfig.value
                            if (!canCommitPostAwaitAiConfig(latest)) {
                                false to "API Key đã bị xóa trong lúc quét Model — hủy cập nhật"
                            } else {
                                val chosen = if (latest.selectedModel in models) latest.selectedModel else models.firstOrNull().orEmpty()
                                repo.updateAiConfig(
                                    latest.copy(
                                        availableModels = models,
                                        selectedModel = chosen,
                                        lastTestedMs = System.currentTimeMillis(),
                                        lastTestStatus = "Quét được ${models.size} model"
                                    )
                                )
                                true to "Đã quét ${models.size} Model AI (đang chọn: ${chosen.ifBlank { "—" }})"
                            }
                        },
                        onFailure = { e -> false to "Lỗi quét Model AI: ${e.message}" }
                    )
                }
            }
            AiAppCommandTarget.AI_MODEL_SELECT -> {
                val targetModel = cmd.payload.trim().ifBlank { cmd.action.trim() }
                val cfg = repo.aiConfig.value
                if (targetModel.isBlank()) {
                    false to "Thiếu tên Model AI cần chọn"
                } else {
                    val prev = cfg.selectedModel
                    repo.updateAiConfig(
                        cfg.copy(
                            selectedModel = targetModel,
                            availableModels = (listOf(targetModel) + cfg.availableModels).distinct()
                        )
                    )
                    if (prev.isNotBlank() && prev != targetModel) undoToken = "AI_MODEL_SELECT:$prev"
                    true to "Đã chuyển sang Model AI '$targetModel'"
                }
            }
            AiAppCommandTarget.AI_MODEL_TEST -> {
                val cfg = repo.aiConfig.value
                if (!cfg.isConfigured) {
                    false to "Chưa nhập API Key AI"
                } else {
                    val targetModel = cmd.payload.trim().takeIf { it.isNotBlank() && !it.equals("current", true) } ?: cfg.selectedModel
                    val res = AiNetworkAnalyzer.testProviderConnection(cfg.copy(selectedModel = targetModel))
                    val latest = repo.aiConfig.value
                    if (canCommitPostAwaitAiConfig(latest)) {
                        repo.updateAiConfig(
                            latest.copy(
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = if (res.success) "OK (${res.latencyMs}ms • ${res.modelUsed})" else "Lỗi: ${res.error}"
                            )
                        )
                    }
                    if (res.success) true to "Model ${res.modelUsed} phản hồi tốt (${res.latencyMs}ms)"
                    else false to (res.error ?: "Kiểm tra AI thất bại")
                }
            }
            AiAppCommandTarget.AI_MODEL_CONFIGURE -> {
                val spec = cmd.payload.ifBlank { cmd.action }
                val (cOk, cMsg, cUndo) = executeAiAppModelConfigure(spec, confirmedByUser = confirmedByUser)
                if (cOk) undoToken = cUndo
                cOk to cMsg
            }
            AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK -> {
                val cfg = repo.aiConfig.value
                if (!cfg.isConfigured) {
                    false to "Chưa nhập API Key AI"
                } else {
                    val prev = cfg.selectedModel
                    val fb = AiNetworkAnalyzer.probeAndSelectWorkingModel(cfg)
                    val latest = repo.aiConfig.value
                    if (fb.success && canCommitPostAwaitAiConfig(latest)) {
                        repo.updateAiConfig(
                            latest.copy(
                                selectedModel = fb.selectedModel,
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "Auto-Fallback OK (${fb.latencyMs}ms • ${fb.selectedModel})"
                            )
                        )
                        if (prev.isNotBlank() && prev != fb.selectedModel) undoToken = "AI_MODEL_SELECT:$prev"
                        true to "Đã dò & chọn Model khỏe nhất: ${fb.selectedModel} (${fb.latencyMs}ms)"
                    } else if (fb.success) {
                        false to "API Key đã bị xóa trong lúc dò Model — hủy cập nhật"
                    } else {
                        false to fb.error
                    }
                }
            }
            AiAppCommandTarget.APP_SET_EXPERIENCE_MODE -> {
                val targetMode = parseExperienceModeTarget(cmd.payload, cmd.action)
                if (targetMode == null) {
                    false to "Chế độ giao diện không hợp lệ: '${cmd.payload.ifBlank { cmd.action }}' (hỗ trợ SIMPLE hoặc IT_PRO)"
                } else {
                    val prev = repo.appMode.value
                    if (prev != targetMode) {
                        repo.setAppMode(targetMode)
                        undoToken = "APP_SET_EXPERIENCE_MODE:${prev.name}"
                    }
                    _uiEvents.tryEmit(AiUiEvent(experienceMode = targetMode))
                    true to "Đã chuyển sang chế độ ${targetMode.labelVi}"
                }
            }
            AiAppCommandTarget.APP_NAVIGATE -> {
                val parts = cmd.payload.split(":", "|", limit = 2)
                navigateByAi(parts.getOrNull(0).orEmpty().ifBlank { cmd.action }, parts.getOrNull(1))
            }
            AiAppCommandTarget.APP_OPEN_MODEM_BROWSER -> {
                openModemBrowserByAi(cmd.payload.ifBlank { cmd.action })
            }
            AiAppCommandTarget.APP_VPN_CONTROL -> {
                val (vOk, vMsg, vUndo) = controlVpnIdempotent(cmd.payload.ifBlank { cmd.action })
                undoToken = vUndo
                vOk to vMsg
            }
            AiAppCommandTarget.APP_WATCHDOG_CONTROL -> {
                val (sOk, sMsg, sUndo) = setServiceStateIdempotent("WATCHDOG", cmd.payload.ifBlank { cmd.action })
                undoToken = sUndo
                sOk to sMsg
            }
            AiAppCommandTarget.APP_COLLECTOR_CONTROL -> {
                val (sOk, sMsg, sUndo) = setServiceStateIdempotent("COLLECTOR", cmd.payload.ifBlank { cmd.action })
                undoToken = sUndo
                sOk to sMsg
            }
            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL -> {
                val (sOk, sMsg, sUndo) = setServiceStateIdempotent("AI_OBSERVER", cmd.payload.ifBlank { cmd.action })
                undoToken = sUndo
                sOk to sMsg
            }
            AiAppCommandTarget.APP_SLA_MONITOR_CONTROL -> {
                val (sOk, sMsg, sUndo) = setServiceStateIdempotent("SLA_MONITOR", cmd.payload.ifBlank { cmd.action })
                undoToken = sUndo
                sOk to sMsg
            }
            AiAppCommandTarget.APP_THEME_CONTROL -> {
                val (sOk, sMsg, sUndo) = setServiceStateIdempotent("DARK_THEME", cmd.payload.ifBlank { cmd.action })
                undoToken = sUndo
                sOk to sMsg
            }
            AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH -> {
                val (sOk, sMsg, sUndo) = setServiceStateIdempotent("AUTO_PROFILE_SWITCH", cmd.payload.ifBlank { cmd.action })
                undoToken = sUndo
                sOk to sMsg
            }
            AiAppCommandTarget.APP_DLP_THRESHOLD -> {
                val (sOk, sMsg, sUndo) = setServiceStateIdempotent("DLP_THRESHOLD", cmd.payload.ifBlank { cmd.action })
                undoToken = sUndo
                sOk to sMsg
            }
            AiAppCommandTarget.APP_FIREWALL_RULE -> {
                val raw = cmd.payload.trim()
                val typeStr = raw.substringBefore("::", cmd.action).trim().uppercase()
                val valueStr = raw.substringAfter("::", raw).trim()
                val rType = when (typeStr) {
                    "BLOCK_DOMAIN", "DOMAIN" -> RuleType.BLOCK_DOMAIN
                    "BLOCK_PORT", "PORT" -> RuleType.BLOCK_PORT
                    else -> RuleType.BLOCK_IP
                }
                val verb = when {
                    cmd.action.equals("DISABLE", true) || cmd.action.equals("OFF", true) || typeStr == "DISABLE" || typeStr == "OFF" -> "DISABLE"
                    cmd.action.equals("DELETE", true) || cmd.action.equals("REMOVE", true) || typeStr == "DELETE" || typeStr == "REMOVE" -> "DELETE"
                    cmd.action.equals("ENABLE", true) || typeStr == "ENABLE" -> "ENABLE"
                    cmd.action.equals("TOGGLE", true) || typeStr == "TOGGLE" -> "TOGGLE"
                    else -> "ADD"
                }
                when (verb) {
                    "DISABLE" -> {
                        val existing = repo.rules.value.firstOrNull { it.id == valueStr || it.value.equals(valueStr, true) }
                        if (existing != null) {
                            val wasEnabled = existing.enabled
                            repo.setFirewallRuleEnabled(existing.id, false, expectedEpoch = epoch)
                            if (wasEnabled) undoToken = "APP_FIREWALL_ENABLE:${existing.id}"
                            true to "Đã tắt luật tường lửa '${existing.value}'"
                        } else {
                            false to "Không tìm thấy luật '$valueStr'"
                        }
                    }
                    "DELETE" -> {
                        val existing = repo.rules.value.firstOrNull { it.id == valueStr || it.value.equals(valueStr, true) }
                        if (existing != null) {
                            repo.deleteFirewallRule(existing.id)
                            true to "Đã xóa luật tường lửa '${existing.value}'"
                        } else {
                            false to "Không tìm thấy luật '$valueStr'"
                        }
                    }
                    "ENABLE" -> {
                        val existing = repo.rules.value.firstOrNull { it.id == valueStr || it.value.equals(valueStr, true) }
                        if (existing != null) {
                            val wasEnabled = existing.enabled
                            repo.setFirewallRuleEnabled(existing.id, true, expectedEpoch = epoch)
                            if (!wasEnabled) undoToken = "APP_FIREWALL_DISABLE:${existing.id}"
                            true to "Đã bật luật tường lửa '${existing.value}'"
                        } else {
                            false to "Không tìm thấy luật '$valueStr'"
                        }
                    }
                    "TOGGLE" -> {
                        val existing = repo.rules.value.firstOrNull { it.id == valueStr || it.value.equals(valueStr, true) }
                        if (existing != null) {
                            val wasEnabled = existing.enabled
                            repo.setFirewallRuleEnabled(existing.id, !wasEnabled, expectedEpoch = epoch)
                            undoToken = if (wasEnabled) "APP_FIREWALL_ENABLE:${existing.id}" else "APP_FIREWALL_DISABLE:${existing.id}"
                            true to "Đã đảo trạng thái luật tường lửa '${existing.value}'"
                        } else {
                            false to "Không tìm thấy luật '$valueStr'"
                        }
                    }
                    else -> {
                        val added = repo.addFirewallRule(rType, valueStr, "[AI Command OS] ${cmd.description}", expectedEpoch = epoch)
                        if (added) {
                            val createdId = repo.rules.value.firstOrNull {
                                it.type == rType && it.value.equals(valueStr, ignoreCase = true)
                            }?.id.orEmpty()
                            undoToken = if (createdId.isNotBlank()) "APP_FIREWALL_RULE_ID:$createdId" else "APP_FIREWALL_RULE:$valueStr"
                            true to "Đã bật luật DPI ${rType.labelVi} = $valueStr"
                        } else {
                            false to "Luật '$valueStr' đã tồn tại hoặc không hợp lệ"
                        }
                    }
                }
            }
            AiAppCommandTarget.APP_SLA_TARGET -> {
                manageSlaTargetByAi(cmd.payload.ifBlank { cmd.action }).also { (_, _, u) -> undoToken = u }.let { (a, b, _) -> a to b }
            }
            AiAppCommandTarget.APP_VPS_SYNC -> {
                executeVpsCommandByAi(cmd.payload.ifBlank { cmd.action }, canMutate = true, epoch = epoch)
            }
            AiAppCommandTarget.PROFILE_SWITCH -> {
                manageProfileByAi("SWITCH:${cmd.payload}", epoch, canMutate = true).let { (a, b, u) -> undoToken = u; a to b }
            }
            AiAppCommandTarget.PROFILE_CREATE -> {
                manageProfileByAi("CREATE:${cmd.payload}", epoch, canMutate = true).let { (a, b, u) -> undoToken = u; a to b }
            }
            AiAppCommandTarget.PROFILE_RENAME -> {
                manageProfileByAi("RENAME:${cmd.payload}", epoch, canMutate = true).let { (a, b, u) -> undoToken = u; a to b }
            }
            AiAppCommandTarget.SITE_MANAGE -> {
                manageSiteByAi(cmd.payload.ifBlank { cmd.action }, canMutate = true)
            }
            AiAppCommandTarget.PLAYBOOK_LIST -> {
                true to formatPlaybookListSummary()
            }
            AiAppCommandTarget.PLAYBOOK_MANAGE -> {
                managePlaybookByAi(cmd.action, cmd.payload, epoch, canMutate = true)
                    .let { (pOk, pMsg, pUndo) -> undoToken = pUndo; pOk to pMsg }
            }
            else -> false to "Thao tác không thuộc nhóm tự động"
        }

        val durMs = (System.nanoTime() - t0) / 1_000_000L
        val recordEpoch = if (cmd.target == AiAppCommandTarget.PROFILE_SWITCH || cmd.target == AiAppCommandTarget.PROFILE_CREATE) {
            repo.currentProfileEpoch()
        } else epoch
        val finalUndo = if (ok) undoToken else ""

        if (recordAudit) {
            recordAiAudit(
                subsystem = cmd.target.subsystem,
                commandName = cmd.target.name,
                targetLabel = cmd.payload.ifBlank { cmd.action }.take(60),
                summary = msg,
                success = ok,
                riskLevel = cls.riskLevel,
                autoExecuted = autoExecuted,
                requiresConfirm = false,
                rollbackHint = cmd.rollbackHint.ifBlank { cls.defaultRollbackHint },
                undoToken = finalUndo,
                durationMs = durMs,
                epoch = recordEpoch
            )
        }
        return Triple(ok, msg, finalUndo)
    }

    fun approveHighRiskCommand(cmd: AiAppCommand) {
        if (_appCommandBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            _appCommandBusy.value = true
            val epoch = repo.currentProfileEpoch()
            val t0 = System.nanoTime()
            try {
                val pending = repo.pendingHighRiskCommands.value.firstOrNull { it.id == cmd.id }
                val exactAndIdentityOk = isExactHighRiskApprovalMatch(
                    cmd = cmd,
                    pending = pending,
                    currentSessionId = repo.sessionId,
                    currentProfileId = repo.activeProfileId.value,
                    currentProfileEpoch = epoch
                )
                if (!exactAndIdentityOk) {
                    val rejectMsg = "Từ chối thực thi: yêu cầu xác nhận không khớp hàng đợi hiện tại, đã hết hạn hoặc thuộc Profile/phiên khác"
                    recordAiAudit(
                        subsystem = cmd.target.subsystem,
                        commandName = cmd.target.name,
                        targetLabel = cmd.payload.ifBlank { cmd.action }.take(60),
                        summary = rejectMsg,
                        success = false,
                        riskLevel = CommandRiskLevel.HIGH_IMPACT,
                        autoExecuted = false,
                        requiresConfirm = true,
                        epoch = epoch
                    )
                    _aiStatusNote.value = rejectMsg
                    postToast(rejectMsg)
                    return@launch
                }

                val cls = AiCommandOsEngine.classifyAppCommand(cmd.target, cmd.action, cmd.payload)
                if (cls.riskLevel == CommandRiskLevel.BLOCKED) {
                    repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch)
                    recordAiAudit(
                        subsystem = cmd.target.subsystem,
                        commandName = cmd.target.name,
                        targetLabel = cmd.payload.take(60),
                        summary = cls.safetyReason,
                        success = false,
                        riskLevel = CommandRiskLevel.BLOCKED,
                        requiresConfirm = true,
                        epoch = epoch
                    )
                    postToast(cls.safetyReason)
                    return@launch
                }

                // Remove from pending queue once explicitly approved by user
                repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch)

                var undoToken = ""
                val (ok, msg) = when (cmd.target) {
                    AiAppCommandTarget.ROUTER_REBOOT,
                    AiAppCommandTarget.ROUTER_FACTORY_RESET,
                    AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> {
                        executeConfirmedRouterHighRisk(cmd, epoch)
                    }
                    AiAppCommandTarget.PROFILE_DELETE -> {
                        profileMutationMutex.withLock {
                            val query = cmd.payload.trim()
                            // E1: Fail closed — NEVER fall back to repo.activeProfile() when query is blank or unmatched!
                            val target = resolveProfileDeleteTarget(repo.networkProfiles.value, query)
                            if (target == null) {
                                false to "Không tìm thấy Profile '$query' để xóa"
                            } else {
                                val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                                val wasActive = repo.activeProfileId.value == target.id
                                val deleted = runLocalProfileMutation {
                                    val didDelete = repo.deleteProfile(target.id)
                                    if (didDelete && wasActive) {
                                        val nextEpoch = repo.currentProfileEpoch()
                                        handleProfileTransition(snap, cancelRefreshJob = true, callerJob = myJob)
                                        initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = nextEpoch)
                                    }
                                    didDelete
                                }
                                if (deleted) true to "Đã xóa vĩnh viễn Profile '${target.name}'"
                                else false to "Không thể xóa Profile '${target.name}'"
                            }
                        }
                    }
                    AiAppCommandTarget.PROFILE_RESET_DATA -> {
                        profileMutationMutex.withLock {
                            val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                            val nextEpoch = runLocalProfileMutation {
                                repo.resetCurrentNetworkData()
                                handleProfileTransition(snap, cancelRefreshJob = true, callerJob = myJob)
                                if (repo.updateLocalNetwork(snap)) {
                                    handleProfileTransition(snap, cancelRefreshJob = true, callerJob = myJob)
                                }
                                repo.currentProfileEpoch()
                            }
                            initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = nextEpoch)
                            true to "Đã xóa sạch dữ liệu mạng của Profile hiện tại"
                        }
                    }
                    AiAppCommandTarget.WIPE_CREDENTIALS -> {
                        repo.wipeAllVaultCredentials()
                        _aiStatusNote.value = "Đã xóa sạch toàn bộ API Key & mật khẩu Keystore."
                        true to "Đã xóa sạch toàn bộ API Key & mật khẩu Router trong Android Keystore"
                    }
                    AiAppCommandTarget.DISABLE_SECURITY_SHIELD -> {
                        val up = "${cmd.action} ${cmd.payload}".uppercase()
                        val disableFlag = up.contains("FLAG_SECURE") || (!up.contains("BIOMETRIC"))
                        val disableBio = up.contains("BIOMETRIC") || up.contains("ALL")
                        if (disableFlag) repo.setFlagSecure(false)
                        if (disableBio) repo.setBiometricLock(false)
                        undoToken = when {
                            disableFlag && disableBio -> "DISABLE_SECURITY_SHIELD:ALL"
                            disableBio -> "DISABLE_SECURITY_SHIELD:BIOMETRIC"
                            else -> "DISABLE_SECURITY_SHIELD:FLAG_SECURE"
                        }
                        true to "Đã tắt lá chắn bảo mật (${listOfNotNull(if (disableFlag) "FLAG_SECURE" else null, if (disableBio) "Khóa sinh trắc học" else null).joinToString(" + ")})"
                    }
                    AiAppCommandTarget.AI_MODEL_CONFIGURE -> {
                        val effectiveSpec = if (cmd.action.equals("CLEAR_API_KEY", true) && cmd.payload.isBlank()) {
                            "apiKey="
                        } else {
                            cmd.payload.ifBlank { cmd.action }
                        }
                        val (cOk, cMsg, cUndo) = executeAiAppModelConfigure(effectiveSpec, confirmedByUser = true)
                        if (cOk) undoToken = cUndo
                        cOk to cMsg
                    }
                    else -> {
                        val (cOk, cMsg, cUndo) = executeAiAppCommandInternal(
                            cmd = cmd,
                            epoch = epoch,
                            autoExecuted = false,
                            confirmedByUser = true,
                            recordAudit = false
                        )
                        if (cOk) undoToken = cUndo
                        cOk to cMsg
                    }
                }

                val durMs = (System.nanoTime() - t0) / 1_000_000L
                val auditEpoch = if (cmd.target == AiAppCommandTarget.PROFILE_DELETE || cmd.target == AiAppCommandTarget.PROFILE_RESET_DATA) {
                    repo.currentProfileEpoch()
                } else epoch
                recordAiAudit(
                    subsystem = cmd.target.subsystem,
                    commandName = cmd.target.name,
                    targetLabel = cmd.payload.ifBlank { cmd.action }.take(60),
                    summary = msg,
                    success = ok,
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    autoExecuted = false,
                    requiresConfirm = true,
                    rollbackHint = cmd.rollbackHint.ifBlank { cls.defaultRollbackHint },
                    undoToken = if (ok) undoToken else "",
                    durationMs = durMs,
                    epoch = auditEpoch
                )
                _aiStatusNote.value = msg
                postToast(msg)
            } finally {
                if (appCommandJob === currentCoroutineContext()[Job]) {
                    appCommandJob = null
                    _appCommandBusy.value = false
                }
            }
        }
        appCommandJob?.cancel()
        appCommandJob = newJob
        newJob.start()
    }

    fun rejectHighRiskCommand(cmd: AiAppCommand) {
        val epoch = repo.currentProfileEpoch()
        repo.removePendingHighRiskCommand(cmd.id, expectedEpoch = epoch)
        recordAiAudit(
            subsystem = cmd.target.subsystem,
            commandName = cmd.target.name,
            targetLabel = cmd.payload.ifBlank { cmd.action }.take(60),
            summary = "Người dùng đã từ chối thao tác: ${cmd.description}",
            success = false,
            riskLevel = CommandRiskLevel.HIGH_IMPACT,
            autoExecuted = false,
            requiresConfirm = true,
            rollbackHint = cmd.rollbackHint,
            epoch = epoch
        )
        postToast("Đã bỏ qua thao tác '${AiCommandOsEngine.toPlainVietnameseAppCommandLabel(cmd)}'")
    }

    private suspend fun performRollbackByUndoToken(token: String, fallbackLabel: String = ""): Pair<Boolean, String> {
        val cmdKey = token.substringBefore(":")
        val arg = token.substringAfter(":", "")
        var undoOk = true
        var undoMsg = "Đã hoàn tác '${fallbackLabel.ifBlank { cmdKey }}'"
        when (cmdKey) {
            "AI_MODEL_SELECT" -> {
                if (arg.isNotBlank()) selectAiModelQuick(arg) else undoOk = false
            }
            "AI_MODEL_CONFIGURE" -> {
                val snap = aiConfigSnapshots.get(arg)
                if (snap != null &&
                    snap.sessionId == repo.sessionId &&
                    snap.profileId == repo.activeProfileId.value
                ) {
                    repo.updateAiConfig(snap.aiConfig)
                    updateAiAdvancedSettings(snap.advancedSettings)
                    aiConfigSnapshots.remove(arg)
                    undoMsg = "Đã khôi phục cấu hình AI & thông số trước đó"
                } else {
                    undoOk = false
                    undoMsg = "Không tìm thấy snapshot cấu hình AI ($arg) cho Profile/phiên hiện tại"
                }
            }
            "APP_SET_EXPERIENCE_MODE" -> {
                val m = runCatching { AppExperienceMode.valueOf(arg) }.getOrNull()
                if (m != null) {
                    setAppExperienceMode(m)
                    _uiEvents.tryEmit(AiUiEvent(experienceMode = m))
                } else undoOk = false
            }
            "APP_WATCHDOG_CONTROL" -> {
                val (ok, msg, _) = setServiceStateIdempotent("WATCHDOG", arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_COLLECTOR_CONTROL" -> {
                val (ok, msg, _) = setServiceStateIdempotent("COLLECTOR", arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_AI_OBSERVER_CONTROL" -> {
                val (ok, msg, _) = setServiceStateIdempotent("AI_OBSERVER", arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_SLA_MONITOR_CONTROL" -> {
                val (ok, msg, _) = setServiceStateIdempotent("SLA_MONITOR", arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_AUTO_PROFILE_SWITCH" -> {
                val (ok, msg, _) = setServiceStateIdempotent("AUTO_PROFILE_SWITCH", arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_THEME_CONTROL" -> {
                val (ok, msg, _) = setServiceStateIdempotent("DARK_THEME", arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_DLP_THRESHOLD" -> {
                val (ok, msg, _) = setServiceStateIdempotent("DLP_THRESHOLD", arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_VPN_CONTROL" -> {
                val (ok, msg, _) = controlVpnIdempotent(arg)
                undoOk = ok; undoMsg = msg
            }
            "APP_FIREWALL_RULE_ID" -> {
                val existing = repo.rules.value.firstOrNull { it.id == arg }
                if (existing != null) repo.deleteFirewallRule(existing.id) else undoOk = false
            }
            "APP_FIREWALL_RULE" -> {
                val existing = repo.rules.value.firstOrNull { it.id == arg || it.value.equals(arg, ignoreCase = true) }
                if (existing != null) repo.deleteFirewallRule(existing.id) else undoOk = false
            }
            "APP_FIREWALL_ENABLE" -> {
                undoOk = repo.setFirewallRuleEnabled(arg, true)
            }
            "APP_FIREWALL_DISABLE" -> {
                undoOk = repo.setFirewallRuleEnabled(arg, false)
            }
            "APP_FIREWALL_TOGGLE" -> {
                val existing = repo.rules.value.firstOrNull { it.id == arg }
                if (existing != null) repo.toggleFirewallRule(arg) else undoOk = false
            }
            "APP_SLA_TARGET" -> {
                val (ok, msg, _) = manageSlaTargetByAi(arg)
                undoOk = ok; undoMsg = msg
            }
            "PROFILE_SWITCH" -> {
                if (arg.isNotBlank()) {
                    val switched = switchNetworkProfileInternal(arg, callerJob = currentCoroutineContext()[Job])
                    if (switched != null) {
                        undoMsg = "Đã hoàn tác chuyển về Profile '${switched.name}'"
                    } else {
                        undoOk = false
                        undoMsg = "Không thể hoàn tác chuyển về Profile '$arg' (Profile không còn tồn tại)"
                    }
                } else {
                    undoOk = false
                }
            }
            "PROFILE_RENAME" -> {
                val pId = arg.substringBefore("::")
                val oldName = arg.substringAfter("::", "")
                if (pId.isNotBlank() && oldName.isNotBlank()) repo.renameProfile(pId, oldName) else undoOk = false
            }
            "DISABLE_SECURITY_SHIELD" -> {
                when (arg.uppercase()) {
                    "ALL" -> {
                        repo.setFlagSecure(true)
                        repo.setBiometricLock(true)
                    }
                    "BIOMETRIC" -> repo.setBiometricLock(true)
                    else -> repo.setFlagSecure(true)
                }
                undoMsg = "Đã khôi phục lá chắn bảo mật ($arg)"
            }
            "PLAYBOOK_MANAGE" -> {
                val subOp = arg.substringBefore(':').trim()
                val subArg = arg.substringAfter(':', "").trim()
                val (pOk, pMsg, _) = managePlaybookByAi(subOp, subArg, repo.currentProfileEpoch(), canMutate = true)
                undoOk = pOk
                undoMsg = pMsg
            }
            else -> {
                undoOk = false
                undoMsg = "Không thể hoàn tác tự động cho '$cmdKey'"
            }
        }
        return undoOk to undoMsg
    }

    fun undoAiCommandAuditEntry(entryId: String) {
        val entry = repo.aiCommandAuditLogs.value.firstOrNull { it.id == entryId } ?: return
        if (entry.undone || entry.undoToken.isBlank()) {
            postToast("Thao tác này không hỗ trợ hoàn tác 1 chạm: ${entry.rollbackHint}")
            return
        }
        viewModelScope.launch {
            val epoch = repo.currentProfileEpoch()
            val (undoOk, undoMsg) = performRollbackByUndoToken(entry.undoToken, entry.targetLabel)
            if (undoOk) {
                repo.markAiCommandAuditUndone(entryId, expectedEpoch = epoch)
                recordAiAudit(
                    subsystem = entry.subsystem,
                    commandName = "UNDO_${entry.commandName}",
                    targetLabel = entry.targetLabel,
                    summary = undoMsg,
                    success = true,
                    riskLevel = CommandRiskLevel.SAFE,
                    epoch = repo.currentProfileEpoch()
                )
            }
            postToast(undoMsg)
        }
    }

    private suspend fun executeConfirmedRouterHighRisk(
        cmd: AiAppCommand,
        epoch: Long
    ): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        if (epoch != repo.currentProfileEpoch()) {
            return@withContext false to "Profile mạng đã thay đổi — hủy thao tác Router rủi ro cao"
        }
        val activeProfId = repo.activeProfileId.value
        val gwIp = repo.localNetwork.value.gatewayIp.ifBlank { "192.168.1.1" }
        val gwUrl = "http://$gwIp"

        val router = when (val resolved = resolveConfirmedHighRiskRouter(cmd, repo.routers.value, activeProfId)) {
            is HighRiskRouterResolution.Rejected -> {
                return@withContext false to resolved.reason
            }
            is HighRiskRouterResolution.BrowserGuidanceOnly -> {
                val label = repo.routers.value.firstOrNull { it.id == cmd.targetRouterId }?.name ?: "Modem/Router ($gwIp)"
                _browserUrl.value = gwUrl
                if (cmd.target == AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE) {
                    _browserAiReply.value = "Bạn đã xác nhận đổi mật khẩu Wi-Fi. Hãy mở mục Wireless/Wi-Fi trên trang Modem đang hiển thị để điền mật khẩu mới và bấm Lưu."
                }
                _uiEvents.tryEmit(
                    AiUiEvent(
                        tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "MODEM_BROWSER" else "BROWSER",
                        browserUrl = gwUrl
                    )
                )
                // I2: Honest execution logging — browser guidance handoff NEVER records success=true!
                val note = "Đã mở trình duyệt quản trị để bạn thao tác thủ công — chưa thực thi qua API/SSH ($gwUrl)"
                repo.addRouterExecutionLog(label, "[CONFIRMED] ${cmd.target.labelVi}", false, note, cmd.rollbackHint, expectedEpoch = epoch)
                return@withContext false to note
            }
            is HighRiskRouterResolution.DirectRouter -> resolved.router
        }
        val label = router.name

        val hostOnly = router.urlOrHost
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore(":")
        val sshPort = if (router.connectorType == RouterConnectorType.SSH_CLI || router.connectorType == RouterConnectorType.OPENWRT_SSH) {
            router.port
        } else 22

        if (repo.aiAdvancedSettings.value.autoBackupBeforeRouterWrite) {
            val bkCmd = if (router.connectorType == RouterConnectorType.OPENWRT_SSH) "uci export" else "/export terse"
            runSuspendCatching {
                val bk = SshClientManager.executeCommand(hostOnly, sshPort, router.username, router.password, bkCmd)
                bk.getOrNull()?.takeIf { it.isNotBlank() }?.let { content ->
                    repo.addConfigBackup(hostOnly, router.name, "Auto-Backup trước ${cmd.target.name}", content, expectedEpoch = epoch)
                }
            }
        }

        if (epoch != repo.currentProfileEpoch()) {
            return@withContext false to "Profile mạng đã thay đổi trong lúc sao lưu — hủy thực thi lệnh Router"
        }

        val result: Result<String> = when (cmd.target) {
            AiAppCommandTarget.ROUTER_REBOOT -> when (router.connectorType) {
                RouterConnectorType.MIKROTIK_REST_HTTPS -> {
                    val restRes = MikroTikRestClient.executeConfirmedHighRiskAction(
                        router.urlOrHost, router.username, router.password,
                        AiAppCommandTarget.ROUTER_REBOOT, cmd.payload, router.allowSelfSignedLan,
                        pinnedCertSha256 = router.pinnedCertSha256
                    )
                    if (restRes.isSuccess) restRes
                    else runSuspendCatching {
                        SshClientManager.executeCommand(hostOnly, 22, router.username, router.password, "/system reboot").getOrThrow()
                    }
                }
                RouterConnectorType.MIKROTIK_BINARY_API ->
                    MikroTikApiClient.executeRawApiCommand(
                        hostOnly, router.port, router.username, router.password,
                        router.port == 8729, listOf("/system/reboot"), router.allowSelfSignedLan,
                        pinnedCertSha256 = router.pinnedCertSha256
                    ).map { "Đã gửi lệnh khởi động lại (/system/reboot) qua MikroTik Binary API!" }
                RouterConnectorType.SSH_CLI ->
                    SshClientManager.executeCommand(hostOnly, router.port, router.username, router.password, "/system reboot")
                        .map { "Đã gửi lệnh khởi động lại (/system reboot) qua SSH trên ${router.name}" }
                RouterConnectorType.OPENWRT_SSH ->
                    SshClientManager.executeCommand(hostOnly, router.port, router.username, router.password, "reboot")
                        .map { "Đã gửi lệnh khởi động lại (reboot) qua OpenWrt SSH trên ${router.name}" }
                else -> Result.failure(IllegalStateException("Connector không hỗ trợ reboot trực tiếp"))
            }

            AiAppCommandTarget.ROUTER_FACTORY_RESET -> when (router.connectorType) {
                RouterConnectorType.MIKROTIK_REST_HTTPS ->
                    MikroTikRestClient.executeConfirmedHighRiskAction(
                        router.urlOrHost, router.username, router.password,
                        AiAppCommandTarget.ROUTER_FACTORY_RESET, cmd.payload, router.allowSelfSignedLan,
                        pinnedCertSha256 = router.pinnedCertSha256
                    )
                RouterConnectorType.MIKROTIK_BINARY_API ->
                    MikroTikApiClient.executeRawApiCommand(
                        hostOnly, router.port, router.username, router.password,
                        router.port == 8729, listOf("/system/reset-configuration"), router.allowSelfSignedLan,
                        pinnedCertSha256 = router.pinnedCertSha256
                    ).map { "Đã gửi lệnh reset cài đặt gốc qua MikroTik Binary API!" }
                RouterConnectorType.SSH_CLI ->
                    SshClientManager.executeCommand(hostOnly, router.port, router.username, router.password, "/system reset-configuration no-defaults=yes")
                        .map { "Đã gửi lệnh khôi phục cài đặt gốc qua SSH trên ${router.name}" }
                RouterConnectorType.OPENWRT_SSH ->
                    SshClientManager.executeCommand(hostOnly, router.port, router.username, router.password, "firstboot -y && reboot")
                        .map { "Đã gửi lệnh firstboot -y && reboot qua OpenWrt SSH trên ${router.name}" }
                else -> Result.failure(IllegalStateException("Connector không hỗ trợ factory reset trực tiếp"))
            }

            AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> {
                val hasScope = cmd.payload.contains("::")
                val scopeName = if (hasScope) cmd.payload.substringBefore("::").trim() else ""
                val newPass = (if (hasScope) cmd.payload.substringAfter("::") else cmd.payload).trim()
                if (newPass.length !in 8..63 || newPass.any { it == '\r' || it == '\n' }) {
                    Result.failure(IllegalArgumentException("Mật khẩu Wi-Fi WPA2/WPA3 phải dài từ 8 đến 63 ký tự và không chứa xuống dòng"))
                } else {
                    when (router.connectorType) {
                        RouterConnectorType.MIKROTIK_REST_HTTPS ->
                            MikroTikRestClient.executeConfirmedHighRiskAction(
                                router.urlOrHost, router.username, router.password,
                                AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE, cmd.payload, router.allowSelfSignedLan,
                                pinnedCertSha256 = router.pinnedCertSha256
                            )
                        RouterConnectorType.SSH_CLI -> runSuspendCatching {
                            val safePass = RouterAutomationEngine.sanitizeQuotedCliValue(newPass, "wifiPassword")
                            val finder = if (scopeName.isNotBlank()) {
                                val safeScope = RouterAutomationEngine.sanitizeCliToken(scopeName, "securityProfile")
                                "name=$safeScope"
                            } else "default=yes"
                            SshClientManager.executeCommand(
                                hostOnly, router.port, router.username, router.password,
                                "/interface wireless security-profiles set [find $finder] wpa2-pre-shared-key=\"$safePass\""
                            ).getOrThrow()
                            "Đã đổi mật khẩu Wi-Fi trên ${router.name} qua SSH!"
                        }
                        RouterConnectorType.OPENWRT_SSH -> runSuspendCatching {
                            val safePass = RouterAutomationEngine.sanitizeQuotedCliValue(newPass, "wifiPassword")
                            val sqEscaped = safePass.replace("'", "'\\''")
                            SshClientManager.executeCommand(
                                hostOnly, router.port, router.username, router.password,
                                "uci set wireless.@wifi-iface[0].key='$sqEscaped' && uci commit wireless && wifi reload"
                            ).getOrThrow()
                            "Đã đổi mật khẩu Wi-Fi OpenWrt qua SSH & tải lại sóng Wi-Fi!"
                        }
                        else -> Result.failure(IllegalStateException("Không hỗ trợ đổi mật khẩu Wi-Fi trực tiếp trên connector này"))
                    }
                }
            }

            else -> Result.failure(IllegalArgumentException("Không hỗ trợ thao tác ${cmd.target.name}"))
        }

        result.fold(
            onSuccess = { out ->
                repo.addRouterExecutionLog(label, "[CONFIRMED] ${cmd.target.labelVi}", true, out, cmd.rollbackHint, expectedEpoch = epoch)
                true to out
            },
            onFailure = { err ->
                val errMsg = err.message ?: "Lỗi thực thi thao tác rủi ro cao trên Router"
                repo.addRouterExecutionLog(label, "[CONFIRMED] ${cmd.target.labelVi}", false, errMsg, cmd.rollbackHint, expectedEpoch = epoch)
                false to errMsg
            }
        )
    }

    private fun executeAiAppModelConfigure(
        rawSpec: String,
        confirmedByUser: Boolean = false
    ): Triple<Boolean, String, String> {
        val prevCfg = repo.aiConfig.value
        val prevAdv = repo.aiAdvancedSettings.value
        val res = applyAiModelConfigureSpec(prevCfg, prevAdv, rawSpec, confirmedByUser = confirmedByUser)
        if (!res.ok) {
            return Triple(false, res.message, "")
        }
        var undoTok = ""
        if (res.changed) {
            val snapId = UUID.randomUUID().toString().take(8)
            aiConfigSnapshots.put(
                snapId,
                AiConfigSnapshot(
                    profileId = repo.activeProfileId.value,
                    sessionId = repo.sessionId,
                    aiConfig = prevCfg,
                    advancedSettings = prevAdv
                )
            )
            undoTok = "AI_MODEL_CONFIGURE:$snapId"
        }
        if (res.nextConfig != prevCfg) {
            repo.updateAiConfig(res.nextConfig)
        }
        if (res.nextAdvanced != prevAdv) {
            updateAiAdvancedSettings(res.nextAdvanced)
        }
        return Triple(true, res.message, undoTok)
    }

    private fun parseBooleanSetting(raw: String): Boolean? = when (raw.trim().lowercase()) {
        "true", "1", "on", "yes", "bat", "bật" -> true
        "false", "0", "off", "no", "tat", "tắt" -> false
        else -> null
    }

    private fun navigateByAi(
        rawTarget: String,
        subTabArg: String?,
        browserUrlArg: String? = null
    ): Pair<Boolean, String> {
        val rawUrl = browserUrlArg?.trim().orEmpty()
        if (rawUrl.isNotBlank() && !WebViewAiBridge.isAllowlistedBrowserUrl(rawUrl, _browserUrl.value)) {
            return false to "Từ chối điều hướng URL ngoài phạm vi mạng nội bộ/LAN: $rawUrl"
        }
        val norm = rawTarget.trim().uppercase()
        val parsedSub = subTabArg?.trim()?.toIntOrNull()
        val isSimple = repo.appMode.value == AppExperienceMode.SIMPLE
        var resolvedUrl: String? = null
        val (tabName, subTab) = when (norm) {
            "HOME" -> if (isSimple) "HOME" to null else "AI_SOC" to (parsedSub ?: 0)
            "MODEM_BROWSER", "BROWSER" -> {
                if (rawUrl.isNotBlank()) {
                    resolvedUrl = rawUrl
                    _browserUrl.value = rawUrl
                }
                (if (isSimple) "MODEM_BROWSER" else "BROWSER") to null
            }
            "DEVICES" -> "DEVICES" to null
            "SETTINGS" -> if (isSimple) "SETTINGS" to null else "WAN_TOOLS" to 0
            "AI_SOC", "AI_SIMPLE" -> (if (isSimple) "HOME" else "AI_SOC") to (parsedSub ?: 0)
            "AI_CONSOLE", "CONSOLE" -> {
                if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO)
                "AI_SOC" to 1
            }
            "DASHBOARD", "NOC" -> {
                if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO)
                "DASHBOARD" to (parsedSub ?: 0)
            }
            "PACKETS", "FIREWALL", "IDS", "DPI" -> {
                if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO)
                "DASHBOARD" to 1
            }
            "WAN_TOOLS" -> {
                if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO)
                "WAN_TOOLS" to (parsedSub ?: 0)
            }
            "WAN", "SPEED" -> {
                if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO)
                "WAN_TOOLS" to 1
            }
            "TOOLBOX", "TOOLS" -> {
                if (isSimple) repo.setAppMode(AppExperienceMode.IT_PRO)
                "WAN_TOOLS" to 2
            }
            else -> return false to "Màn hình điều hướng không hợp lệ: '$rawTarget'"
        }
        _uiEvents.tryEmit(AiUiEvent(tabName = tabName, subTab = subTab, browserUrl = resolvedUrl))
        return true to "Đã mở màn hình $tabName${if (subTab != null) " (tab #$subTab)" else ""}"
    }

    private fun controlVpnIdempotent(rawAction: String): Triple<Boolean, String, String> {
        val up = rawAction.trim().uppercase()
        return when {
            up == "START" || up == "ON" -> {
                if (repo.vpnRunning.value) {
                    Triple(true, "DPI Firewall VPN Shield đã đang bật.", "")
                } else {
                    val prep = VpnService.prepare(getApplication())
                    if (prep != null) {
                        _uiEvents.tryEmit(AiUiEvent(requestVpnConsent = true, desiredVpnMode = repo.vpnMode.value))
                        Triple(true, "Đã mở hộp thoại xin quyền VPN OS — vui lòng bấm Cho phép để kích hoạt lá chắn DPI.", "")
                    } else {
                        startVpnService()
                        Triple(true, "Đã bật DPI Firewall VPN Shield.", "APP_VPN_CONTROL:STOP")
                    }
                }
            }
            up == "STOP" || up == "OFF" -> {
                if (!repo.vpnRunning.value) {
                    Triple(true, "DPI Firewall VPN Shield đã đang tắt.", "")
                } else {
                    stopVpnService()
                    Triple(true, "Đã tắt DPI Firewall VPN Shield.", "APP_VPN_CONTROL:START")
                }
            }
            up.startsWith("MODE:") || up == "FULL_DPI" || up == "DNS_GUARD" -> {
                val prev = repo.vpnMode.value
                val nextMode = if (up.contains("DNS_GUARD")) VpnInspectionMode.DNS_GUARD else VpnInspectionMode.FULL_DPI
                setVpnModeAndNotify(nextMode)
                val undo = if (prev != nextMode) "APP_VPN_CONTROL:MODE:${prev.name}" else ""
                Triple(true, "Đã đặt chế độ VPN sang ${nextMode.labelVi}.", undo)
            }
            up.startsWith("PCAP:") || up.startsWith("PCAP_") -> {
                val wantOn = up.endsWith("ON") || up.endsWith("TRUE")
                if (wantOn && !repo.vpnRunning.value) {
                    Triple(false, "Cần bật DPI Firewall VPN trước khi ghi gói tin .pcap.", "")
                } else if (repo.pcapRecording.value == wantOn) {
                    Triple(true, "Ghi gói tin .pcap đã ở trạng thái ${if (wantOn) "BẬT" else "TẮT"}.", "")
                } else {
                    togglePcapRecording()
                    Triple(true, "Đã ${if (wantOn) "bật" else "tắt"} ghi gói tin .pcap.", "APP_VPN_CONTROL:PCAP:${if (wantOn) "OFF" else "ON"}")
                }
            }
            else -> Triple(false, "Tham số VPN không hợp lệ: '$rawAction' (hỗ trợ START, STOP, MODE:FULL_DPI, MODE:DNS_GUARD, PCAP:ON, PCAP:OFF)", "")
        }
    }

    private fun setServiceStateIdempotent(serviceKey: String, rawValue: String): Triple<Boolean, String, String> {
        val key = serviceKey.trim().uppercase().substringBefore(":")
        val inlineArg = serviceKey.trim().substringAfter(":", "").takeIf { serviceKey.contains(":") }
        val valClean = (inlineArg ?: rawValue).trim()
        val valUp = valClean.uppercase()
        val wantOn = when (valUp) {
            "ON", "START", "TRUE", "1", "ENABLE" -> true
            "OFF", "STOP", "FALSE", "0", "DISABLE" -> false
            "DARK" -> if (key == "DARK_THEME") true else null
            "LIGHT" -> if (key == "DARK_THEME") false else null
            else -> null
        }

        val ctx = getApplication<Application>()
        return when (key) {
            "WATCHDOG" -> {
                val target = wantOn ?: return Triple(false, "WATCHDOG cần ON hoặc OFF", "")
                if (repo.watchdogRunning.value == target) {
                    Triple(true, "Watchdog 24/7 đã ở trạng thái ${if (target) "BẬT" else "TẮT"}.", "")
                } else {
                    val res = runCatching {
                        if (target) {
                            val intent = Intent(ctx, BackgroundWatchdogService::class.java).apply {
                                action = BackgroundWatchdogService.ACTION_START
                            }
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ctx.startForegroundService(intent) else ctx.startService(intent)
                        } else {
                            ctx.stopService(Intent(ctx, BackgroundWatchdogService::class.java))
                            repo.setWatchdogRunning(false)
                        }
                    }
                    if (res.isSuccess) {
                        Triple(true, "Đã ${if (target) "bật" else "tắt"} Watchdog 24/7.", "APP_WATCHDOG_CONTROL:${if (target) "OFF" else "ON"}")
                    } else {
                        Triple(false, "Không thể đổi trạng thái Watchdog: ${res.exceptionOrNull()?.message}", "")
                    }
                }
            }
            "COLLECTOR" -> {
                val target = wantOn ?: return Triple(false, "COLLECTOR cần ON hoặc OFF", "")
                if (repo.collectorRunning.value == target) {
                    Triple(true, "Syslog/NetFlow Collector đã ở trạng thái ${if (target) "BẬT" else "TẮT"}.", "")
                } else {
                    val res = runCatching {
                        if (target) {
                            val intent = Intent(ctx, TelemetryCollectorService::class.java).apply {
                                action = TelemetryCollectorService.ACTION_START
                            }
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ctx.startForegroundService(intent) else ctx.startService(intent)
                        } else {
                            ctx.stopService(Intent(ctx, TelemetryCollectorService::class.java))
                            repo.setCollectorRunning(false, "Syslog UDP:${TelemetryCollectorService.SYSLOG_PORT} • NetFlow UDP:${TelemetryCollectorService.NETFLOW_PORT} (Tắt)")
                        }
                    }
                    if (res.isSuccess) {
                        Triple(true, "Đã ${if (target) "bật" else "tắt"} Syslog/NetFlow Collector.", "APP_COLLECTOR_CONTROL:${if (target) "OFF" else "ON"}")
                    } else {
                        Triple(false, "Không thể đổi trạng thái Collector: ${res.exceptionOrNull()?.message}", "")
                    }
                }
            }
            "AI_OBSERVER" -> {
                val target = wantOn ?: return Triple(false, "AI_OBSERVER cần ON hoặc OFF", "")
                if (target && !repo.aiConfig.value.isConfigured) {
                    return Triple(false, "Cần nhập API Key AI trước khi bật AI Tự động quan sát nền.", "")
                }
                val cur = repo.aiAutoObserver.value
                if (cur.enabled == target) {
                    Triple(true, "AI Tự động quan sát nền đã ở trạng thái ${if (target) "BẬT" else "TẮT"}.", "")
                } else {
                    repo.updateAiAutoObserver(cur.copy(enabled = target))
                    if (target && !repo.watchdogRunning.value) {
                        runCatching {
                            val intent = Intent(ctx, BackgroundWatchdogService::class.java).apply {
                                action = BackgroundWatchdogService.ACTION_START
                            }
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ctx.startForegroundService(intent) else ctx.startService(intent)
                        }
                    }
                    Triple(true, "Đã ${if (target) "bật" else "tắt"} AI Tự động quan sát nền.", "APP_AI_OBSERVER_CONTROL:${if (target) "OFF" else "ON"}")
                }
            }
            "SLA_MONITOR" -> {
                val target = wantOn ?: return Triple(false, "SLA_MONITOR cần ON hoặc OFF", "")
                if (_slaMonitoring.value == target) {
                    Triple(true, "SLA Ping Monitor đã ở trạng thái ${if (target) "BẬT" else "TẮT"}.", "")
                } else {
                    toggleSlaMonitor()
                    Triple(true, "Đã ${if (target) "bật" else "tắt"} đo SLA Ping liên tục.", "APP_SLA_MONITOR_CONTROL:${if (target) "OFF" else "ON"}")
                }
            }
            "AUTO_PROFILE_SWITCH" -> {
                val target = wantOn ?: return Triple(false, "AUTO_PROFILE_SWITCH cần ON hoặc OFF", "")
                val prev = repo.autoProfileSwitchEnabled.value
                repo.setAutoProfileSwitch(target)
                val undo = if (prev != target) "APP_AUTO_PROFILE_SWITCH:${if (prev) "ON" else "OFF"}" else ""
                Triple(true, "Đã ${if (target) "bật" else "tắt"} Tự động chuyển Profile khi đổi mạng.", undo)
            }
            "DARK_THEME" -> {
                val target = wantOn ?: return Triple(false, "DARK_THEME cần DARK/ON hoặc LIGHT/OFF", "")
                val prev = repo.darkTheme.value
                repo.setDarkTheme(target)
                val undo = if (prev != target) "APP_THEME_CONTROL:${if (prev) "DARK" else "LIGHT"}" else ""
                Triple(true, "Đã chuyển giao diện sang chế độ ${if (target) "Tối (Dark)" else "Sáng (Light)"}.", undo)
            }
            "DLP_THRESHOLD" -> {
                val mb = valClean.removeSuffix("MB").removeSuffix("mb").trim().toIntOrNull()
                if (mb == null || mb !in 1..2048) {
                    Triple(false, "Ngưỡng DLP phải là số nguyên từ 1 đến 2048 MB (nhận được '$valClean')", "")
                } else {
                    val prev = repo.dlpThresholdMb.value
                    repo.setDlpThresholdMb(mb)
                    Triple(true, "Đã đặt ngưỡng cảnh báo DLP = $mb MB.", "APP_DLP_THRESHOLD:$prev")
                }
            }
            else -> Triple(false, "Dịch vụ không được hỗ trợ: '$serviceKey'", "")
        }
    }

    private fun manageSlaTargetByAi(rawSpec: String): Triple<Boolean, String, String> {
        val clean = rawSpec.trim()
        val up = clean.uppercase()
        return when {
            up.startsWith("ADD:") -> {
                val rest = clean.substringAfter(":")
                val parts = rest.split(":", "|")
                val label = if (parts.size >= 2) parts[0].trim() else rest.trim()
                val host = if (parts.size >= 2) parts[1].trim() else rest.trim()
                if (host.isBlank() || host.startsWith("-") || host.any { it.isWhitespace() || it in ";|&`$" }) {
                    Triple(false, "Host SLA không hợp lệ: '$host'", "")
                } else if (repo.pingTargets.value.any { it.host.equals(host, ignoreCase = true) }) {
                    Triple(true, "Mục tiêu SLA '$host' đã có trong danh sách.", "")
                } else {
                    addCustomSlaTarget(label.ifBlank { host }, host)
                    Triple(true, "Đã thêm mục tiêu đo SLA: $label ($host)", "APP_SLA_TARGET:REMOVE:$host")
                }
            }
            up.startsWith("REMOVE:") -> {
                val host = clean.substringAfter(":").trim()
                val existing = repo.pingTargets.value.firstOrNull { it.host.equals(host, ignoreCase = true) }
                if (existing == null) {
                    Triple(false, "Không thấy mục tiêu SLA '$host'", "")
                } else {
                    removeCustomSlaTarget(existing.host)
                    Triple(true, "Đã xóa mục tiêu SLA: ${existing.host}", "APP_SLA_TARGET:ADD:${existing.label}:${existing.host}")
                }
            }
            else -> Triple(false, "Cú pháp APP_SLA_TARGET: ADD:<Nhan>:<host> hoặc REMOVE:<host>", "")
        }
    }

    private suspend fun executeVpsCommandByAi(
        rawOp: String,
        canMutate: Boolean,
        epoch: Long = repo.currentProfileEpoch()
    ): Pair<Boolean, String> {
        val op = rawOp.trim().uppercase()
        val cfg = repo.vpsConfig.value
        return when (op) {
            "TEST_HEALTH", "HEALTH", "TEST" -> {
                val res = VpsSyncClient.testHealth(cfg)
                if (epoch == repo.currentProfileEpoch()) _vpsStatusNote.value = res.message
                res.ok to res.message
            }
            "PUSH_SNAPSHOT", "PUSH", "SYNC" -> {
                if (!canMutate) return false to "Chế độ Chỉ tư vấn: không tự đẩy snapshot lên VPS"
                val corr = withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = epoch) }
                val res = VpsSyncClient.pushRedactedTelemetry(
                    config = cfg,
                    siteName = repo.activeSite()?.name.orEmpty(),
                    localNet = repo.localNetwork.value,
                    wan = repo.wanTelemetry.value,
                    correlation = corr,
                    devices = repo.devices.value,
                    alerts = repo.alerts.value,
                    wifiScan = repo.wifiScan.value,
                    networkProfileId = repo.activeProfileId.value,
                    networkKey = repo.currentNetworkKey.value
                )
                // I5: Re-read repo.vpsConfig.value after await — never resurrect wiped apiToken!
                val latestVps = repo.vpsConfig.value
                if (canCommitPostAwaitVpsConfig(latestVps)) {
                    repo.updateVpsConfig(latestVps.copy(lastSyncMs = System.currentTimeMillis(), lastSyncStatus = res.message))
                }
                if (epoch == repo.currentProfileEpoch()) _vpsStatusNote.value = res.message
                res.ok to res.message
            }
            "PULL_POLICY", "PULL" -> {
                if (!canMutate) return false to "Chế độ Chỉ tư vấn: không tự kéo & áp dụng policy từ VPS"
                val res = VpsSyncClient.pullFirewallPolicy(cfg)
                var addedCount = 0
                if (res.ok && epoch == repo.currentProfileEpoch()) {
                    res.pulledRules.forEach { r ->
                        if (repo.addFirewallRule(r.type, r.value, r.reason, expectedEpoch = epoch)) addedCount++
                    }
                }
                if (epoch == repo.currentProfileEpoch()) _vpsStatusNote.value = res.message
                res.ok to "${res.message} (thêm mới $addedCount luật)"
            }
            "CHECK_OTA", "OTA" -> {
                val url = cfg.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }
                val res = OtaUpdater.checkForUpdate(url)
                _otaStatus.value = res.statusMessage
                _otaUpdateInfo.value = if (res.hasUpdate) res.info else null
                true to res.statusMessage
            }
            else -> false to "Lệnh APP_VPS_SYNC không hợp lệ: '$rawOp' (hỗ trợ TEST_HEALTH, PUSH_SNAPSHOT, PULL_POLICY, CHECK_OTA)"
        }
    }

    private suspend fun manageProfileByAi(rawSpec: String, epoch: Long, canMutate: Boolean): Triple<Boolean, String, String> {
        val clean = rawSpec.trim()
        val up = clean.uppercase()
        if (up == "LIST" || clean.isBlank()) {
            val activeId = repo.activeProfileId.value
            val txt = buildString {
                appendLine("Danh sách Network Profile (${repo.networkProfiles.value.size}):")
                repo.networkProfiles.value.forEach { p ->
                    val marker = if (p.id == activeId) " [ĐANG DÙNG]" else ""
                    appendLine("- ${p.name} (id=${p.id})$marker | key=${p.networkKey.ifBlank { "-" }} | thiết bị=${p.devices.size} | cảnh báo=${p.alerts.size}")
                }
            }.trim()
            return Triple(true, txt, "")
        }
        if (up.startsWith("DELETE") || up.startsWith("RESET")) {
            val targetEnum = if (up.startsWith("DELETE")) AiAppCommandTarget.PROFILE_DELETE else AiAppCommandTarget.PROFILE_RESET_DATA
            val payloadArg = clean.substringAfter(":", "").trim()
            val queued = stampCommandIdentity(
                AiAppCommand(
                    id = "cmd-${UUID.randomUUID().toString().take(8)}",
                    target = targetEnum,
                    action = if (up.startsWith("DELETE")) "DELETE" else "RESET",
                    payload = payloadArg,
                    description = if (targetEnum == AiAppCommandTarget.PROFILE_DELETE) "Xóa Network Profile '$payloadArg'" else "Xóa sạch dữ liệu mạng của Profile hiện tại",
                    rollbackHint = "Không thể tự khôi phục sau khi xóa",
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    requiresExplicitConfirm = true,
                    safetyReason = "Thao tác xóa/reset Profile bắt buộc người dùng bấm xác nhận."
                ),
                epoch = epoch
            )
            repo.enqueuePendingHighRiskCommand(queued, expectedEpoch = epoch)
            return Triple(false, "Thao tác '${targetEnum.labelVi}' có rủi ro cao — đã đưa vào cổng chờ xác nhận!", "")
        }
        if (!canMutate) {
            return Triple(false, "Chế độ Chỉ tư vấn: không tự thay đổi Network Profile", "")
        }
        val caller = currentCoroutineContext()[Job]
        return profileMutationMutex.withLock {
            when {
                up.startsWith("SWITCH:") -> {
                    val query = clean.substringAfter(":").trim()
                    val target = repo.networkProfiles.value.firstOrNull {
                        it.id == query || it.name.equals(query, ignoreCase = true)
                    } ?: return@withLock Triple(false, "Không tìm thấy Profile '$query'", "")
                    val prevId = repo.activeProfileId.value
                    val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                    runLocalProfileMutation {
                        val switched = repo.switchToProfile(target.id)
                            ?: return@runLocalProfileMutation Triple(false, "Không thể chuyển sang Profile '$query'", "")
                        val nextEpoch = repo.currentProfileEpoch()
                        withContext(Dispatchers.Main.immediate) {
                            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                            initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = nextEpoch)
                        }
                        Triple(true, "Đã chuyển sang Profile '${switched.name}' (${switched.devices.size} thiết bị).", if (prevId.isNotBlank()) "PROFILE_SWITCH:$prevId" else "")
                    }
                }
                up.startsWith("CREATE:") -> {
                    val name = clean.substringAfter(":").trim().ifBlank { "Profile AI mới" }
                    val prevId = repo.activeProfileId.value
                    val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                    runLocalProfileMutation {
                        val created = repo.createNewProfile(name, bindCurrentNetwork = true, liveSnapshot = snap)
                        val nextEpoch = repo.currentProfileEpoch()
                        withContext(Dispatchers.Main.immediate) {
                            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                            initDefaultSlaTargets(snap, forceReplaceDefaults = true, expectedEpoch = nextEpoch)
                        }
                        Triple(true, "Đã tạo Profile mới sạch trắng '${created.name}' (id=${created.id}).", if (prevId.isNotBlank()) "PROFILE_SWITCH:$prevId" else "")
                    }
                }
                up.startsWith("RENAME:") -> {
                    val arg = clean.substringAfter(":").trim()
                    val targetId = if (arg.contains("::")) arg.substringBefore("::").trim() else repo.activeProfileId.value
                    val newName = (if (arg.contains("::")) arg.substringAfter("::") else arg).trim()
                    val oldName = repo.networkProfiles.value.firstOrNull { it.id == targetId }?.name.orEmpty()
                    if (repo.renameProfile(targetId, newName)) {
                        val undo = if (oldName.isNotBlank()) "PROFILE_RENAME:$targetId::$oldName" else ""
                        Triple(true, "Đã đổi tên Profile thành '$newName'.", undo)
                    } else {
                        Triple(false, "Không thể đổi tên Profile '$targetId' thành '$newName'", "")
                    }
                }
                up.startsWith("BIND_CURRENT") -> {
                    val targetId = clean.substringAfter(":", "").trim().ifBlank { repo.activeProfileId.value }
                    val prevProfileId = repo.activeProfileId.value
                    val prevEpoch = repo.currentProfileEpoch()
                    runLocalProfileMutation {
                        val bound = repo.bindCurrentNetworkToProfile(targetId)
                        if (bound != null) {
                            val nextEpoch = repo.currentProfileEpoch()
                            if (repo.activeProfileId.value != prevProfileId || nextEpoch != prevEpoch) {
                                withContext(Dispatchers.Main.immediate) {
                                    handleProfileTransition(repo.localNetwork.value, cancelRefreshJob = true, callerJob = caller)
                                    initDefaultSlaTargets(repo.localNetwork.value, forceReplaceDefaults = true, expectedEpoch = nextEpoch)
                                }
                            }
                            Triple(true, "Đã gắn mạng hiện tại vào Profile '${bound.name}'.", "")
                        } else {
                            Triple(false, "Cần kết nối mạng và chọn Profile hợp lệ để gắn.", "")
                        }
                    }
                }
                else -> Triple(false, "Tham số APP_PROFILE_MANAGE: LIST, SWITCH:<id/tên>, CREATE:<tên>, RENAME:<tên>, BIND_CURRENT", "")
            }
        }
    }

    private fun manageSiteByAi(rawSpec: String, canMutate: Boolean): Pair<Boolean, String> {
        val clean = rawSpec.trim()
        val up = clean.uppercase()
        if (up == "LIST" || clean.isBlank()) {
            val activeId = repo.activeSiteId.value
            val txt = buildString {
                appendLine("Danh sách Company Site (${repo.sites.value.size}):")
                repo.sites.value.forEach { s ->
                    val marker = if (s.id == activeId) " [ĐANG CHỌN]" else ""
                    appendLine("- ${s.name} (id=${s.id})$marker | SSID=${s.expectedSsid.ifBlank { "-" }} | GW=${s.expectedGatewayIp.ifBlank { "-" }}")
                }
            }.trim()
            return true to txt
        }
        if (!canMutate) return false to "Chế độ Chỉ tư vấn: không tự chỉnh sửa Company Site"
        return when {
            up.startsWith("CREATE:") -> {
                val body = clean.substringAfter(":")
                val parts = if (body.contains("::")) body.split("::") else body.split("|")
                val name = parts.getOrNull(0)?.trim().orEmpty()
                if (name.isBlank()) return false to "Thiếu tên Site công ty"
                val ssid = parts.getOrNull(1)?.trim().orEmpty().ifBlank { repo.localNetwork.value.wifiSsid }
                val gw = parts.getOrNull(2)?.trim().orEmpty().ifBlank { repo.localNetwork.value.gatewayIp }
                val site = CompanySiteProfile(
                    id = "",
                    name = name,
                    expectedSsid = ssid,
                    expectedBssid = repo.localNetwork.value.wifiBssid,
                    expectedGatewayIp = gw,
                    expectedSubnetCidr = repo.localNetwork.value.subnetCidr
                )
                repo.saveCompanySite(site)
                true to "Đã tạo & kích hoạt Company Site '$name' (SSID=$ssid, GW=$gw)"
            }
            up.startsWith("SELECT:") -> {
                val query = clean.substringAfter(":").trim()
                val found = repo.sites.value.firstOrNull {
                    it.id == query || it.name.equals(query, ignoreCase = true)
                } ?: return false to "Không tìm thấy Company Site '$query'"
                repo.selectCompanySite(found.id)
                true to "Đã chọn Company Site '${found.name}'"
            }
            else -> false to "Cú pháp APP_SITE_MANAGE: LIST | CREATE:<tên>::<ssid>::<gw> | SELECT:<id_hoặc_tên>"
        }
    }

    private fun openModemBrowserByAi(rawUrlOrGateway: String): Pair<Boolean, String> {
        val raw = rawUrlOrGateway.trim()
        val gw = repo.localNetwork.value.gatewayIp.ifBlank { "192.168.1.1" }
        val targetUrl = when {
            raw.isBlank() || raw.equals("gateway", true) || raw.equals("open", true) -> "http://$gw"
            raw.startsWith("http://", true) || raw.startsWith("https://", true) -> raw
            raw.contains("://") || raw.startsWith("javascript:", true) || raw.startsWith("file:", true) ||
                raw.startsWith("data:", true) || raw.startsWith("vbscript:", true) -> raw
            else -> "http://$raw"
        }
        if (!WebViewAiBridge.isAllowlistedBrowserUrl(targetUrl, _browserUrl.value)) {
            return false to "Từ chối mở URL ngoài phạm vi mạng nội bộ/LAN: $targetUrl"
        }
        _browserUrl.value = targetUrl
        val tabName = if (repo.appMode.value == AppExperienceMode.SIMPLE) "MODEM_BROWSER" else "BROWSER"
        _uiEvents.tryEmit(AiUiEvent(tabName = tabName, browserUrl = targetUrl))
        return true to "Đã mở Trình duyệt Quản trị Modem/Router tại $targetUrl"
    }

    private suspend fun inspectModemWebByAi(): Pair<Boolean, String> {
        val dom = _browserLastSnapshot.value
        if (dom != null && dom.url.isNotBlank()) {
            val txt = buildString {
                appendLine("=== DOM TRANG WEB MODEM ĐANG MỞ (ĐÃ ẨN MẬT KHẨU) ===")
                appendLine("URL: ${dom.url} | Title: ${dom.title}")
                if (dom.headings.isNotEmpty()) appendLine("Menu/Headings: ${dom.headings.take(15).joinToString(" | ")}")
                if (dom.inputs.isNotEmpty()) appendLine("Inputs (${dom.inputs.size}): ${dom.inputs.take(20).joinToString("; ")}")
                if (dom.buttons.isNotEmpty()) appendLine("Buttons (${dom.buttons.size}): ${dom.buttons.take(20).joinToString("; ")}")
                if (dom.visibleText.isNotBlank()) appendLine("VisibleText: ${dom.visibleText.take(1200)}")
            }.trim()
            return true to txt
        }
        val snap = repo.localNetwork.value
        val gw = snap.gatewayIp.trim()
        if (gw.isBlank() || snap.transportType.equals("CELLULAR", ignoreCase = true)) {
            return true to "Trình duyệt Modem đang đóng và thiết bị chưa kết nối Wi-Fi/LAN có Gateway. Có thể mở trình duyệt bằng APP_OPEN_MODEM_BROWSER."
        }
        val httpId = DeviceFingerprintEngine.probeHttpIdentity(gw, 80)
        val gwSig = DeepNetworkForensicsEngine.probeGatewayHardwareSignature(gw)
        val txt = buildString {
            appendLine("Trình duyệt Web Modem hiện đang ĐÓNG (chưa có DOM WebView). Kết quả dò HTTP identity trực tiếp từ Gateway $gw:")
            appendLine("- HTTP/80: title='${httpId?.title.orEmpty().ifBlank { gwSig.httpTitle }}', server='${httpId?.serverHeader.orEmpty().ifBlank { gwSig.httpServer }}', realm='${httpId?.authRealm.orEmpty()}', basicAuth=${httpId?.usesCleartextBasicAuth ?: gwSig.httpCleartextBasicAuth}")
            appendLine("- Hardware: vendor='${gwSig.vendor.ifBlank { "-" }}', model='${gwSig.modelHint.ifBlank { "-" }}', ports=${gwSig.openMgmtPorts}, tr069=${gwSig.tr069Exposed}, upnp=${gwSig.upnpExposed}")
            append("- Gợi ý: Gọi [AI_TOOL:APP_OPEN_MODEM_BROWSER|http://$gw] hoặc xuất [APP_CMD:APP_OPEN_MODEM_BROWSER|OPEN|http://$gw|Mở trang quản trị Modem|Đóng trình duyệt] để đọc DOM đầy đủ.")
        }
        return true to txt
    }

    /**
     * Executes a single live ReAct tool call requested by AI Command OS (all 38 unified tools across 6 subsystems),
     * returning (success, observationText).
     * Strictly enforces network profile epoch, IP/host validation, and 3-tier authority boundaries
     * (`ADVISORY_ONLY`, `SAFE_AUTO`, `FULL_AUTOPILOT` — never collapsing SAFE_AUTO and FULL_AUTOPILOT).
     */
    private suspend fun executeAiLiveTool(call: AiToolCall, epoch: Long): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đã chuyển sang mạng khác — hủy công cụ"
        val adv = repo.aiAdvancedSettings.value
        val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled
        val effectiveAuthority = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else adv.authorityLevel

        val gate = evaluateLiveToolAuthority(
            toolName = call.toolName,
            arg1 = call.arg1,
            arg2 = call.arg2,
            arg3 = call.arg3,
            authority = adv.authorityLevel,
            autoFixEnabled = autoFixOn,
            autoRenameEnabled = adv.autoRenameDiscoveredDevices
        )
        when (gate.decision) {
            LiveToolAuthorityDecision.DENY_BLOCKED -> return@withContext false to gate.reason
            LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY -> return@withContext false to gate.reason
            LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM -> {
                val target = gate.confirmTarget
                if (target != null) {
                    val primaryRouterId = if (target in ROUTER_HIGH_RISK_TARGETS) {
                        repo.findMatchingRouterForCurrentNetwork()?.id.orEmpty()
                    } else ""
                    val queued = stampCommandIdentity(
                        AiAppCommand(
                            id = "cmd-${UUID.randomUUID().toString().take(8)}",
                            target = target,
                            action = gate.confirmAction,
                            payload = gate.confirmPayload,
                            description = gate.confirmDescription,
                            riskLevel = CommandRiskLevel.HIGH_IMPACT,
                            requiresExplicitConfirm = true,
                            safetyReason = gate.reason
                        ),
                        epoch = epoch,
                        targetRouterId = primaryRouterId
                    )
                    repo.enqueuePendingHighRiskCommand(queued, expectedEpoch = epoch)
                    return@withContext false to "${gate.reason} Đã đưa vào cổng xác nhận."
                }
                return@withContext false to gate.reason
            }
            LiveToolAuthorityDecision.ALLOW -> Unit
        }
        val canMutate = effectiveAuthority != AiAuthorityLevel.ADVISORY_ONLY

        when (call.toolName.uppercase()) {
            // 1. AI_MODEL (6 tools)
            "AI_MODEL_INSPECT" -> {
                val cfg = repo.aiConfig.value
                val txt = buildString {
                    appendLine("AI Provider Config (redacted):")
                    appendLine("- baseUrl=${cfg.baseUrl}, apiKeyConfigured=${cfg.apiKey.isNotBlank()}, selectedModel=${cfg.selectedModel.ifBlank { "(chưa chọn)" }}")
                    appendLine("- availableModels (${cfg.availableModels.size}): ${cfg.availableModels.take(20).joinToString(", ")}")
                    appendLine("- lastTestStatus='${cfg.lastTestStatus}', autoFallback=${adv.autoFallbackEnabled}, depth=${adv.reasoningDepth.name}, persona=${adv.persona.name}, authority=${adv.authorityLevel.name}, temp=${adv.temperature}, maxTokens=${adv.maxTokens}")
                }.trim()
                true to txt
            }
            "AI_MODEL_SCAN" -> {
                val cfg = repo.aiConfig.value
                if (!cfg.isConfigured) return@withContext false to "Chưa nhập API Key AI"
                val res = AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey)
                res.fold(
                    onSuccess = { models ->
                        val latest = repo.aiConfig.value
                        if (!canCommitPostAwaitAiConfig(latest)) {
                            return@fold false to "API Key đã bị xóa trong lúc quét /models — hủy cập nhật"
                        }
                        val chosen = if (latest.selectedModel in models) latest.selectedModel else models.firstOrNull().orEmpty()
                        repo.updateAiConfig(
                            latest.copy(
                                availableModels = models,
                                selectedModel = chosen,
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "Quét được ${models.size} model"
                            )
                        )
                        recordAiAudit(AiCommandSubsystem.AI_MODEL, "AI_MODEL_SCAN", "${models.size} models", "Quét /models thành công: ${models.size} model", true, epoch = epoch)
                        true to "Quét /models thành công (${models.size} model, đang chọn='$chosen'): ${models.take(20).joinToString(", ")}"
                    },
                    onFailure = { e -> false to "Lỗi quét /models: ${e.message}" }
                )
            }
            "AI_MODEL_SELECT" -> {
                val modelId = call.arg1.trim()
                if (modelId.isBlank()) return@withContext false to "Thiếu tên Model AI"
                val cfg = repo.aiConfig.value
                val prev = cfg.selectedModel
                repo.updateAiConfig(
                    cfg.copy(
                        selectedModel = modelId,
                        availableModels = (listOf(modelId) + cfg.availableModels).distinct()
                    )
                )
                recordAiAudit(
                    AiCommandSubsystem.AI_MODEL, "AI_MODEL_SELECT", modelId,
                    "Chuyển Model AI từ '${prev.ifBlank { "-" }}' sang '$modelId'", true,
                    autoExecuted = true,
                    undoToken = if (prev.isNotBlank() && prev != modelId) "AI_MODEL_SELECT:$prev" else "",
                    epoch = epoch
                )
                true to "Đã chuyển sang Model AI '$modelId'"
            }
            "AI_MODEL_TEST" -> {
                val cfg = repo.aiConfig.value
                if (!cfg.isConfigured) return@withContext false to "Chưa nhập API Key AI"
                val targetModel = call.arg1.trim().takeIf { it.isNotBlank() && !it.equals("current", true) } ?: cfg.selectedModel
                val res = AiNetworkAnalyzer.testProviderConnection(cfg.copy(selectedModel = targetModel))
                val latest = repo.aiConfig.value
                if (canMutate && canCommitPostAwaitAiConfig(latest)) {
                    repo.updateAiConfig(
                        latest.copy(
                            lastTestedMs = System.currentTimeMillis(),
                            lastTestStatus = if (res.success) "OK (${res.latencyMs}ms • ${res.modelUsed})" else "Lỗi: ${res.error}"
                        )
                    )
                }
                if (res.success) true to "AI_MODEL_TEST OK: model=${res.modelUsed}, latency=${res.latencyMs}ms | ${res.content.take(200)}"
                else false to "AI_MODEL_TEST FAIL ($targetModel): ${res.error}"
            }
            "AI_MODEL_AUTO_FALLBACK" -> {
                val cfg = repo.aiConfig.value
                if (!cfg.isConfigured) return@withContext false to "Chưa nhập API Key AI"
                val preferred = listOf(call.arg1, call.arg2, call.arg3).map { it.trim() }.filter { it.isNotBlank() && !it.equals("probe", true) }
                val fb = AiNetworkAnalyzer.probeAndSelectWorkingModel(cfg, preferred)
                val testedDesc = fb.testedCandidates.joinToString(", ") { "${it.modelId}:${if (it.ok) "OK(${it.latencyMs}ms)" else "FAIL"}" }
                if (fb.success) {
                    val latest = repo.aiConfig.value
                    if (canMutate && canCommitPostAwaitAiConfig(latest) && fb.selectedModel != latest.selectedModel) {
                        val prev = latest.selectedModel
                        repo.updateAiConfig(
                            latest.copy(
                                selectedModel = fb.selectedModel,
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "Auto-Fallback OK (${fb.latencyMs}ms • ${fb.selectedModel})"
                            )
                        )
                        recordAiAudit(
                            AiCommandSubsystem.AI_MODEL, "AI_MODEL_AUTO_FALLBACK", fb.selectedModel,
                            "Dò & chuyển Model sang '${fb.selectedModel}' (${fb.latencyMs}ms)", true,
                            autoExecuted = true,
                            undoToken = if (prev.isNotBlank()) "AI_MODEL_SELECT:$prev" else "",
                            durationMs = fb.latencyMs,
                            epoch = epoch
                        )
                    }
                    true to "Auto-Fallback OK: winner=${fb.selectedModel} (${fb.latencyMs}ms) | Đã thử: $testedDesc"
                } else {
                    false to "Auto-Fallback FAIL: ${fb.error} | Đã thử: $testedDesc"
                }
            }
            "AI_MODEL_CONFIGURE" -> {
                val raw = listOf(call.arg1, call.arg2, call.arg3).filter { it.isNotBlank() }.joinToString(",")
                val (ok, msg, cUndo) = executeAiAppModelConfigure(raw, confirmedByUser = false)
                recordAiAudit(
                    AiCommandSubsystem.AI_MODEL,
                    "AI_MODEL_CONFIGURE",
                    raw.take(60),
                    msg,
                    ok,
                    CommandRiskLevel.MODERATE,
                    autoExecuted = true,
                    undoToken = if (ok) cUndo else "",
                    epoch = epoch
                )
                ok to msg
            }

            // 2. APP_CONTROL (7 tools)
            "APP_GET_STATE" -> true to buildRedactedAppStateSummary()
            "APP_SET_MODE" -> {
                val mode = parseExperienceModeTarget(call.arg1)
                    ?: return@withContext false to "Chế độ giao diện không hợp lệ: '${call.arg1}' (hỗ trợ SIMPLE hoặc IT_PRO)"
                val prev = repo.appMode.value
                repo.setAppMode(mode)
                _uiEvents.tryEmit(AiUiEvent(experienceMode = mode))
                recordAiAudit(
                    AiCommandSubsystem.APP_CONTROL, "APP_SET_MODE", mode.name,
                    "Chuyển chế độ giao diện sang ${mode.labelVi}", true, autoExecuted = true,
                    undoToken = if (prev != mode) "APP_SET_EXPERIENCE_MODE:${prev.name}" else "", epoch = epoch
                )
                true to "Đã chuyển sang chế độ ${mode.labelVi} (${mode.name})"
            }
            "APP_NAVIGATE" -> {
                val (ok, msg) = navigateByAi(call.arg1, call.arg2, call.arg3)
                if (ok) recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_NAVIGATE", call.arg1, msg, true, autoExecuted = true, epoch = epoch)
                ok to msg
            }
            "APP_CONTROL_VPN" -> {
                val op = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1
                val (ok, msg, undo) = controlVpnIdempotent(op)
                recordAiAudit(AiCommandSubsystem.SECURITY_VPN, "APP_CONTROL_VPN", op, msg, ok, CommandRiskLevel.MODERATE, autoExecuted = true, undoToken = undo, epoch = epoch)
                ok to msg
            }
            "APP_CONTROL_SERVICE" -> {
                val (ok, msg, undo) = setServiceStateIdempotent(call.arg1, call.arg2)
                recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_CONTROL_SERVICE", "${call.arg1}:${call.arg2}", msg, ok, autoExecuted = true, undoToken = undo, epoch = epoch)
                ok to msg
            }
            "APP_SLA_TARGET" -> {
                val spec = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}${if (call.arg3.isNotBlank()) ":${call.arg3}" else ""}" else call.arg1
                val (ok, msg, undo) = manageSlaTargetByAi(spec)
                recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_SLA_TARGET", spec, msg, ok, autoExecuted = true, undoToken = undo, epoch = epoch)
                ok to msg
            }
            "APP_VPS_SYNC" -> {
                val (ok, msg) = executeVpsCommandByAi(call.arg1, canMutate = canMutate, epoch = epoch)
                recordAiAudit(AiCommandSubsystem.APP_CONTROL, "APP_VPS_SYNC", call.arg1, msg, ok, autoExecuted = true, epoch = epoch)
                ok to msg
            }

            // 3. PROFILE_SITE (2 tools)
            "APP_PROFILE_MANAGE" -> {
                val spec = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}" else call.arg1
                val (ok, msg, undo) = manageProfileByAi(spec, epoch, canMutate)
                if (!spec.equals("LIST", true)) {
                    recordAiAudit(AiCommandSubsystem.PROFILE_SITE, "APP_PROFILE_MANAGE", spec, msg, ok, autoExecuted = true, undoToken = undo, epoch = repo.currentProfileEpoch())
                }
                ok to msg
            }
            "APP_SITE_MANAGE" -> {
                val spec = if (call.arg2.isNotBlank()) "${call.arg1}:${call.arg2}${if (call.arg3.isNotBlank()) "::${call.arg3}" else ""}" else call.arg1
                val (ok, msg) = manageSiteByAi(spec, canMutate)
                if (!spec.equals("LIST", true)) {
                    recordAiAudit(AiCommandSubsystem.PROFILE_SITE, "APP_SITE_MANAGE", spec, msg, ok, autoExecuted = true, epoch = epoch)
                }
                ok to msg
            }

            // 4. MODEM_ROUTER (browser/web tools + existing 5)
            "APP_OPEN_MODEM_BROWSER" -> {
                val (ok, msg) = openModemBrowserByAi(call.arg1)
                if (ok) recordAiAudit(AiCommandSubsystem.MODEM_ROUTER, "APP_OPEN_MODEM_BROWSER", call.arg1.ifBlank { "gateway" }, msg, true, autoExecuted = true, epoch = epoch)
                ok to msg
            }
            "MODEM_WEB_INSPECT" -> inspectModemWebByAi()

            "SCAN_LAN" -> {
                val snap = LocalNetworkInfoProvider.readSnapshot(getApplication())
                if (!snap.isConnected || snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                    return@withContext false to "Không kết nối Wi-Fi/LAN để quét"
                }
                val found = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, _ -> _scanProgress.value = pct }
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                repo.upsertDevices(found, markMissingOffline = true, expectedEpoch = epoch)
                val tvs = found.count { it.category == DeviceCategory.SMART_TV_MEDIA }
                val meshes = found.count { it.category == DeviceCategory.MESH_NODE }
                val cams = found.count { it.category == DeviceCategory.CAMERA_NVR }
                val summary = buildString {
                    appendLine("Quét LAN xong: ${found.size} thiết bị (Smart TV/Media=$tvs, Mesh=$meshes, Camera=$cams, Máy lạ=${found.count { !it.isTrusted }}).")
                    found.take(20).forEach { d ->
                        appendLine("- ${d.ip} | ${d.displayName} | ${d.category.name} | ${d.vendor} | model=${d.modelName.ifBlank { "-" }} | ports=${d.openPorts.map { it.port }.joinToString(",")}")
                    }
                }
                true to summary.trim()
            }
            "SCAN_PORTS" -> {
                val ip = call.arg1.trim()
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                val prof = PortVulnerabilityScanner.ScanProfile.entries.firstOrNull { it.name.equals(call.arg2.trim(), true) }
                    ?: PortVulnerabilityScanner.ScanProfile.SMART_TV_IOT_MESH
                val ports = PortVulnerabilityScanner.scanHost(ip, prof.ports, timeoutMs = 320, grabBanner = true)
                if (ports.isNotEmpty() && epoch == repo.currentProfileEpoch()) {
                    val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(ports)
                    repo.updateSingleDevice(ip, expectedEpoch = epoch) { dev ->
                        val merged = (dev.openPorts + ports).distinctBy { it.port }.sortedBy { it.port }
                        dev.copy(openPorts = merged, riskLevel = if (risk.weight > dev.riskLevel.weight) risk else dev.riskLevel, riskReasons = (dev.riskReasons + reasons).distinct())
                    }
                }
                if (ports.isEmpty()) true to "Quét cổng $ip (${prof.name}): không thấy cổng TCP mở nào."
                else true to "Cổng mở trên $ip (${ports.size}): " + ports.joinToString("; ") { "${it.port}/${it.service}(${it.risk.name})${if (it.banner.isNotBlank()) " [${it.banner.take(45)}]" else ""}" }
            }
            "AUDIT_GATEWAY" -> {
                val ip = call.arg1.trim().ifBlank { repo.localNetwork.value.gatewayIp }
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP Gateway/Node không hợp lệ: $ip"
                val sig = DeepNetworkForensicsEngine.auditHostGateway(ip)
                true to "Audit $ip: vendor=${sig.vendor.ifBlank { "-" }}, model=${sig.modelHint.ifBlank { "-" }}, ports=${sig.openMgmtPorts}, title='${sig.httpTitle}', server='${sig.httpServer}', tlsSha256='${sig.tlsCertThumbprint.take(16)}', ssh='${sig.sshBanner}', snmp='${sig.snmpSysDescr.take(50)}', tr069=${sig.tr069Exposed}, basicAuth=${sig.httpCleartextBasicAuth}, upnp=${sig.upnpExposed}"
            }
            "INSPECT_MESH" -> {
                val snap = LocalNetworkInfoProvider.readSnapshot(getApplication())
                val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), snap.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                repo.updateWifiScan(wifi, expectedEpoch = epoch)
                val mesh = MeshNetworkAnalyzer.analyzeMeshTopology(snap, wifi, repo.devices.value, repo.roamingHistory.value)
                repo.updateMeshReport(mesh, expectedEpoch = epoch)
                val txt = buildString {
                    appendLine("Mesh '${mesh.ssid}': isMesh=${mesh.isMeshDetected}, nodes=${mesh.nodeCount}, radios=${mesh.radioCount}, score=${mesh.meshHealthScore}/100, roaming=${mesh.roamingScore}/100, sticky=${mesh.stickyClientDetected}(+${mesh.stickyClientDeltaDbm}dB), overlap=${mesh.backhaulOverlapCount}, rogue=${mesh.rogueMeshCount}")
                    mesh.nodes.take(10).forEach { n ->
                        appendLine("- ${n.role}: ${n.label} | BSSID=${n.primaryBssid} | LAN=${n.matchedLanIp.ifBlank { "-" }} | ${n.bestRssiDbm}dBm | CH=${n.channels.joinToString(",")} | ${n.wifiStandardLabel}")
                    }
                    mesh.issues.forEach { appendLine("! $it") }
                }
                true to txt.trim()
            }
            "INSPECT_DEVICE_HTTP" -> {
                val ip = call.arg1.trim()
                val port = call.arg2.trim().ifBlank { "80" }.toIntOrNull()
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                if (port == null || port !in 1..65535) return@withContext false to "Cổng HTTP không hợp lệ: ${call.arg2}"
                val devPorts = repo.devices.value.firstOrNull { it.ip == ip }?.openPorts?.map { it.port }?.toSet().orEmpty()
                val tvProbePorts = (devPorts + setOf(port, 8001, 8008, 8060, 7000))
                val tvId = DeviceFingerprintEngine.probeSmartTvIdentity(ip, tvProbePorts)
                val httpId = DeviceFingerprintEngine.probeHttpIdentity(ip, port)
                val out = listOfNotNull(
                    tvId?.let { "SmartTV-API: name='${it.friendlyName}', vendor='${it.vendor}', model='${it.modelName}', os='${it.osHint}' (${it.detailNote})" },
                    httpId?.let { "HTTP/$port: title='${it.title}', server='${it.serverHeader}', realm='${it.authRealm}', basicAuth=${it.usesCleartextBasicAuth}" }
                ).joinToString(" | ").ifBlank { "Không có phản hồi HTTP/SmartTV API trên $ip:$port" }
                true to out
            }
            "RUN_FORENSICS" -> {
                val snap = LocalNetworkInfoProvider.readSnapshot(getApplication())
                val (rep, audited) = DeepNetworkForensicsEngine.runDeepForensics(
                    localNet = snap,
                    wan = repo.wanTelemetry.value,
                    wifiScan = repo.wifiScan.value,
                    devices = repo.devices.value,
                    vpnRunning = repo.vpnRunning.value
                )
                if (epoch == repo.currentProfileEpoch()) {
                    if (audited.isNotEmpty()) repo.upsertDevices(audited, markMissingOffline = false, expectedEpoch = epoch)
                    repo.updateForensicsReport(rep, expectedEpoch = epoch)
                }
                true to "Forensics: bottleneck=${rep.bottleneckOrigin.labelVi}, bufferbloat=${rep.bufferbloatGrade}(+${rep.bufferbloatDeltaMs.toInt()}ms), mtuOk=${rep.mtuProbeOk}, doubleNat=${rep.doubleNatDetected}, dnsHijack=${rep.dnsHijackSuspected}, hiddenFaults=${rep.hiddenFaults.size}"
            }
            "DNS_DIG" -> {
                val domain = call.arg1.trim()
                val type = call.arg2.trim().ifBlank { "A" }.uppercase()
                val server = call.arg3.trim().ifBlank { "1.1.1.1" }
                if (domain.isBlank()) return@withContext false to "Thiếu tên miền"
                val r = DnsWhoisSubnetTools.dnsDig(domain, type, server)
                true to "DNS $domain ($type @ $server): rcode=${r.rcode}, ${r.rttMs}ms, answers=${r.answers.joinToString(", ") { "${it.type}:${it.value}" }.ifBlank { r.error ?: "empty" }}"
            }
            "PING_HOST" -> {
                val host = call.arg1.trim()
                if (host.isBlank() || host.length > 253 || host.startsWith("-") || host.any { it.isWhitespace() || it in ";|&`$" }) {
                    return@withContext false to "Host ping không hợp lệ"
                }
                val rtts = (1..4).map { WanMonitorEngine.pingOnce(host, timeoutSec = 1) }
                val ok = rtts.filter { it >= 0 }
                val loss = ((4 - ok.size) * 25)
                true to if (ok.isEmpty()) "Ping $host: 100% packet loss (timeout)" else "Ping $host: avg=${ok.average().toInt()}ms, min=${ok.min()}ms, max=${ok.max()}ms, loss=$loss%"
            }
            "TRACEROUTE" -> {
                val host = call.arg1.trim().ifBlank { "1.1.1.1" }
                if (host.length > 253 || host.startsWith("-") || host.any { it.isWhitespace() || it in ";|&`$" }) {
                    return@withContext false to "Host traceroute không hợp lệ"
                }
                val hops = mutableListOf<WanMonitorEngine.TracerouteHop>()
                WanMonitorEngine.runTraceroute(host, maxHops = 10) { hop -> hops += hop }
                true to "Traceroute $host: " + hops.joinToString(" -> ") { "H${it.ttl}:${it.hopIp}(${if (it.rttMs >= 0) "${it.rttMs}ms" else "*"})" }
            }
            "RENAME_DEVICE" -> {
                val ip = call.arg1.trim()
                val newName = call.arg2.trim().take(48)
                val dev = repo.devices.value.firstOrNull { it.ip == ip }
                if (dev == null || newName.isBlank()) return@withContext false to "Không tìm thấy thiết bị $ip hoặc tên rỗng"
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                repo.updateSingleDevice(ip, expectedEpoch = epoch) { it.copy(customLabel = newName) }
                true to "Đã đặt tên hiển thị cho $ip thành '$newName'"
            }
            "TRUST_DEVICE" -> {
                val ip = call.arg1.trim()
                val rawTrust = call.arg2.trim().lowercase()
                if (rawTrust != "true" && rawTrust != "false") {
                    return@withContext false to "Tham số TRUST_DEVICE phải là 'true' hoặc 'false' (nhận được '${call.arg2}')"
                }
                val trusted = rawTrust == "true"
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                val dev = repo.devices.value.firstOrNull { it.ip == ip } ?: return@withContext false to "Không thấy thiết bị $ip"
                repo.updateSingleDevice(ip, expectedEpoch = epoch) { it.copy(isTrusted = trusted) }
                true to "Đã đánh dấu ${dev.displayName} ($ip) là ${if (trusted) "Tin cậy" else "Máy lạ cần theo dõi"}"
            }
            "WAKE_LAN" -> {
                val mac = call.arg1.trim()
                val res = WakeOnLanSender.send(mac)
                res.fold(onSuccess = { true to "Đã gửi Magic Packet đánh thức $mac ($it)" }, onFailure = { false to (it.message ?: "Lỗi WoL") })
            }
            "BLOCK_FIREWALL" -> {
                val rType = when (call.arg1.trim().uppercase()) {
                    "BLOCK_IP" -> RuleType.BLOCK_IP
                    "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                    "BLOCK_PORT" -> RuleType.BLOCK_PORT
                    else -> null
                }
                val rVal = call.arg2.trim()
                val reason = call.arg3.trim().ifBlank { "AI Apex tự động chặn" }
                if (rType == null || rVal.isBlank()) return@withContext false to "Tham số BLOCK_FIREWALL không hợp lệ"
                val added = repo.addFirewallRule(rType, rVal, "[AI Apex] $reason", expectedEpoch = epoch)
                if (added) {
                    val createdId = repo.rules.value.firstOrNull {
                        it.type == rType && it.value.equals(rVal, ignoreCase = true)
                    }?.id.orEmpty()
                    val ruleUndo = if (createdId.isNotBlank()) "APP_FIREWALL_RULE_ID:$createdId" else "APP_FIREWALL_RULE:$rVal"
                    recordAiAudit(
                        subsystem = AiCommandSubsystem.SECURITY_VPN,
                        commandName = "APP_FIREWALL_RULE",
                        targetLabel = "${rType.name}:$rVal",
                        summary = "Tự động bật luật chặn ${rType.labelVi} = $rVal ($reason)",
                        success = true,
                        riskLevel = CommandRiskLevel.SAFE,
                        autoExecuted = true,
                        rollbackHint = "Xóa/tắt luật '$rVal' trong Firewall & DLP",
                        undoToken = ruleUndo,
                        epoch = epoch
                    )
                    true to "Đã bật luật chặn ${rType.labelVi} = $rVal trên tường lửa DPI"
                } else {
                    false to "Không thể thêm luật chặn ${rType.labelVi} = $rVal (sai định dạng hoặc đã tồn tại)"
                }
            }
            "PLAYBOOK_LIST" -> true to formatPlaybookListSummary()
            "PLAYBOOK_MANAGE" -> {
                val (ok, msg, undo) = managePlaybookByAi(call.arg1, call.arg2, epoch, canMutate = canMutate)
                recordAiAudit(
                    subsystem = AiCommandSubsystem.SECURITY_VPN,
                    commandName = "PLAYBOOK_MANAGE",
                    targetLabel = "${call.arg1}:${call.arg2}".take(60),
                    summary = msg,
                    success = ok,
                    riskLevel = CommandRiskLevel.SAFE,
                    autoExecuted = true,
                    undoToken = undo,
                    epoch = epoch
                )
                ok to msg
            }
            "FULL_NETWORK_SIEGE", "DEEP_HOST_AUDIT" -> {
                false to "Công cụ kiểm toán tấn công đã bị vô hiệu hóa — chỉ hỗ trợ chẩn đoán phòng thủ hợp lệ"
            }
            "DEFENSIVE_POSTURE_AUDIT" -> {
                val snap = LocalNetworkInfoProvider.readSnapshot(getApplication())
                val audit = runDefensivePostureAuditInternal(snap, repo.devices.value) {}
                if (epoch == repo.currentProfileEpoch()) {
                    repo.updateDeepAuditReport(audit, expectedEpoch = epoch)
                }
                val txt = buildString {
                    appendLine(audit.summaryLine)
                    audit.exploitFindings.take(12).forEach { f ->
                        appendLine("- [${f.severity.name}] ${f.targetIp}:${f.port} ${f.title} | ${f.wireProof.take(90)}")
                    }
                    audit.upnpIgdReport?.let { u ->
                        appendLine("UPnP IGD: extIp=${u.externalIp}, mappings=${u.portMappings.size} (risky=${u.riskyMappingsCount})")
                    }
                }
                true to txt.trim()
            }
            "HOST_SERVICE_DIAGNOSTIC" -> {
                val ip = call.arg1.trim().ifBlank { repo.localNetwork.value.gatewayIp }
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                val dev = repo.devices.value.firstOrNull { it.ip == ip }
                val (ports, findings, diagSummary) = runHostServiceDiagnosticInternal(ip, dev)
                if (epoch == repo.currentProfileEpoch()) {
                    _hostAuditFindings.update { putBoundedMapEntry(it, ip, findings, MAX_HOST_AUDIT_ENTRIES) }
                    if (ports.isNotEmpty() || findings.isNotEmpty()) {
                        val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(ports)
                        repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                            val mergedPorts = (d.openPorts + ports).distinctBy { it.port }.sortedBy { it.port }
                            val worst = listOfNotNull(d.riskLevel, risk, findings.maxByOrNull { it.severity.weight }?.severity).maxByOrNull { it.weight } ?: d.riskLevel
                            val newFaults = findings.map { it.title }
                            d.copy(
                                openPorts = mergedPorts,
                                riskLevel = worst,
                                riskReasons = (d.riskReasons + reasons).distinct(),
                                detectedFaults = (d.detectedFaults + newFaults).distinct()
                            )
                        }
                    }
                }
                true to diagSummary
            }
            "CUSTOM_PORT_SCAN" -> {
                val ip = call.arg1.trim()
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                val spec = call.arg2.trim().ifBlank { "1-1024" }
                val portList = PortVulnerabilityScanner.parsePortRangeSpec(spec, maxPorts = 2048)
                val open = PortVulnerabilityScanner.scanHost(ip, portList, timeoutMs = 220, grabBanner = true)
                if (epoch == repo.currentProfileEpoch() && open.isNotEmpty()) {
                    repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                        val merged = (d.openPorts + open).distinctBy { it.port }.sortedBy { it.port }
                        val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(merged)
                        d.copy(openPorts = merged, riskLevel = if (risk.weight > d.riskLevel.weight) risk else d.riskLevel, riskReasons = (d.riskReasons + reasons).distinct())
                    }
                }
                if (open.isEmpty()) true to "Quét ${portList.size} cổng ($spec) trên $ip: không thấy cổng TCP mở."
                else true to "Quét ${portList.size} cổng trên $ip -> mở ${open.size} cổng: " + open.take(25).joinToString("; ") { "${it.port}/${it.service}(${it.risk.name})${if (it.banner.isNotBlank()) " [${it.banner.take(40)}]" else ""}" }
            }
            "UPNP_NAT_DUMP" -> {
                val gw = call.arg1.trim().takeIf { NetworkContextManager.isValidIpv4(it) } ?: repo.localNetwork.value.gatewayIp
                val rep = UpnpIgdAuditor.auditGatewayUpnpIgd(gw)
                val txt = buildString {
                    appendLine("UPnP IGD $gw: extIp=${rep.externalIp.ifBlank { "-" }}, status=${rep.connectionStatus.ifBlank { "-" }}, uptime=${rep.uptimeSeconds}s, mappings=${rep.portMappings.size} (risky=${rep.riskyMappingsCount})")
                    if (rep.errorNote.isNotBlank()) appendLine("Note: ${rep.errorNote}")
                    rep.portMappings.take(20).forEach { m ->
                        appendLine("- ${m.protocol} WAN:${m.externalPort} -> ${m.internalClient}:${m.internalPort} ('${m.description}')")
                    }
                }
                true to txt.trim()
            }
            "SNMP_ARP_HARVEST" -> {
                val target = call.arg1.trim().takeIf { NetworkContextManager.isValidIpv4(it) } ?: repo.localNetwork.value.gatewayIp
                val h = ActiveServiceExploitAuditor.harvestSnmpRouterTables(target, walkFullTables = true)
                if (h.matchedCommunity.isBlank()) {
                    true to "SNMP $target: không phản hồi community mặc định (public/private/community/admin)."
                } else {
                    true to "SNMP $target (community='${h.matchedCommunity}'): sysDescr='${h.sysDescr.take(80)}' | Thu được ${h.arpMacs.size} IP->MAC thật & ${h.routes.size} route | Mẫu: " +
                        h.arpMacs.entries.take(12).joinToString(", ") { "${it.key}=${it.value}" }
                }
            }
            "UPSTREAM_MODEM_PROBE" -> {
                val snap = LocalNetworkInfoProvider.readSnapshot(getApplication())
                val found = ActiveServiceExploitAuditor.probeUpstreamModems(snap, repo.lastForensicsReport.value?.natPathSummary.orEmpty())
                if (found.isEmpty()) true to "Không phát hiện Modem GPON/ONT ẩn nào khác phía trước Gateway ${snap.gatewayIp}."
                else true to "Phát hiện ${found.size} Modem tầng trên: " + found.joinToString("; ") { "Hop ${it.hopNumber} ${it.ip} (${it.notes}, TR069=${it.signature.tr069Exposed}, Telnet=${23 in it.signature.openMgmtPorts})" }
            }
            "KERNEL_SYS_PROBE" -> {
                val kr = PrivilegedKernelBridge.probeSystemKernel(getApplication())
                true to kr.rawDiagnostics.take(1400)
            }
            "ROUTER_READ" -> {
                val rtr = repo.findMatchingRouterForCurrentNetwork()
                    ?: return@withContext false to "Chưa lưu tài khoản Router khớp mạng hiện tại"
                val cmd = call.arg1.trim()
                val blocked = RouterAutomationEngine.classifySafety(RouterCommandTarget.SSH_CLI, "EXEC", cmd).first == CommandRiskLevel.BLOCKED
                if (cmd.isBlank() || blocked || !isSafeReadOnlyRouterCommand(cmd)) {
                    repo.addRouterExecutionLog(
                        routerName = rtr.name,
                        commandSummary = "[AI ROUTER_READ BLOCKED] $cmd",
                        success = false,
                        output = "Từ chối: ROUTER_READ chỉ chấp nhận lệnh xem chỉ-đọc không nối chuỗi",
                        expectedEpoch = epoch
                    )
                    return@withContext false to "Lệnh ROUTER_READ bị chặn: chỉ cho phép lệnh xem chỉ-đọc an toàn (không chứa ';', '|', '&&', chuyển hướng hay thao tác sửa cấu hình)"
                }
                val hostOnly = rtr.urlOrHost.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
                val port = if (rtr.connectorType == RouterConnectorType.SSH_CLI || rtr.connectorType == RouterConnectorType.OPENWRT_SSH) rtr.port else 22
                val out = SshClientManager.executeCommand(hostOnly, port, rtr.username, rtr.password, cmd)
                out.fold(
                    onSuccess = { resTxt ->
                        repo.addRouterExecutionLog(
                            routerName = rtr.name,
                            commandSummary = "[AI ROUTER_READ] $cmd",
                            success = true,
                            output = resTxt.take(300),
                            expectedEpoch = epoch
                        )
                        true to resTxt.take(1200)
                    },
                    onFailure = { err ->
                        repo.addRouterExecutionLog(
                            routerName = rtr.name,
                            commandSummary = "[AI ROUTER_READ] $cmd",
                            success = false,
                            output = err.message ?: "Lỗi SSH ROUTER_READ",
                            expectedEpoch = epoch
                        )
                        false to (err.message ?: "Lỗi SSH ROUTER_READ")
                    }
                )
            }
            else -> false to "Công cụ không được hỗ trợ: ${call.toolName}"
        }
    }

    fun runStandaloneDeepForensics() {
        if (_forensicsBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            _forensicsBusy.value = true
            try {
                val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                runLocalProfileMutation {
                    val switched = repo.updateLocalNetwork(snap)
                    if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                }
                val epoch = repo.currentProfileEpoch()
                val (report, audited) = DeepNetworkForensicsEngine.runDeepForensics(
                    localNet = snap,
                    wan = repo.wanTelemetry.value,
                    wifiScan = repo.wifiScan.value,
                    devices = repo.devices.value,
                    vpnRunning = repo.vpnRunning.value
                ) { st -> _fullSweepStatus.value = st }
                if (epoch == repo.currentProfileEpoch()) {
                    if (audited.isNotEmpty()) repo.upsertDevices(audited, markMissingOffline = false, expectedEpoch = epoch)
                    repo.updateForensicsReport(report, expectedEpoch = epoch)
                    withContext(Dispatchers.Default) {
                        repo.recomputeCorrelation(expectedEpoch = epoch)
                    }
                    postToast("Deep Forensics xong: ${report.bottleneckOrigin.labelVi} • ${report.hiddenFaults.size} lỗi ẩn")
                }
            } finally {
                if (forensicsJob === currentCoroutineContext()[Job]) {
                    _forensicsBusy.value = false
                }
            }
        }
        forensicsJob?.cancel()
        forensicsJob = newJob
        newJob.start()
    }

    private suspend fun runHostServiceDiagnosticInternal(
        ip: String,
        dev: NetworkDevice?
    ): Triple<List<PortFinding>, List<ExploitFinding>, String> = withContext(Dispatchers.IO) {
        val basePorts = (PortVulnerabilityScanner.ScanProfile.ENTERPRISE_TOP.ports +
            dev?.openPorts?.map { it.port }.orEmpty()).distinct()
        val openPorts = PortVulnerabilityScanner.scanHost(ip, basePorts, timeoutMs = 260, grabBanner = true)
        val openSet = openPorts.map { it.port }.toSet()
        val displayName = dev?.displayName ?: ip
        val findings = mutableListOf<ExploitFinding>()

        val httpPort = listOf(80, 8080, 8000, 5000).firstOrNull { it in openSet }
        val httpId = if (httpPort != null) DeviceFingerprintEngine.probeHttpIdentity(ip, httpPort) else null
        val tvId = DeviceFingerprintEngine.probeSmartTvIdentity(ip, openSet + setOf(8001, 8008, 8060, 7000))
        val gwSig = if (dev?.isGateway == true || ip == repo.localNetwork.value.gatewayIp) {
            DeepNetworkForensicsEngine.auditHostGateway(ip)
        } else null

        if (httpId != null && httpId.usesCleartextBasicAuth) {
            findings += ExploitFinding(
                id = "diag-http-basic-$ip-$httpPort",
                targetIp = ip,
                targetName = displayName,
                port = httpPort ?: 80,
                protocol = "HTTP",
                title = "Trang quản trị HTTP:${httpPort ?: 80} dùng Basic Auth không mã hóa",
                severity = RiskLevel.HIGH,
                cvssScore = 7.4,
                category = "Defensive Config Posture",
                wireProof = "HTTP Basic realm='${httpId.authRealm}' | Server='${httpId.serverHeader}'",
                remediation = "Chuyển giao diện quản trị sang HTTPS và tắt HTTP cleartext."
            )
        }

        if (gwSig != null && gwSig.tr069Exposed) {
            findings += ExploitFinding(
                id = "diag-tr069-$ip",
                targetIp = ip,
                targetName = displayName,
                port = 7547,
                protocol = "TCP",
                title = "Gateway mở cổng quản trị từ xa TR-069 (7547)",
                severity = RiskLevel.MEDIUM,
                cvssScore = 5.8,
                category = "Gateway Exposure Posture",
                wireProof = "TCP 7547 mở trên $ip (${gwSig.friendlyRouterLabel.ifBlank { ip }})",
                remediation = "Kiểm tra lại cấu hình quản trị từ xa ISP / chặn port 7547 trên firewall WAN."
            )
        }

        openPorts.filter { it.risk.weight >= RiskLevel.MEDIUM.weight }.forEach { pf ->
            val cvss = when (pf.risk) {
                RiskLevel.CRITICAL -> 9.0
                RiskLevel.HIGH -> 7.5
                RiskLevel.MEDIUM -> 5.3
                else -> 3.1
            }
            findings += ExploitFinding(
                id = "diag-port-$ip-${pf.port}",
                targetIp = ip,
                targetName = displayName,
                port = pf.port,
                protocol = pf.protocol,
                title = "Cổng ${pf.port}/${pf.service} đang mở (${pf.risk.labelVi})",
                severity = pf.risk,
                cvssScore = cvss,
                category = "Service Port Posture",
                wireProof = pf.banner.ifBlank { "TCP/${pf.port} đang lắng nghe" },
                remediation = pf.note
            )
        }

        val summary = buildString {
            append("Chẩn đoán phòng thủ $ip ($displayName): ")
            append("${openPorts.size} cổng mở")
            if (tvId != null) append(" | SmartTV='${tvId.friendlyName}' (${tvId.vendor})")
            if (httpId != null) append(" | HTTP=${httpId.title.ifBlank { httpId.serverHeader }}")
            if (findings.isEmpty()) append(" | Không thấy cổng/cấu hình rủi ro cao.")
            else append(" | ${findings.size} cảnh báo tư thế: " + findings.take(8).joinToString("; ") { ":${it.port} ${it.title}" })
        }
        Triple(openPorts, findings, summary)
    }

    private suspend fun runDefensivePostureAuditInternal(
        localNet: LocalNetworkSnapshot,
        devices: List<NetworkDevice>,
        onStatus: (String) -> Unit
    ): DeepSystemAuditReport = withContext(Dispatchers.IO) {
        val t0 = System.currentTimeMillis()
        val isCellular = localNet.transportType.equals("CELLULAR", ignoreCase = true)
        val gwIp = if (!isCellular) localNet.gatewayIp.trim() else ""

        onStatus("Tầng 1/3 • Kiểm tra Kernel/OS, UPnP IGD NAT & Gateway TLS/HTTP...")
        val (kernelReport, upnpReport, gwSig) = coroutineScope {
            val kernelJob = async { PrivilegedKernelBridge.probeSystemKernel(getApplication()) }
            val upnpJob = async { if (gwIp.isNotBlank()) UpnpIgdAuditor.auditGatewayUpnpIgd(gwIp) else null }
            val gwJob = async { if (gwIp.isNotBlank()) DeepNetworkForensicsEngine.auditHostGateway(gwIp) else null }
            Triple(kernelJob.await(), upnpJob.await(), gwJob.await())
        }

        val findings = mutableListOf<ExploitFinding>()
        if (upnpReport != null) {
            findings += UpnpIgdAuditor.evaluateRiskyPortMappings(upnpReport)
        }
        if (kernelReport.systemHttpProxy.isNotBlank()) {
            findings += ExploitFinding(
                id = "kernel-sys-proxy",
                targetIp = localNet.localIp.ifBlank { "127.0.0.1" },
                targetName = "Thiết bị hiện tại (Android OS)",
                port = kernelReport.systemHttpProxy.substringAfter(":", "0").toIntOrNull() ?: 0,
                protocol = "HTTP-PROXY",
                title = "Phát hiện System HTTP Proxy đang kích hoạt: ${kernelReport.systemHttpProxy}",
                severity = RiskLevel.HIGH,
                cvssScore = 7.4,
                category = "OS Network Posture",
                wireProof = "Android LinkProperties.httpProxy = ${kernelReport.systemHttpProxy}",
                remediation = "Kiểm tra mục Wi-Fi -> Proxy trên điện thoại và tắt nếu không chủ động cấu hình."
            )
        }
        if (gwSig != null) {
            if (23 in gwSig.openMgmtPorts) {
                findings += ExploitFinding(
                    id = "gw-telnet-$gwIp",
                    targetIp = gwIp,
                    targetName = gwSig.friendlyRouterLabel.ifBlank { "Gateway $gwIp" },
                    port = 23,
                    protocol = "TCP",
                    title = "Gateway $gwIp đang mở Telnet (cổng 23 không mã hóa)",
                    severity = RiskLevel.CRITICAL,
                    cvssScore = 8.8,
                    category = "Gateway Exposure Posture",
                    wireProof = "TCP 23 mở trên Gateway $gwIp",
                    remediation = "Tắt Telnet trên Router/Modem và chuyển sang SSH/HTTPS."
                )
            }
            if (gwSig.httpCleartextBasicAuth) {
                findings += ExploitFinding(
                    id = "gw-http-basic-$gwIp",
                    targetIp = gwIp,
                    targetName = gwSig.friendlyRouterLabel.ifBlank { "Gateway $gwIp" },
                    port = 80,
                    protocol = "HTTP",
                    title = "Gateway $gwIp dùng HTTP Basic Auth không mã hóa",
                    severity = RiskLevel.HIGH,
                    cvssScore = 7.4,
                    category = "Gateway Exposure Posture",
                    wireProof = "HTTP Basic Auth trên Gateway $gwIp",
                    remediation = "Bật HTTPS quản trị và tắt HTTP cleartext."
                )
            }
        }

        var auditedCount = 0
        if (!isCellular) {
            val targets = devices
                .filter { it.isOnline && it.ip != localNet.localIp && NetworkContextManager.isValidIpv4(it.ip) }
                .sortedByDescending { (if (it.isGateway) 1000 else 0) + it.riskLevel.weight * 100 + if (!it.isTrusted) 50 else 0 }
                .take(12)
                .toMutableList()
            if (gwIp.isNotBlank() && targets.none { it.ip == gwIp }) {
                targets.add(0, NetworkDevice(ip = gwIp, hostname = "Gateway", isGateway = true, isOnline = true))
            }
            auditedCount = targets.size
            if (targets.isNotEmpty()) {
                onStatus("Tầng 2/3 • Đang kiểm tra cổng mở & tư thế dịch vụ trên ${targets.size} thiết bị LAN...")
                val sem = Semaphore(6)
                val hostFindings = coroutineScope {
                    targets.map { dev ->
                        async {
                            sem.withPermit {
                                val (_, devFindings, _) = runHostServiceDiagnosticInternal(dev.ip, dev)
                                devFindings
                            }
                        }
                    }.awaitAll().flatten()
                }
                findings += hostFindings
            }
        }

        onStatus("Tầng 3/3 • Đang tổng hợp báo cáo tư thế phòng thủ...")
        val deduped = findings
            .distinctBy { "${it.targetIp}:${it.port}:${it.category}:${it.title}" }
            .sortedWith(compareByDescending<ExploitFinding> { it.severity.weight }.thenByDescending { it.cvssScore })
        val duration = System.currentTimeMillis() - t0
        val crit = deduped.count { it.severity == RiskLevel.CRITICAL }
        val high = deduped.count { it.severity == RiskLevel.HIGH }
        val summary = buildString {
            append("Kiểm toán phòng thủ $auditedCount máy (${duration}ms): ")
            append("$crit Nghiêm trọng, $high Cao, ${deduped.size} tổng phát hiện")
            if (upnpReport != null && upnpReport.portMappings.isNotEmpty()) {
                append(" • ${upnpReport.portMappings.size} cổng UPnP NAT")
            }
            append(" • ${kernelReport.privilegeLevel}")
        }
        DeepSystemAuditReport(
            auditedAtMs = System.currentTimeMillis(),
            targetsAuditedCount = auditedCount,
            exploitFindings = deduped,
            upnpIgdReport = upnpReport,
            kernelReport = kernelReport,
            auditDurationMs = duration,
            summaryLine = summary
        )
    }

    /**
     * Full Defensive Posture Audit ("Kiểm Toán Tư Thế Phòng Thủ"):
     * Kernel/OS Telemetry + UPnP IGD NAT Port-Map Exposure + Gateway TLS/HTTP Posture +
     * PortVulnerabilityScanner & DeviceFingerprintEngine diagnostics (no autonomous exploit probes).
     */
    fun runFullSystemDeepAudit() {
        if (_deepAuditBusy.value) return
        val newJob = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            _deepAuditBusy.value = true
            _deepAuditStatus.value = "Khởi chạy Kiểm Toán Tư Thế Phòng Thủ (Kernel • UPnP NAT • Gateway TLS/HTTP • Port Posture)..."
            try {
                val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                runLocalProfileMutation {
                    val switched = repo.updateLocalNetwork(snap)
                    if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                }
                val epoch = repo.currentProfileEpoch()

                val report = runDefensivePostureAuditInternal(snap, repo.devices.value) { st ->
                    _deepAuditStatus.value = st
                }

                if (epoch == repo.currentProfileEpoch()) {
                    report.exploitFindings.filter { it.severity == RiskLevel.CRITICAL }.take(6).forEach { f ->
                        repo.addAlert(
                            severity = AlertSeverity.CRITICAL,
                            category = AlertCategory.VULNERABILITY,
                            title = f.title,
                            detail = "${f.targetIp}:${f.port} — ${f.wireProof}",
                            sourceIp = f.targetIp,
                            expectedEpoch = epoch
                        )
                    }
                    repo.updateDeepAuditReport(report, expectedEpoch = epoch)
                    withContext(Dispatchers.Default) {
                        repo.recomputeCorrelation(expectedEpoch = epoch)
                    }
                    _deepAuditStatus.value = report.summaryLine
                    postToast(report.summaryLine)
                }
            } finally {
                if (deepAuditJob === currentCoroutineContext()[Job]) {
                    _deepAuditBusy.value = false
                }
            }
        }
        deepAuditJob?.cancel()
        deepAuditJob = newJob
        newJob.start()
    }

    fun auditSingleHostDeep(ip: String) {
        if (_hostAuditBusy.value || !NetworkContextManager.isValidIpv4(ip)) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _hostAuditBusy.value = true
            try {
                val dev = repo.devices.value.firstOrNull { it.ip == ip }
                val (ports, findings, _) = runHostServiceDiagnosticInternal(ip, dev)
                if (epoch == repo.currentProfileEpoch()) {
                    _hostAuditFindings.update { putBoundedMapEntry(it, ip, findings, MAX_HOST_AUDIT_ENTRIES) }
                    if (ports.isNotEmpty() || findings.isNotEmpty()) {
                        val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(ports)
                        repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                            val mergedPorts = (d.openPorts + ports).distinctBy { it.port }.sortedBy { it.port }
                            val worst = listOfNotNull(d.riskLevel, risk, findings.maxByOrNull { it.severity.weight }?.severity).maxByOrNull { it.weight } ?: d.riskLevel
                            val newFaults = findings.map { it.title }
                            d.copy(
                                openPorts = mergedPorts,
                                riskLevel = worst,
                                riskReasons = (d.riskReasons + reasons).distinct(),
                                detectedFaults = (d.detectedFaults + newFaults).distinct()
                            )
                        }
                        postToast("Chẩn đoán $ip: ${ports.size} cổng mở, ${findings.size} lưu ý phòng thủ!")
                    } else {
                        postToast("Chẩn đoán $ip: sạch cổng dịch vụ rủi ro!")
                    }
                }
            } finally {
                if (hostAuditJob === currentCoroutineContext()[Job]) {
                    _hostAuditBusy.value = false
                }
            }
        }
        hostAuditJob?.cancel()
        hostAuditJob = newJob
        newJob.start()
    }

    fun runToolboxCustomPortScan(targetIp: String, portSpec: String) {
        if (_toolBusy.value) return
        val clean = targetIp.trim()
        if (!NetworkContextManager.isValidIpv4(clean)) {
            postToast("Địa chỉ IPv4 không hợp lệ (VD: 192.168.1.1)")
            return
        }
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _toolBusy.value = true
            _customPortScanOutput.value = "Đang quét cổng '$portSpec' trên $clean..."
            try {
                val ports = PortVulnerabilityScanner.parsePortRangeSpec(portSpec, maxPorts = 4096)
                val t0 = System.currentTimeMillis()
                val found = PortVulnerabilityScanner.scanHost(clean, ports, timeoutMs = 220, grabBanner = true)
                val ms = System.currentTimeMillis() - t0
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                _customPortScanOutput.value = buildString {
                    appendLine("=== CUSTOM PORT SCAN: $clean (${ports.size} cổng trong ${ms}ms) ===")
                    if (found.isEmpty()) {
                        appendLine("Không phát hiện cổng TCP nào đang mở trong dải '$portSpec'.")
                    } else {
                        appendLine("Tìm thấy ${found.size} cổng TCP đang mở:")
                        found.forEach { pf ->
                            appendLine("  • ${pf.port}/TCP [${pf.risk.name}] ${pf.service}" +
                                if (pf.banner.isNotBlank()) " — ${pf.banner}" else "")
                        }
                    }
                }.trim()
                if (found.isNotEmpty()) {
                    repo.updateSingleDevice(clean, expectedEpoch = epoch) { d ->
                        val merged = (d.openPorts + found).distinctBy { it.port }.sortedBy { it.port }
                        val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(merged)
                        d.copy(
                            openPorts = merged,
                            riskLevel = if (risk.weight > d.riskLevel.weight) risk else d.riskLevel,
                            riskReasons = (d.riskReasons + reasons).distinct()
                        )
                    }
                }
                postToast("Quét xong ${ports.size} cổng trên $clean: mở ${found.size} cổng (${ms}ms)")
            } finally {
                if (toolJob === currentCoroutineContext()[Job]) {
                    _toolBusy.value = false
                }
            }
        }
        toolJob?.cancel()
        toolJob = newJob
        newJob.start()
    }

    fun runToolboxGatewayAudit(targetIp: String) {
        if (_toolBusy.value) return
        val clean = targetIp.trim()
        if (!NetworkContextManager.isValidIpv4(clean)) {
            postToast("Địa chỉ IPv4 không hợp lệ (VD: 192.168.1.1)")
            return
        }
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _toolBusy.value = true
            try {
                val sig = DeepNetworkForensicsEngine.auditHostGateway(clean)
                if (epoch == repo.currentProfileEpoch()) {
                    _toolboxGwAudit.value = sig
                    postToast("Đã audit $clean • ${sig.openMgmtPorts.size} cổng mở")
                }
            } finally {
                if (toolJob === currentCoroutineContext()[Job]) {
                    _toolBusy.value = false
                }
            }
        }
        toolJob?.cancel()
        toolJob = newJob
        newJob.start()
    }

    fun runRawSocketTool(host: String, port: Int, isUdp: Boolean, payload: String, isHex: Boolean) {
        if (_toolBusy.value) return
        val newJob = launchProfileJob(start = CoroutineStart.LAZY) { epoch ->
            _toolBusy.value = true
            try {
                val res = DnsWhoisSubnetTools.sendRawSocketPayload(host.trim(), port, isUdp, payload, isHex)
                if (epoch == repo.currentProfileEpoch()) {
                    _rawSocketOutput.value = res.fold({ it }, { "Lỗi Socket: ${it.message}" })
                }
            } finally {
                if (toolJob === currentCoroutineContext()[Job]) {
                    _toolBusy.value = false
                }
            }
        }
        toolJob?.cancel()
        toolJob = newJob
        newJob.start()
    }

    override fun onCleared() {
        profileJob.cancel()
        slaJob?.cancel()
        pingToolJob?.cancel()
        lanScanJob?.cancel()
        fullSweepJob?.cancel()
        wifiScanJob?.cancel()
        aiAnalysisJob?.cancel()
        deepAuditJob?.cancel()
        forensicsJob?.cancel()
        meshJob?.cancel()
        hostAuditJob?.cancel()
        portScanJob?.cancel()
        speedTestJob?.cancel()
        exportReportJob?.cancel()
        mikrotikRestJob?.cancel()
        mikrotikBinaryJob?.cancel()
        sshJob?.cancel()
        snmpJob?.cancel()
        onvifJob?.cancel()
        sslJob?.cancel()
        tracerouteJob?.cancel()
        toolJob?.cancel()
        browserAiJob?.cancel()
        routerActionJob?.cancel()
        vpsJob?.cancel()
        otaJob?.cancel()
        appCommandJob?.cancel()
        refreshNetworkJobRef.getAndSet(null)?.cancel()
        networkChangeDebounceJobRef.getAndSet(null)?.cancel()
        _toastChannel.close()
        defaultNetworkCallback?.let { cb ->
            val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        defaultNetworkCallback = null
        super.onCleared()
    }

    enum class LiveToolAuthorityDecision {
        ALLOW,
        DENY_INSUFFICIENT_AUTHORITY,
        REQUIRE_EXPLICIT_CONFIRM,
        DENY_BLOCKED
    }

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

    /**
     * Thread-safe bounded LRU-style insertion-order map that evicts ONLY the oldest entry
     * when capacity is exceeded (never wiping all snapshots on overflow).
     */
    class BoundedLruMap<K, V>(private val maxEntries: Int = 64) {
        private val backing = object : LinkedHashMap<K, V>(16, 0.75f, false) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<K, V>?): Boolean =
                size > maxEntries
        }

        @Synchronized
        fun put(key: K, value: V) {
            backing[key] = value
        }

        @Synchronized
        fun get(key: K): V? = backing[key]

        @Synchronized
        fun remove(key: K): V? = backing.remove(key)

        @Synchronized
        fun size(): Int = backing.size

        @Synchronized
        fun clear() {
            backing.clear()
        }
    }

    /**
     * Thread-safe coordinator that prevents `init`'s external `activeProfileId` collector from
     * racing mid-mutation (e.g. from `Dispatchers.IO`) and cancelling an in-flight local profile
     * transition before `lastHandledEpoch` is updated, while still guaranteeing that genuine
     * external switches (such as `BackgroundWatchdogService`) are never missed.
     */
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
            return try {
                block()
            } finally {
                val shouldRunDeferred = exitLocalMutation(currentEpochProvider())
                if (shouldRunDeferred) {
                    onDeferredExternalTransition()
                }
            }
        }

        fun enterLocalMutation() {
            synchronized(lock) {
                activeLocalMutations++
            }
        }

        fun markEpochHandled(epoch: Long) {
            synchronized(lock) {
                if (epoch > lastHandledEpoch) {
                    lastHandledEpoch = epoch
                }
            }
        }

        fun exitLocalMutation(currentEpoch: Long): Boolean = synchronized(lock) {
            activeLocalMutations = (activeLocalMutations - 1).coerceAtLeast(0)
            if (activeLocalMutations == 0 && deferredExternalCheck) {
                deferredExternalCheck = false
                currentEpoch != lastHandledEpoch
            } else {
                false
            }
        }

        fun tryClaimExternalTransition(currentEpoch: Long): Boolean = synchronized(lock) {
            if (activeLocalMutations > 0) {
                deferredExternalCheck = true
                return false
            }
            if (currentEpoch == lastHandledEpoch) {
                return false
            }
            lastHandledEpoch = currentEpoch
            true
        }
    }

    companion object {
        private const val MAX_CUSTOM_SLA_TARGETS = 16
        private const val MAX_HOST_AUDIT_ENTRIES = 64
        private val DEFAULT_SLA_LABELS = setOf("LAN Gateway", "Company/ISP DNS", "Cloudflare WAN", "Google WAN")

        private val ROUTER_HIGH_RISK_TARGETS = setOf(
            AiAppCommandTarget.ROUTER_REBOOT,
            AiAppCommandTarget.ROUTER_FACTORY_RESET,
            AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE
        )

        private val EXPERIENCE_IT_PRO_TOKENS = setOf("IT_PRO", "IT", "PRO", "ADVANCED", "EXPERT", "ENGINEER")
        private val EXPERIENCE_SIMPLE_TOKENS = setOf("SIMPLE", "CONSUMER", "BASIC", "EASY", "NORMAL")
        private val TOKEN_SPLIT_REGEX = Regex("[^A-Za-z0-9_]+")
        private val API_KEY_NORMALIZE_REGEX = Regex("""[\s_-]+""")
        private val SERVICE_ENABLE_ALLOWLIST = setOf("ON", "START", "TRUE", "1", "ENABLE")
        private val ROUTER_SERVICE_DEFAULT_PORTS = mapOf(
            "telnet" to 23,
            "ftp" to 21,
            "www" to 80,
            "www-ssl" to 443,
            "ssh" to 22,
            "api" to 8728,
            "api-ssl" to 8729,
            "winbox" to 8291
        )

        private val READ_ONLY_LIVE_TOOLS = setOf(
            "AI_MODEL_INSPECT",
            "AI_MODEL_TEST",
            "APP_GET_STATE",
            "MODEM_WEB_INSPECT",
            "SCAN_LAN",
            "SCAN_PORTS",
            "AUDIT_GATEWAY",
            "INSPECT_MESH",
            "INSPECT_DEVICE_HTTP",
            "RUN_FORENSICS",
            "DNS_DIG",
            "PING_HOST",
            "TRACEROUTE",
            "DEFENSIVE_POSTURE_AUDIT",
            "HOST_SERVICE_DIAGNOSTIC",
            "CUSTOM_PORT_SCAN",
            "UPNP_NAT_DUMP",
            "SNMP_ARP_HARVEST",
            "UPSTREAM_MODEM_PROBE",
            "KERNEL_SYS_PROBE",
            "ROUTER_READ",
            "PLAYBOOK_LIST"
        )

        /**
         * E3: Suspending catching wrapper that ALWAYS rethrows [CancellationException] so
         * coroutine cancellation is never swallowed before destructive operations.
         */
        suspend inline fun <T> runSuspendCatching(crossinline block: suspend () -> T): Result<T> =
            try {
                Result.success(block())
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Throwable) {
                Result.failure(e)
            }

        /**
         * E1: Fail-closed PROFILE_DELETE target resolver — returns null on blank or unmatched query
         * (never silently falling back to the active profile).
         */
        fun resolveProfileDeleteTarget(profiles: List<NetworkProfile>, rawQuery: String): NetworkProfile? {
            val query = rawQuery.trim()
            if (query.isBlank()) return null
            return profiles.firstOrNull {
                it.id == query || it.name.equals(query, ignoreCase = true)
            }
        }

        /**
         * I3: Whole-token experience mode parser preventing substring "IT" collisions in "EDIT"/"SWITCH".
         */
        fun parseExperienceModeTarget(payload: String, action: String = ""): AppExperienceMode? {
            fun matchTokens(text: String): AppExperienceMode? {
                val tokens = text.uppercase().split(TOKEN_SPLIT_REGEX).filter { it.isNotBlank() }
                if (tokens.any { it in EXPERIENCE_IT_PRO_TOKENS }) return AppExperienceMode.IT_PRO
                if (tokens.any { it in EXPERIENCE_SIMPLE_TOKENS }) return AppExperienceMode.SIMPLE
                return null
            }
            return matchTokens(payload) ?: matchTokens(action)
        }

        /**
         * B1/I1: True 3-tier ReAct live tool authority gate (`ADVISORY_ONLY`, `SAFE_AUTO`, `FULL_AUTOPILOT`),
         * gating mutating tools through [AiCommandOsEngine.classifyAppCommand] and never collapsing tiers.
         */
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
            val effectiveAuthority = if (!autoFixEnabled) AiAuthorityLevel.ADVISORY_ONLY else authority

            if (tool == "FULL_NETWORK_SIEGE" || tool == "DEEP_HOST_AUDIT") {
                return LiveToolGateResult(
                    decision = LiveToolAuthorityDecision.DENY_BLOCKED,
                    reason = "Công cụ kiểm toán tấn công đã bị vô hiệu hóa — chỉ hỗ trợ chẩn đoán phòng thủ hợp lệ"
                )
            }
            if (tool in READ_ONLY_LIVE_TOOLS) {
                return LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
            }

            fun enforceClassification(
                target: AiAppCommandTarget,
                action: String,
                payload: String,
                description: String,
                forceHighImpactReason: String? = null
            ): LiveToolGateResult {
                val cls = AiCommandOsEngine.classifyAppCommand(target, action, payload)
                if (cls.riskLevel == CommandRiskLevel.BLOCKED) {
                    return LiveToolGateResult(LiveToolAuthorityDecision.DENY_BLOCKED, cls.safetyReason)
                }
                if (forceHighImpactReason != null || cls.requiresExplicitConfirm || cls.riskLevel == CommandRiskLevel.HIGH_IMPACT) {
                    return LiveToolGateResult(
                        decision = LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
                        reason = forceHighImpactReason ?: cls.safetyReason,
                        confirmTarget = target,
                        confirmAction = action,
                        confirmPayload = payload,
                        confirmDescription = description
                    )
                }
                return when (effectiveAuthority) {
                    AiAuthorityLevel.ADVISORY_ONLY -> LiveToolGateResult(
                        decision = LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                        reason = "Chế độ Chỉ tư vấn: chỉ cho phép công cụ đọc/chẩn đoán (từ chối $tool)"
                    )
                    AiAuthorityLevel.SAFE_AUTO -> {
                        if (cls.riskLevel == CommandRiskLevel.SAFE) {
                            LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                        } else {
                            LiveToolGateResult(
                                decision = LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                                reason = "Chế độ Tự sửa an toàn (SAFE_AUTO) chỉ cho phép thao tác mức SAFE — bỏ qua $tool (${cls.riskLevel.name})"
                            )
                        }
                    }
                    AiAuthorityLevel.FULL_AUTOPILOT -> {
                        if (cls.riskLevel == CommandRiskLevel.SAFE || cls.riskLevel == CommandRiskLevel.MODERATE) {
                            LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                        } else {
                            LiveToolGateResult(
                                decision = LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
                                reason = cls.safetyReason,
                                confirmTarget = target,
                                confirmAction = action,
                                confirmPayload = payload,
                                confirmDescription = description
                            )
                        }
                    }
                }
            }

            return when (tool) {
                "AI_MODEL_SCAN" -> enforceClassification(
                    AiAppCommandTarget.AI_MODEL_SCAN,
                    "SCAN",
                    arg1.ifBlank { "refresh" },
                    "Quét lại danh sách Model AI"
                )
                "AI_MODEL_SELECT" -> enforceClassification(
                    AiAppCommandTarget.AI_MODEL_SELECT,
                    "SELECT",
                    arg1.trim(),
                    "Chuyển sang Model AI '${arg1.trim()}'"
                )
                "AI_MODEL_AUTO_FALLBACK" -> enforceClassification(
                    AiAppCommandTarget.AI_MODEL_AUTO_FALLBACK,
                    "PROBE",
                    listOf(arg1, arg2, arg3).filter { it.isNotBlank() }.joinToString(",").ifBlank { "probe" },
                    "Tự động dò & chuyển sang Model AI khỏe nhất"
                )
                "AI_MODEL_CONFIGURE" -> {
                    val raw = listOf(arg1, arg2, arg3).filter { it.isNotBlank() }.joinToString(",")
                    val normalizedRaw = raw.lowercase().replace(API_KEY_NORMALIZE_REGEX, "")
                    val isWipe = normalizedRaw.contains("apikey=") &&
                        AiCommandOsEngine.classifyAppCommand(AiAppCommandTarget.AI_MODEL_CONFIGURE, "CONFIGURE", raw).safetyReason.contains("Xóa trắng")
                    enforceClassification(
                        AiAppCommandTarget.AI_MODEL_CONFIGURE,
                        if (isWipe) "CLEAR_API_KEY" else "CONFIGURE",
                        raw,
                        if (isWipe) "Xóa API Key AI khỏi Keystore" else "Cập nhật cấu hình AI Provider ($raw)"
                    )
                }
                "APP_SET_MODE" -> enforceClassification(
                    AiAppCommandTarget.APP_SET_EXPERIENCE_MODE,
                    "SET",
                    arg1.trim(),
                    "Chuyển chế độ giao diện App (${arg1.trim()})"
                )
                "APP_NAVIGATE" -> enforceClassification(
                    AiAppCommandTarget.APP_NAVIGATE,
                    "OPEN",
                    arg1.trim(),
                    "Điều hướng màn hình App (${arg1.trim()})"
                )
                "APP_OPEN_MODEM_BROWSER" -> enforceClassification(
                    AiAppCommandTarget.APP_OPEN_MODEM_BROWSER,
                    "OPEN",
                    arg1.trim(),
                    "Mở trình duyệt quản trị Modem (${arg1.trim().ifBlank { "gateway" }})"
                )
                "APP_CONTROL_VPN" -> {
                    val op = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}" else arg1.trim()
                    enforceClassification(
                        AiAppCommandTarget.APP_VPN_CONTROL,
                        arg1.trim().ifBlank { "CONTROL" },
                        op,
                        "Điều khiển DPI Firewall VPN ($op)"
                    )
                }
                "APP_CONTROL_SERVICE" -> {
                    val svcKey = arg1.trim().uppercase().substringBefore(":")
                    val svcVal = if (arg1.contains(":")) arg1.substringAfter(":").trim() else arg2.trim()
                    val valUp = svcVal.uppercase()
                    when (svcKey) {
                        "WATCHDOG" -> enforceClassification(
                            AiAppCommandTarget.APP_WATCHDOG_CONTROL, "SET", svcVal, "Watchdog 24/7: $svcVal"
                        )
                        "COLLECTOR" -> enforceClassification(
                            AiAppCommandTarget.APP_COLLECTOR_CONTROL,
                            "SET",
                            svcVal,
                            "Syslog/NetFlow Collector: $svcVal",
                            forceHighImpactReason = if (valUp !in SERVICE_ENABLE_ALLOWLIST) {
                                "Tắt hoặc thay đổi không rõ trạng thái bật Syslog/NetFlow Collector làm giảm khả năng giám sát — bắt buộc người dùng xác nhận."
                            } else null
                        )
                        "AI_OBSERVER" -> enforceClassification(
                            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL, "SET", svcVal, "AI Observer nền: $svcVal"
                        )
                        "SLA_MONITOR" -> enforceClassification(
                            AiAppCommandTarget.APP_SLA_MONITOR_CONTROL, "SET", svcVal, "Đo SLA Ping: $svcVal"
                        )
                        "AUTO_PROFILE_SWITCH" -> enforceClassification(
                            AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH, "SET", svcVal, "Tự động chuyển Profile: $svcVal"
                        )
                        "DARK_THEME" -> enforceClassification(
                            AiAppCommandTarget.APP_THEME_CONTROL, "SET", svcVal, "Giao diện Sáng/Tối: $svcVal"
                        )
                        "DLP_THRESHOLD" -> enforceClassification(
                            AiAppCommandTarget.APP_DLP_THRESHOLD, "SET", svcVal, "Đặt ngưỡng DLP: $svcVal MB"
                        )
                        else -> LiveToolGateResult(
                            LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                            "Dịch vụ không được hỗ trợ: '$arg1'"
                        )
                    }
                }
                "APP_SLA_TARGET" -> {
                    val spec = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}${if (arg3.isNotBlank()) ":${arg3.trim()}" else ""}" else arg1.trim()
                    enforceClassification(AiAppCommandTarget.APP_SLA_TARGET, "UPDATE", spec, "Cập nhật SLA ($spec)")
                }
                "APP_VPS_SYNC" -> {
                    val op = arg1.trim().uppercase()
                    if (op in setOf("TEST_HEALTH", "HEALTH", "TEST", "CHECK_OTA", "OTA")) {
                        LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    } else {
                        enforceClassification(AiAppCommandTarget.APP_VPS_SYNC, op.ifBlank { "SYNC" }, op, "Đồng bộ VPS SOC ($op)")
                    }
                }
                "APP_PROFILE_MANAGE" -> {
                    val spec = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}" else arg1.trim()
                    val up = spec.uppercase()
                    when {
                        up == "LIST" || up.isBlank() -> LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                        up.startsWith("DELETE") -> enforceClassification(
                            AiAppCommandTarget.PROFILE_DELETE, "DELETE", spec.substringAfter(":", "").trim(), "Xóa Network Profile"
                        )
                        up.startsWith("RESET") -> enforceClassification(
                            AiAppCommandTarget.PROFILE_RESET_DATA, "RESET", spec.substringAfter(":", "").trim(), "Xóa sạch dữ liệu Profile"
                        )
                        up.startsWith("SWITCH") -> enforceClassification(
                            AiAppCommandTarget.PROFILE_SWITCH, "SWITCH", spec.substringAfter(":", "").trim(), "Chuyển Network Profile"
                        )
                        up.startsWith("CREATE") -> enforceClassification(
                            AiAppCommandTarget.PROFILE_CREATE, "CREATE", spec.substringAfter(":", "").trim(), "Tạo Network Profile mới"
                        )
                        else -> enforceClassification(
                            AiAppCommandTarget.PROFILE_RENAME, "MANAGE", spec, "Cập nhật Network Profile ($spec)"
                        )
                    }
                }
                "APP_SITE_MANAGE" -> {
                    val spec = if (arg2.isNotBlank()) "${arg1.trim()}:${arg2.trim()}${if (arg3.isNotBlank()) "::${arg3.trim()}" else ""}" else arg1.trim()
                    val up = spec.uppercase()
                    if (up == "LIST" || up.isBlank()) LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    else enforceClassification(AiAppCommandTarget.SITE_MANAGE, "MANAGE", spec, "Quản lý Company Site ($spec)")
                }
                "BLOCK_FIREWALL" -> {
                    val action = arg1.trim().ifBlank { "BLOCK_IP" }
                    val payload = "${action}::${arg2.trim()}"
                    enforceClassification(AiAppCommandTarget.APP_FIREWALL_RULE, action, payload, "Áp dụng luật DPI ($payload)")
                }
                "PLAYBOOK_MANAGE" -> {
                    val action = arg1.trim().ifBlank { "ENABLE" }
                    val payload = arg2.trim()
                    enforceClassification(AiAppCommandTarget.PLAYBOOK_MANAGE, action, payload, "Cập nhật Playbook tự động ($action:$payload)")
                }
                "RENAME_DEVICE" -> when {
                    effectiveAuthority == AiAuthorityLevel.ADVISORY_ONLY -> LiveToolGateResult(
                        LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                        "Chế độ Chỉ tư vấn: không tự đổi tên thiết bị"
                    )
                    !autoRenameEnabled -> LiveToolGateResult(
                        LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                        "Bỏ qua đổi tên '${arg1.trim()}' (cần bật tùy chọn Tự đặt tên thiết bị)"
                    )
                    else -> LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                }
                "TRUST_DEVICE" -> {
                    val rawTrust = arg2.trim().lowercase()
                    if (rawTrust == "true") {
                        // Marking unknown/rogue devices trusted suppresses rogue alerts — NEVER auto-executed in any tier!
                        LiveToolGateResult(
                            decision = LiveToolAuthorityDecision.REQUIRE_EXPLICIT_CONFIRM,
                            reason = "Đánh dấu thiết bị '${arg1.trim()}' là Tin cậy sẽ tắt cảnh báo máy lạ — yêu cầu người dùng tự xác nhận trong tab Thiết bị."
                        )
                    } else if (effectiveAuthority == AiAuthorityLevel.ADVISORY_ONLY) {
                        LiveToolGateResult(
                            decision = LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                            reason = "Chế độ Chỉ tư vấn: không tự thay đổi trạng thái tin cậy của ${arg1.trim()}"
                        )
                    } else {
                        LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    }
                }
                "WAKE_LAN" -> when (effectiveAuthority) {
                    AiAuthorityLevel.FULL_AUTOPILOT -> LiveToolGateResult(LiveToolAuthorityDecision.ALLOW)
                    AiAuthorityLevel.SAFE_AUTO -> LiveToolGateResult(
                        LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                        "Chế độ Tự sửa an toàn (SAFE_AUTO) không tự gửi Wake-on-LAN tới ${arg1.trim()}"
                    )
                    AiAuthorityLevel.ADVISORY_ONLY -> LiveToolGateResult(
                        LiveToolAuthorityDecision.DENY_INSUFFICIENT_AUTHORITY,
                        "Chế độ Chỉ tư vấn: không tự gửi Wake-on-LAN tới ${arg1.trim()}"
                    )
                }
                else -> LiveToolGateResult(
                    decision = LiveToolAuthorityDecision.DENY_BLOCKED,
                    reason = "Công cụ không được hỗ trợ: $toolName"
                )
            }
        }

        private fun normalizedOriginOf(rawUrl: String): String {
            val norm = SecurityConfigValidator.normalizeBaseUrl(rawUrl)
            return runCatching {
                val uri = URI(norm)
                val scheme = (uri.scheme ?: "").lowercase()
                val host = (uri.host ?: "").lowercase()
                val port = if (uri.port > 0) uri.port else if (scheme == "https") 443 else 80
                "$scheme://$host:$port"
            }.getOrDefault(norm.lowercase())
        }

        /**
         * B1/I1: Pure AI_MODEL_CONFIGURE applicator enforcing classification, explicit confirmation for
         * `baseUrl`/`apiKey` mutations, and clearing stale `apiKey` whenever `baseUrl` changes origin
         * without a new `apiKey` in the same payload.
         *
         * Security invariant: retaining an existing API key across an origin change is NEVER parsed
         * from untrusted `rawSpec` text — it can only be opted into via [confirmKeepApiKeyOnOriginChange]
         * from an explicit Kotlin UI control.
         */
        fun applyAiModelConfigureSpec(
            prevCfg: AiProviderConfig,
            prevAdv: AiAdvancedSettings,
            rawSpec: String,
            confirmedByUser: Boolean,
            confirmKeepApiKeyOnOriginChange: Boolean = false
        ): ModelConfigureResult {
            val cls = AiCommandOsEngine.classifyAppCommand(AiAppCommandTarget.AI_MODEL_CONFIGURE, "CONFIGURE", rawSpec)
            if (cls.riskLevel == CommandRiskLevel.BLOCKED) {
                return ModelConfigureResult(false, cls.safetyReason, prevCfg, prevAdv, changed = false)
            }
            if (cls.requiresExplicitConfirm && !confirmedByUser) {
                return ModelConfigureResult(false, cls.safetyReason, prevCfg, prevAdv, changed = false)
            }

            val pairs = rawSpec.split(',', ';', '\n')
                .map { it.trim() }
                .filter { it.contains('=') }
            if (pairs.isEmpty()) {
                return ModelConfigureResult(
                    false,
                    "Cú pháp cấu hình cần dạng key=value (VD: temperature=0.2,autoFallback=true)",
                    prevCfg,
                    prevAdv,
                    changed = false
                )
            }

            var cfg = prevCfg
            var adv = prevAdv
            val applied = mutableListOf<String>()
            val safetyRejectMsg = "Không cho phép AI tự thay đổi quyền hạn hoặc tắt lớp bảo vệ an toàn"
            var suppliedNewApiKey = false
            var changedBaseUrl = false

            for (pair in pairs) {
                val k = pair.substringBefore('=').trim().lowercase().replace('-', '_')
                val v = pair.substringAfter('=').trim()
                when (k) {
                    "baseurl", "base_url", "url" -> {
                        if (!confirmedByUser) {
                            return ModelConfigureResult(false, cls.safetyReason, prevCfg, prevAdv, changed = false)
                        }
                        val check = SecurityConfigValidator.validateHttpsUrl(v, "URL API AI")
                        if (!check.ok) return ModelConfigureResult(false, check.error, prevCfg, prevAdv, changed = false)
                        val normalized = SecurityConfigValidator.normalizeBaseUrl(v)
                        if (normalized != prevCfg.baseUrl) changedBaseUrl = true
                        cfg = cfg.copy(baseUrl = normalized)
                        applied += "baseUrl=$normalized"
                    }
                    "selectedmodel", "selected_model", "model" -> {
                        if (v.isBlank() || v.length > 128) {
                            return ModelConfigureResult(false, "Tên Model AI không hợp lệ", prevCfg, prevAdv, changed = false)
                        }
                        cfg = cfg.copy(
                            selectedModel = v,
                            availableModels = (listOf(v) + cfg.availableModels).distinct()
                        )
                        applied += "model=$v"
                    }
                    "apikey", "api_key" -> {
                        if (!confirmedByUser) {
                            return ModelConfigureResult(false, cls.safetyReason, prevCfg, prevAdv, changed = false)
                        }
                        val unquoted = v.trim('"', '\'')
                        val isClear = unquoted.isBlank() || unquoted.lowercase() in setOf("null", "none", "empty", "clear")
                        if (isClear) {
                            cfg = cfg.copy(apiKey = "")
                            suppliedNewApiKey = true
                            applied += "apiKey=CLEARED"
                        } else {
                            if (v.length > 512 || v.any { it == '\r' || it == '\n' }) {
                                return ModelConfigureResult(false, "API Key không hợp lệ", prevCfg, prevAdv, changed = false)
                            }
                            cfg = cfg.copy(apiKey = v)
                            suppliedNewApiKey = true
                            applied += "apiKey=***UPDATED***"
                        }
                    }
                    "temperature", "temp" -> {
                        val f = v.toFloatOrNull()?.coerceIn(0.0f, 1.0f)
                            ?: return ModelConfigureResult(false, "Temperature không hợp lệ: $v", prevCfg, prevAdv, changed = false)
                        adv = adv.copy(temperature = f)
                        applied += "temperature=$f"
                    }
                    "maxtokens", "max_tokens" -> {
                        val n = v.toIntOrNull()?.coerceIn(512, 16384)
                            ?: return ModelConfigureResult(false, "maxTokens không hợp lệ: $v", prevCfg, prevAdv, changed = false)
                        adv = adv.copy(maxTokens = n)
                        applied += "maxTokens=$n"
                    }
                    "autofallback", "auto_fallback", "autofallbackenabled" -> {
                        val b = parseBooleanSettingStatic(v)
                            ?: return ModelConfigureResult(false, "autoFallback phải là true/false", prevCfg, prevAdv, changed = false)
                        adv = adv.copy(autoFallbackEnabled = b)
                        applied += "autoFallback=$b"
                    }
                    "reasoningdepth", "reasoning_depth", "depth" -> {
                        val d = AiReasoningDepth.entries.firstOrNull { it.name.equals(v, true) }
                            ?: return ModelConfigureResult(false, "reasoningDepth hợp lệ: FAST, DEEP, ARCHITECT", prevCfg, prevAdv, changed = false)
                        adv = adv.copy(reasoningDepth = d)
                        applied += "depth=${d.name}"
                    }
                    "persona" -> {
                        val p = AiPersona.entries.firstOrNull { it.name.equals(v, true) }
                            ?: return ModelConfigureResult(false, "Persona hợp lệ: AUTOPILOT_COMMANDER, NOC_ARCHITECT, SOC_HUNTER, GUARDIAN_HOME", prevCfg, prevAdv, changed = false)
                        adv = adv.copy(persona = p)
                        applied += "persona=${p.name}"
                    }
                    "authority", "authoritylevel", "authority_level" -> {
                        return ModelConfigureResult(false, safetyRejectMsg, prevCfg, prevAdv, changed = false)
                    }
                    "maxtoolrounds", "max_tool_rounds" -> {
                        val n = v.toIntOrNull()?.coerceIn(1, 8)
                            ?: return ModelConfigureResult(false, "maxToolRounds phải trong 1..8", prevCfg, prevAdv, changed = false)
                        adv = adv.copy(maxToolRounds = n)
                        applied += "maxToolRounds=$n"
                    }
                    "enablelivetoolcalling", "live_tools", "livetools" -> {
                        val b = parseBooleanSettingStatic(v)
                            ?: return ModelConfigureResult(false, "liveTools phải là true/false", prevCfg, prevAdv, changed = false)
                        adv = adv.copy(enableLiveToolCalling = b)
                        applied += "liveTools=$b"
                    }
                    "enableaggressiveaudit", "aggressive_audit", "aggressiveaudit" -> {
                        val b = parseBooleanSettingStatic(v)
                            ?: return ModelConfigureResult(false, "aggressiveAudit phải là true/false", prevCfg, prevAdv, changed = false)
                        if (b) return ModelConfigureResult(false, safetyRejectMsg, prevCfg, prevAdv, changed = false)
                        adv = adv.copy(enableAggressiveAudit = false)
                        applied += "aggressiveAudit=false"
                    }
                    "browseraiautodrive", "browser_auto_drive", "autodrive" -> {
                        val b = parseBooleanSettingStatic(v)
                            ?: return ModelConfigureResult(false, "browserAutoDrive phải là true/false", prevCfg, prevAdv, changed = false)
                        if (b) return ModelConfigureResult(false, safetyRejectMsg, prevCfg, prevAdv, changed = false)
                        adv = adv.copy(browserAiAutoDrive = false)
                        applied += "browserAutoDrive=false"
                    }
                    "autobackupbeforerouterwrite", "auto_backup", "autobackup" -> {
                        val b = parseBooleanSettingStatic(v)
                            ?: return ModelConfigureResult(false, "autoBackup phải là true/false", prevCfg, prevAdv, changed = false)
                        if (!b) return ModelConfigureResult(false, safetyRejectMsg, prevCfg, prevAdv, changed = false)
                        adv = adv.copy(autoBackupBeforeRouterWrite = true)
                        applied += "autoBackup=true"
                    }
                }
            }

            if (applied.isEmpty()) {
                return ModelConfigureResult(false, "Không có tham số AI hợp lệ nào trong '$rawSpec'", prevCfg, prevAdv, changed = false)
            }

            // B1/I1: Prevent sending an old API key to a different origin when baseUrl changes without a new apiKey
            if (changedBaseUrl && !suppliedNewApiKey && !confirmKeepApiKeyOnOriginChange && prevCfg.apiKey.isNotBlank()) {
                val oldOrigin = normalizedOriginOf(prevCfg.baseUrl)
                val newOrigin = normalizedOriginOf(cfg.baseUrl)
                if (oldOrigin != newOrigin) {
                    cfg = cfg.copy(apiKey = "")
                    applied += "apiKey=CLEARED(origin changed)"
                }
            }

            val changed = cfg != prevCfg || adv != prevAdv
            return ModelConfigureResult(
                ok = true,
                message = "Đã cập nhật cấu hình AI: ${applied.joinToString(", ")}",
                nextConfig = cfg,
                nextAdvanced = adv,
                changed = changed
            )
        }

        private fun parseBooleanSettingStatic(raw: String): Boolean? = when (raw.trim().lowercase()) {
            "true", "1", "on", "yes", "bat", "bật" -> true
            "false", "0", "off", "no", "tat", "tắt" -> false
            else -> null
        }

        /**
         * I2: Fail-closed high-risk router resolution.
         * When `cmd.targetRouterId.isBlank()`, NEVER falls open to `findMatchingRouterForCurrentNetwork()`
         * for direct API/SSH execution — hands off strictly as read-only browser guidance.
         */
        fun resolveConfirmedHighRiskRouter(
            cmd: AiAppCommand,
            savedRouters: List<RouterProfile>,
            activeProfileId: String
        ): HighRiskRouterResolution {
            if (cmd.targetRouterId.isBlank()) {
                return HighRiskRouterResolution.BrowserGuidanceOnly(
                    "Lệnh chưa gắn cố định Router mục tiêu — chỉ mở trình duyệt quản trị để thao tác thủ công"
                )
            }
            val router = savedRouters.firstOrNull { it.id == cmd.targetRouterId }
                ?: return HighRiskRouterResolution.Rejected(
                    "Router mục tiêu (id=${cmd.targetRouterId}) không còn tồn tại — từ chối thực thi"
                )
            if (router.networkProfileId.isNotBlank() && router.networkProfileId != activeProfileId) {
                return HighRiskRouterResolution.Rejected(
                    "Router '${router.name}' thuộc Profile khác — từ chối thực thi chéo Profile"
                )
            }
            if (router.connectorType == RouterConnectorType.WEB_ADMIN ||
                router.connectorType == RouterConnectorType.UNIFI_REST_HTTPS ||
                (cmd.target == AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE &&
                    router.connectorType == RouterConnectorType.MIKROTIK_BINARY_API)
            ) {
                return HighRiskRouterResolution.BrowserGuidanceOnly(
                    "Router '${router.name}' (${router.connectorType.labelVi}) cần thao tác thủ công trên trình duyệt quản trị"
                )
            }
            return HighRiskRouterResolution.DirectRouter(router)
        }

        /**
         * I3: Truthful Stage 3 router service/port verification.
         * Prefixes any unclosed port, still-enabled insecure service, or failed probe with `"✗ "`
         * so [AiUserReportParser] renders `- ✗` instead of fake `- ✓`.
         */
        fun evaluateRouterPostFixVerification(
            succeededActions: List<AiRouterAction>,
            reprobedGateway: GatewayHardwareSignature?,
            postMikroTikSnap: MikroTikRestSnapshot?,
            routerMutatedViaMikroTikRest: Boolean
        ): List<String> {
            val out = mutableListOf<String>()
            val expectedClosedPorts = mutableSetOf<Int>()
            val disabledServiceNames = mutableSetOf<String>()

            for (act in succeededActions) {
                when (act.target) {
                    RouterCommandTarget.MIKROTIK_DISABLE_SERVICE -> {
                        val svc = act.payload.trim().lowercase()
                        if (svc.isNotBlank()) {
                            disabledServiceNames += svc
                            ROUTER_SERVICE_DEFAULT_PORTS[svc]?.let { expectedClosedPorts += it }
                        }
                    }
                    RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> {
                        val parts = act.payload.split(":")
                        val portSpec = (if (parts.size >= 2) parts[1] else act.payload).trim()
                        portSpec.split(',', ';').forEach { tok ->
                            tok.trim().toIntOrNull()?.takeIf { it in 1..65535 }?.let { expectedClosedPorts += it }
                        }
                    }
                    else -> Unit
                }
            }

            val touchedPorts = succeededActions.any {
                it.target == RouterCommandTarget.MIKROTIK_DISABLE_SERVICE ||
                    it.target == RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT ||
                    it.target == RouterCommandTarget.MIKROTIK_BLOCK_IP
            }
            if (touchedPorts) {
                if (reprobedGateway == null || reprobedGateway.probedAtMs <= 0L) {
                    out += "✗ Không thể kiểm chứng lại cổng quản trị trên cục phát (dò lại không phản hồi)"
                } else {
                    val stillOpen = expectedClosedPorts.filter { it in reprobedGateway.openMgmtPorts }.sorted()
                    if (stillOpen.isNotEmpty()) {
                        out += "✗ Kiểm chứng cổng trên cục phát (${reprobedGateway.gatewayIp}) thất bại: cổng ${stillOpen.joinToString()} vẫn đang mở"
                    } else {
                        val openStr = reprobedGateway.openMgmtPorts.joinToString().ifBlank { "đã khóa kín" }
                        out += "Kiểm chứng lại cổng quản trị trên cục phát (${reprobedGateway.gatewayIp}): [$openStr]"
                    }
                }
            }

            if (routerMutatedViaMikroTikRest) {
                if (postMikroTikSnap == null || postMikroTikSnap.error != null) {
                    out += "✗ Không thể đọc lại cấu hình RouterOS thực tế sau xử lý (${postMikroTikSnap?.error ?: "lỗi kết nối"})"
                } else {
                    val stillEnabled = disabledServiceNames.filter { svc ->
                        postMikroTikSnap.enabledInsecureServices.any { entry ->
                            entry.substringBefore(":").trim().equals(svc, ignoreCase = true)
                        }
                    }
                    if (stillEnabled.isNotEmpty()) {
                        out += "✗ RouterOS vẫn báo dịch vụ kém an toàn chưa tắt: ${stillEnabled.joinToString()}"
                    } else {
                        val insecureNow = postMikroTikSnap.enabledInsecureServices.joinToString().ifBlank { "không còn dịch vụ hở" }
                        out += "Đã đọc lại cấu hình RouterOS thực tế: dịch vụ kém an toàn = $insecureNow"
                    }
                }
            }
            return out
        }

        /**
         * I4: Pure bounded map insert helper (keeps insertion order, evicts oldest keys above [maxEntries]).
         */
        fun <K, V> putBoundedMapEntry(
            current: Map<K, V>,
            key: K,
            value: V,
            maxEntries: Int = MAX_HOST_AUDIT_ENTRIES
        ): Map<K, V> {
            val next = LinkedHashMap(current)
            next.remove(key)
            next[key] = value
            val iter = next.entries.iterator()
            while (next.size > maxEntries && iter.hasNext()) {
                iter.next()
                iter.remove()
            }
            return next
        }

        /**
         * I5: Stale pre-await credential resurrection guards — abort post-await writes if vault was wiped.
         */
        fun canCommitPostAwaitAiConfig(latest: AiProviderConfig): Boolean = latest.apiKey.isNotBlank()

        fun canCommitPostAwaitVpsConfig(latest: VpsSyncConfig): Boolean = latest.apiToken.isNotBlank()

        /**
         * Stamps offline/remediation report actions and app commands with live execution identity
         * so 1-tap buttons pass [isValidExecutionIdentity] rather than failing with blank/zero identity.
         */
        internal fun stampOfflineReportIdentity(
            report: AiFinalUserReport,
            sessionId: String,
            profileId: String,
            profileEpoch: Long,
            primaryRouterId: String = ""
        ): AiFinalUserReport = report.copy(
            pendingActions = report.pendingActions
                .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                .map { act ->
                    act.copy(
                        sessionId = sessionId,
                        profileId = profileId,
                        profileEpoch = profileEpoch
                    )
                },
            pendingAppCommands = report.pendingAppCommands
                .filter { it.riskLevel != CommandRiskLevel.BLOCKED }
                .map { cmd ->
                    cmd.copy(
                        sessionId = sessionId,
                        profileId = profileId,
                        profileEpoch = profileEpoch,
                        targetRouterId = cmd.targetRouterId.ifBlank {
                            if (cmd.target in ROUTER_HIGH_RISK_TARGETS) primaryRouterId else ""
                        }
                    )
                }
        )

        /**
         * Fail-closed execution identity check (no blank/zero bypass).
         */
        fun isValidExecutionIdentity(
            cmdSessionId: String,
            cmdProfileId: String,
            cmdProfileEpoch: Long,
            currentSessionId: String,
            currentProfileId: String,
            currentProfileEpoch: Long
        ): Boolean {
            if (currentSessionId.isBlank() || cmdSessionId != currentSessionId) return false
            if (cmdProfileEpoch <= 0L || cmdProfileEpoch != currentProfileEpoch) return false
            if (cmdProfileId != currentProfileId) return false
            return true
        }

        /**
         * Exact-action high-risk approval gate: requires matching pending queue entry, identical target/action/payload/targetRouterId,
         * and valid current session/profile/epoch identity on BOTH pending and submitted commands.
         */
        fun isExactHighRiskApprovalMatch(
            cmd: AiAppCommand,
            pending: AiAppCommand?,
            currentSessionId: String,
            currentProfileId: String,
            currentProfileEpoch: Long
        ): Boolean {
            if (pending == null) return false
            if (pending.id != cmd.id) return false
            if (pending.target != cmd.target || pending.action != cmd.action || pending.payload != cmd.payload) return false
            if (pending.targetRouterId != cmd.targetRouterId) return false
            return isValidExecutionIdentity(
                pending.sessionId,
                pending.profileId,
                pending.profileEpoch,
                currentSessionId,
                currentProfileId,
                currentProfileEpoch
            ) && isValidExecutionIdentity(
                cmd.sessionId,
                cmd.profileId,
                cmd.profileEpoch,
                currentSessionId,
                currentProfileId,
                currentProfileEpoch
            )
        }

        /**
         * Ancestor-aware profile scope teardown: cancels every child of [oldJob] that does not
         * contain [excludeJob]. When [excludeJob] is a descendant, calls `oldJob.complete()` so
         * the old SupervisorJob finishes once the preserved branch completes (no leaked active job).
         */
        fun cancelOrCompleteJobTree(oldJob: CompletableJob, excludeJob: Job?) {
            if (excludeJob == null) {
                oldJob.cancel()
                return
            }
            var containsExcluded = false
            for (child in oldJob.children) {
                if (child.isOrContainsJob(excludeJob)) {
                    containsExcluded = true
                } else {
                    child.cancel()
                }
            }
            if (containsExcluded) {
                oldJob.complete()
            } else {
                oldJob.cancel()
            }
        }

        /**
         * Returns true when [executeAiAppCommandInternal] must gate & enqueue the command for
         * explicit user confirmation. Once [confirmedByUser] is true (exclusively after exact-match
         * pending-queue + identity validation in [approveHighRiskCommand]), non-BLOCKED commands
         * execute instead of looping back into the pending queue.
         */
        fun shouldRequireConfirmationGate(
            cmdRequiresConfirm: Boolean,
            classification: AiCommandOsEngine.AppCommandClassification,
            confirmedByUser: Boolean
        ): Boolean = !confirmedByUser && (cmdRequiresConfirm || classification.requiresExplicitConfirm)

        /**
         * Guard preventing an orphaned or displaced `appCommandJob` `finally` block from clearing
         * `_aiBusy` when a profile switch or another active AI job (`aiAnalysisJob`/`fullSweepJob`)
         * owns the busy indicator.
         */
        fun shouldClearAiBusyOnAppCommandFinally(
            me: Job?,
            currentAppCommandJob: Job?,
            currentAiAnalysisJob: Job?,
            currentFullSweepJob: Job?
        ): Boolean =
            me != null &&
                currentAppCommandJob === me &&
                currentAiAnalysisJob?.isActive != true &&
                currentFullSweepJob?.isActive != true

        /**
         * Extracts the normalized rule value from an `APP_FIREWALL_RULE` audit `targetLabel`,
         * properly handling both `BLOCK_IP::1.2.3.4` (`::`) and legacy `BLOCK_IP:1.2.3.4` (`:`).
         */
        fun extractFirewallAuditTargetValue(targetLabel: String): String =
            targetLabel.substringAfter("::", targetLabel.substringAfter(":")).trim()

        /**
         * Finds the matching un-undone `APP_FIREWALL_RULE` audit entry for Stage 3 auto-rollback.
         */
        fun findFirewallRuleAuditForRollback(
            logs: List<AiCommandAuditEntry>,
            missingVal: String,
            sinceMs: Long
        ): AiCommandAuditEntry? = logs.firstOrNull {
            it.timestampMs >= sinceMs &&
                !it.undone &&
                it.commandName == "APP_FIREWALL_RULE" &&
                it.undoToken.isNotBlank() &&
                (it.undoToken.substringAfter(":").equals(missingVal, ignoreCase = true) ||
                    extractFirewallAuditTargetValue(it.targetLabel).equals(missingVal, ignoreCase = true))
        }

        /**
         * Strict allowlist for AI's live [AI_TOOL:ROUTER_READ] tool delegated to
         * [RouterAutomationEngine.isSafeReadOnlyDiagnosticCommand] so there is a single anchored allowlist.
         */
        fun isSafeReadOnlyRouterCommand(rawCmd: String): Boolean =
            RouterAutomationEngine.isSafeReadOnlyDiagnosticCommand(rawCmd)
    }

    private fun formatPlaybookListSummary(): String {
        val list = repo.playbooks.value
        val runs = repo.playbookRuns.value
        return buildString {
            appendLine("Playbook tự động (${list.size}):")
            list.forEach { pb ->
                appendLine("- ${pb.id} [${if (pb.enabled) "BẬT" else "TẮT"}] | ${pb.name} (${pb.triggerType.name} -> ${pb.actionType.name})")
            }
            if (runs.isNotEmpty()) {
                appendLine("Lần chạy gần nhất (${runs.size}):")
                runs.take(5).forEach { r ->
                    appendLine("- ${r.id} | pb=${r.playbookId} | undone=${r.undone} | ${r.actionTaken}")
                }
            }
        }.trim()
    }

    private fun managePlaybookByAi(
        action: String,
        payload: String,
        epoch: Long,
        canMutate: Boolean
    ): Triple<Boolean, String, String> {
        val cls = AiCommandOsEngine.classifyAppCommand(AiAppCommandTarget.PLAYBOOK_MANAGE, action, payload)
        if (cls.riskLevel == CommandRiskLevel.BLOCKED) {
            return Triple(false, cls.safetyReason, "")
        }
        if (!canMutate) {
            return Triple(false, "Chế độ Chỉ tư vấn: không tự thay đổi Playbook", "")
        }
        if (epoch != repo.currentProfileEpoch()) {
            return Triple(false, "Profile mạng đã thay đổi — hủy thao tác Playbook", "")
        }
        val (op, arg) = AiCommandOsEngine.parseSafePlaybookOpArg(action, payload)

        return when (op) {
            "ENABLE", "ON", "DISABLE", "OFF", "TOGGLE" -> {
                val pb = repo.playbooks.value.firstOrNull {
                    it.id.equals(arg, ignoreCase = true) || it.triggerType.name.equals(arg, ignoreCase = true)
                } ?: return Triple(false, "Không tìm thấy Playbook '$arg'", "")
                val nextEnabled = when (op) {
                    "ENABLE", "ON" -> true
                    "DISABLE", "OFF" -> false
                    else -> !pb.enabled
                }
                val updated = repo.setPlaybookEnabled(pb.id, nextEnabled, expectedEpoch = epoch)
                val undo = if (updated) "PLAYBOOK_MANAGE:${if (nextEnabled) "DISABLE" else "ENABLE"}:${pb.id}" else ""
                Triple(updated, "Đã ${if (nextEnabled) "bật" else "tắt"} Playbook '${pb.name}'", undo)
            }
            "UNDO" -> {
                val run = repo.playbookRuns.value.firstOrNull { it.id == arg }
                    ?: return Triple(false, "Không tìm thấy lịch sử Playbook '$arg'", "")
                val plan = AutomationPlaybookEngine.buildUndoPlan(run, repo.activeProfileId.value)
                    ?: return Triple(false, "Không thể hoàn tác lần chạy '$arg' (đã hoàn tác hoặc thuộc Profile khác)", "")
                plan.removeRuleId?.let { repo.deleteFirewallRule(it) }
                plan.disablePackId?.let { repo.setShieldPackEnabled(it, false, expectedEpoch = epoch) }
                if (plan.stopPcap && repo.vpnRunning.value && repo.pcapRecording.value) {
                    togglePcapRecording()
                }
                repo.markPlaybookRunUndone(run.id, expectedEpoch = epoch)
                Triple(true, "Đã hoàn tác Playbook '${run.playbookId}' (${run.id})", "")
            }
            "ENABLE_PACK", "DISABLE_PACK", "SHIELD_PACK" -> {
                val packId = ShieldPackId.entries.firstOrNull { it.name.equals(arg, ignoreCase = true) }
                    ?: return Triple(false, "Không tìm thấy Shield Pack '$arg'", "")
                val enable = op != "DISABLE_PACK"
                val wasOn = packId in repo.activeShieldPacks.value
                repo.setShieldPackEnabled(packId, enable, expectedEpoch = epoch)
                val undo = if (wasOn != enable) "PLAYBOOK_MANAGE:${if (enable) "DISABLE_PACK" else "ENABLE_PACK"}:${packId.name}" else ""
                Triple(true, "Đã ${if (enable) "bật" else "tắt"} ${packId.labelVi}", undo)
            }
            "CREATE_RULE" -> {
                val rTypeStr = arg.substringBefore("::", "").trim().uppercase()
                val rVal = arg.substringAfter("::", "").trim()
                val rType = when (rTypeStr) {
                    "BLOCK_IP" -> RuleType.BLOCK_IP
                    "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                    "BLOCK_PORT" -> RuleType.BLOCK_PORT
                    else -> null
                } ?: return Triple(false, "Loại luật Playbook không hợp lệ: '$rTypeStr'", "")
                val added = repo.addFirewallRule(rType, rVal, "[Playbook AI] Chặn $rVal", expectedEpoch = epoch, origin = "PLAYBOOK")
                if (added) {
                    val createdId = repo.rules.value.firstOrNull { it.type == rType && it.value.equals(rVal, true) }?.id.orEmpty()
                    Triple(true, "Đã tạo luật Playbook ${rType.labelVi} = $rVal", if (createdId.isNotBlank()) "APP_FIREWALL_RULE_ID:$createdId" else "")
                } else {
                    Triple(false, "Luật '$rVal' đã tồn tại hoặc không hợp lệ", "")
                }
            }
            else -> Triple(false, cls.safetyReason, "")
        }
    }
}
