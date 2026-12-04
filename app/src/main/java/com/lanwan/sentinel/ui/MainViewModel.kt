package com.lanwan.sentinel.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.lanwan.sentinel.SentinelApplication
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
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
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs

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

    private val _slaMonitoring = MutableStateFlow(false)
    val slaMonitoring: StateFlow<Boolean> = _slaMonitoring.asStateFlow()

    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()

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

    private val _deepAuditStatus = MutableStateFlow("Sẵn sàng Kiểm toán Lỗ hổng Thực chiến (12 giao thức • UPnP • SNMP ARP • ONT Ẩn • Kernel)")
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
    private val refreshNetworkJobRef = AtomicReference<Job?>(null)
    private val networkChangeDebounceJobRef = AtomicReference<Job?>(null)
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null

    init {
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
     * Cancels ALL in-flight scans/tools from the previous profile, clears every transient ViewModel state,
     * resets the VPN service's in-memory FirewallDlpEngine flow map, and updates default browser/SLA targets.
     */
    private fun handleProfileTransition(
        newSnap: LocalNetworkSnapshot,
        cancelLanScan: Boolean = true,
        cancelFullSweep: Boolean = true,
        cancelRefreshJob: Boolean = false
    ) {
        if (cancelRefreshJob) {
            refreshNetworkJobRef.getAndSet(null)?.cancel()
            networkChangeDebounceJobRef.getAndSet(null)?.cancel()
        }
        if (cancelLanScan) {
            lanScanJob?.cancel()
            lanScanJob = null
            _isScanningLan.value = false
        }
        if (cancelFullSweep) {
            fullSweepJob?.cancel()
            fullSweepJob = null
            _fullSweepBusy.value = false
            _aiBusy.value = false
        }
        aiAnalysisJob?.cancel()
        aiAnalysisJob = null
        deepAuditJob?.cancel()
        deepAuditJob = null
        forensicsJob?.cancel()
        forensicsJob = null
        meshJob?.cancel()
        meshJob = null
        hostAuditJob?.cancel()
        hostAuditJob = null
        portScanJob?.cancel()
        portScanJob = null
        speedTestJob?.cancel()
        speedTestJob = null
        slaJob?.cancel()
        slaJob = null
        _slaMonitoring.value = false
        wifiScanJob?.cancel()
        wifiScanJob = null
        pingToolJob?.cancel()
        pingToolJob = null

        _wifiScanning.value = false
        _pingRunning.value = false
        _isScanningPorts.value = false
        _portScanProgress.value = 0f
        _speedTestBusy.value = false
        _deepAuditBusy.value = false
        _forensicsBusy.value = false
        _meshBusy.value = false
        _hostAuditBusy.value = false
        if (cancelLanScan) _scanProgress.value = 0f
        if (cancelFullSweep) _autopilotProgress.value = 0f
        _scanStatus.value = "Sẵn sàng quét toàn bộ LAN"
        if (cancelFullSweep) _fullSweepStatus.value = "Sẵn sàng để AI kiểm tra & xử lý mạng"
        _deepAuditStatus.value = "Sẵn sàng Kiểm toán Lỗ hổng Thực chiến (12 giao thức • UPnP • SNMP ARP • ONT Ẩn • Kernel)"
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
        _liveAiToolEvents.value = emptyList()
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
    fun switchNetworkProfile(profileId: String) {
        viewModelScope.launch {
            refreshNetworkJobRef.getAndSet(null)?.cancel()
            networkChangeDebounceJobRef.getAndSet(null)?.cancel()
            val switched = repo.switchToProfile(profileId) ?: return@launch
            val snap = withContext(Dispatchers.IO) {
                LocalNetworkInfoProvider.readSnapshot(getApplication())
            }
            handleProfileTransition(snap, cancelRefreshJob = true)
            val matchesLiveNetwork = snap.isConnected && (
                (switched.networkKey.isNotBlank() && switched.networkKey == NetworkContextManager.computeNetworkKey(snap)) ||
                    NetworkContextManager.scoreProfileMatch(switched, snap) >= 50
                )
            if (matchesLiveNetwork) {
                initDefaultSlaTargets(snap, forceReplaceDefaults = true)
                scanWifiSpectrum()
            }
            postToast("Đã chuyển sang Profile: ${switched.name} (${switched.devices.size} thiết bị • ${switched.alerts.size} cảnh báo)")
        }
    }

    fun createFreshNetworkProfile(name: String, bindCurrentNetwork: Boolean = true) {
        viewModelScope.launch {
            refreshNetworkJobRef.getAndSet(null)?.cancel()
            networkChangeDebounceJobRef.getAndSet(null)?.cancel()
            val snap = withContext(Dispatchers.IO) {
                LocalNetworkInfoProvider.readSnapshot(getApplication())
            }
            val created = repo.createNewProfile(name, bindCurrentNetwork, liveSnapshot = snap)
            handleProfileTransition(snap, cancelRefreshJob = true)
            if (bindCurrentNetwork && snap.isConnected) {
                val epoch = repo.currentProfileEpoch()
                initDefaultSlaTargets(snap, forceReplaceDefaults = true)
                scanWifiSpectrum()
                // Enrich the brand-new profile with fresh WAN/router info without pulling old profile state
                val freshJob = viewModelScope.launch {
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
                    repo.reconcileActiveProfileWithHardwareAndWan(gwSig, freshWan, snap, expectedEpoch = epoch)
                    val (ok, note) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    repo.updateWanTelemetry(
                        repo.wanTelemetry.value.copy(dnsIntegrityOk = ok, dnsIntegrityNote = note),
                        expectedEpoch = epoch
                    )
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
            val wasActive = repo.activeProfileId.value == profileId
            if (repo.deleteProfile(profileId)) {
                if (wasActive) {
                    val snap = withContext(Dispatchers.IO) {
                        LocalNetworkInfoProvider.readSnapshot(getApplication())
                    }
                    handleProfileTransition(snap, cancelRefreshJob = true)
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true)
                }
                postToast("Đã xóa Profile Mạng khỏi bộ nhớ")
            }
        }
    }

    fun bindCurrentNetworkToProfile(profileId: String) {
        viewModelScope.launch {
            val bound = repo.bindCurrentNetworkToProfile(profileId)
            if (bound != null) {
                val snap = repo.localNetwork.value
                handleProfileTransition(snap, cancelRefreshJob = true)
                initDefaultSlaTargets(snap, forceReplaceDefaults = true)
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
            repo.resetCurrentNetworkData()
            val snap = withContext(Dispatchers.IO) {
                LocalNetworkInfoProvider.readSnapshot(getApplication())
            }
            handleProfileTransition(snap, cancelRefreshJob = true)
            repo.updateLocalNetwork(snap)
            initDefaultSlaTargets(snap, forceReplaceDefaults = true)
            scanWifiSpectrum()
            refreshNetworkAndWan(autoScanIfSwitched = false)
            postToast("Đã làm sạch toàn bộ dữ liệu của Profile hiện tại — sẵn sàng quét mới!")
        }
    }

    fun checkOtaUpdate(silent: Boolean = false) {
        if (_otaBusy.value) return
        viewModelScope.launch {
            _otaBusy.value = true
            _otaChecking.value = true
            try {
                val url = repo.vpsConfig.value.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }
                val res = OtaUpdater.checkForUpdate(url)
                _otaStatus.value = res.statusMessage
                _otaUpdateInfo.value = if (res.hasUpdate) res.info else null
                if (!silent) {
                    postToast(res.statusMessage)
                }
            } finally {
                _otaChecking.value = false
                _otaBusy.value = false
            }
        }
    }

    fun downloadAndInstallOta(onReadyToInstall: (File) -> Unit) {
        val info = _otaUpdateInfo.value ?: return
        if (_otaBusy.value) return
        viewModelScope.launch {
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
                _otaDownloading.value = false
                _otaBusy.value = false
            }
        }
    }

    // --- Wi-Fi Spectrum & Channel Overlap ---
    fun scanWifiSpectrum() {
        if (_wifiScanning.value) return
        wifiScanJob?.cancel()
        wifiScanJob = viewModelScope.launch {
            _wifiScanning.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val bssid = repo.localNetwork.value.wifiBssid
                val snap = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), bssid)
                if (epoch != repo.currentProfileEpoch()) return@launch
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
                _wifiScanning.value = false
            }
        }
    }

    // --- MikroTik REST HTTPS & Router Vault ---
    fun saveRouterProfileValidated(profile: RouterProfile): Boolean {
        val check = SecurityConfigValidator.validateRouterProfile(profile)
        if (!check.ok) {
            postToast(check.error)
            return false
        }
        val scoped = profile.copy(networkProfileId = profile.networkProfileId.ifBlank { repo.activeProfileId.value })
        val saved = repo.saveRouterProfile(scoped)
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
        viewModelScope.launch {
            _mikrotikRestBusy.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val snap = MikroTikRestClient.fetchRouterSnapshot(
                    baseUrl = profile.urlOrHost,
                    username = profile.username,
                    password = profile.password,
                    allowSelfSignedLan = profile.allowSelfSignedLan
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
                _mikrotikRestBusy.value = false
            }
        }
    }

    fun fetchEnterpriseConnector(profile: RouterProfile) {
        viewModelScope.launch {
            _mikrotikRestBusy.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val (snap, leases) = when (profile.connectorType) {
                    RouterConnectorType.UNIFI_REST_HTTPS -> EnterpriseConnectors.fetchUniFiSnapshot(
                        baseUrl = profile.urlOrHost,
                        username = profile.username,
                        password = profile.password,
                        allowSelfSignedLan = profile.allowSelfSignedLan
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
                _mikrotikRestBusy.value = false
            }
        }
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
        viewModelScope.launch {
            _vpsBusy.value = true
            try {
                _vpsStatusNote.value = "Đang kiểm tra kết nối HTTPS tới ${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}..."
                val res = VpsSyncClient.testHealth(repo.vpsConfig.value)
                _vpsStatusNote.value = res.message
                postToast(res.message)
            } finally {
                _vpsBusy.value = false
            }
        }
    }

    fun syncTelemetryToVpsNow() {
        if (_vpsBusy.value) return
        viewModelScope.launch {
            _vpsBusy.value = true
            try {
                val cfg = repo.vpsConfig.value
                val corr = repo.recomputeCorrelation()
                _vpsStatusNote.value = "Đang đẩy snapshot mã hóa đường truyền (đã ẩn mật khẩu) lên ${cfg.baseUrl}..."
                val res = VpsSyncClient.pushRedactedTelemetry(
                    config = cfg,
                    siteName = repo.activeSite()?.name.orEmpty(),
                    localNet = repo.localNetwork.value,
                    wan = repo.wanTelemetry.value,
                    correlation = corr,
                    devices = repo.devices.value,
                    alerts = repo.alerts.value,
                    wifiScan = repo.wifiScan.value
                )
                val latestVps = repo.vpsConfig.value
                if (latestVps.apiToken.isNotBlank()) {
                    repo.updateVpsConfig(latestVps.copy(lastSyncMs = System.currentTimeMillis(), lastSyncStatus = res.message))
                }
                _vpsStatusNote.value = res.message
                postToast(res.message)
            } finally {
                _vpsBusy.value = false
            }
        }
    }

    fun pullFirewallPolicyFromVps() {
        if (_vpsBusy.value) return
        viewModelScope.launch {
            _vpsBusy.value = true
            try {
                val cfg = repo.vpsConfig.value
                val res = VpsSyncClient.pullFirewallPolicy(cfg)
                if (res.ok && res.pulledRules.isNotEmpty()) {
                    res.pulledRules.forEach { r ->
                        repo.addFirewallRule(r.type, r.value, r.reason)
                    }
                }
                _vpsStatusNote.value = res.message
                postToast(res.message)
            } finally {
                _vpsBusy.value = false
            }
        }
    }

    fun backupDeviceConfigViaSsh(ip: String, deviceName: String, port: Int, user: String, pass: String, exportCmd: String) {
        viewModelScope.launch {
            _sshBusy.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val res = SshClientManager.executeCommand(ip, port, user, pass, exportCmd)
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
                _sshBusy.value = false
            }
        }
    }

    fun compareConfigBackups(older: ConfigBackupRecord, newer: ConfigBackupRecord) {
        val diff = ConfigDiffEngine.computeDiff(older.content, newer.content)
        _lastConfigDiff.value = diff.toUnifiedText()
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
        viewModelScope.launch {
            _aiBusy.value = true
            try {
                _aiStatusNote.value = "Đang quét danh sách model từ ${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}/models..."
                val res = AiNetworkAnalyzer.fetchAvailableModels(baseUrl, apiKey)
                res.fold(
                    onSuccess = { models ->
                        val curr = repo.aiConfig.value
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
                _aiBusy.value = false
            }
        }
    }

    fun testAiProvider(baseUrl: String, apiKey: String, selectedModel: String) {
        if (_aiBusy.value) return
        if (!saveAiProviderSettings(baseUrl, apiKey, selectedModel)) return
        viewModelScope.launch {
            _aiBusy.value = true
            try {
                _aiStatusNote.value = "Đang kiểm tra kết nối HTTPS & chạy thử model..."
                val cfg = repo.aiConfig.value
                val res = AiNetworkAnalyzer.testProviderConnection(cfg)
                val latest = repo.aiConfig.value
                if (res.success) {
                    val models = AiNetworkAnalyzer.fetchAvailableModels(cfg.baseUrl, cfg.apiKey).getOrDefault(latest.availableModels)
                    if (latest.apiKey.isNotBlank()) {
                        repo.updateAiConfig(
                            latest.copy(
                                availableModels = models,
                                selectedModel = res.modelUsed.ifBlank { latest.selectedModel },
                                lastTestedMs = System.currentTimeMillis(),
                                lastTestStatus = "OK (${res.latencyMs}ms • ${res.modelUsed})"
                            )
                        )
                    }
                    _aiStatusNote.value = res.content
                    postToast("AI Provider hoạt động tốt (${res.latencyMs}ms)")
                } else {
                    if (latest.apiKey.isNotBlank()) {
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
                _aiBusy.value = false
            }
        }
    }

    fun runAiNetworkAnalysis(mode: AiAnalysisMode, customQuestion: String = "") {
        if (_aiBusy.value) return
        val cfg = repo.aiConfig.value
        if (!cfg.isConfigured) {
            postToast("Chưa cấu hình API Key trong Cài đặt -> Tùy chỉnh AI")
            return
        }
        aiAnalysisJob?.cancel()
        aiAnalysisJob = viewModelScope.launch {
            _aiBusy.value = true
            try {
                val epoch = repo.currentProfileEpoch()
                val siteName = repo.activeSite()?.name.orEmpty()
                val riskyPkts = repo.packets.value.filter {
                    it.action != PacketAction.ALLOWED || it.risk.weight >= RiskLevel.MEDIUM.weight || it.protocol == PacketProtocol.SYSLOG
                }
                val corr = repo.recomputeCorrelation()
                val snapshot = AiNetworkAnalyzer.buildRedactedSnapshot(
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
                    advanced = repo.aiAdvancedSettings.value
                )
                if (epoch == repo.currentProfileEpoch()) {
                    if (res.success) {
                        val displayContent = AiUserReportParser.stripAllControlTags(res.content).ifBlank { res.content }
                        repo.appendAiMessage(
                            role = "assistant",
                            content = displayContent,
                            modeLabel = "${mode.labelVi} • ${res.latencyMs}ms",
                            modelUsed = res.modelUsed,
                            suggestedRules = res.suggestedRules,
                            suggestedRouterActions = res.suggestedRouterActions,
                            expectedEpoch = epoch
                        )
                        val extras = buildList {
                            if (res.suggestedRouterActions.isNotEmpty()) add("${res.suggestedRouterActions.size} lệnh Router")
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
                _aiBusy.value = false
            }
        }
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
        viewModelScope.launch {
            _browserAiBusy.value = true
            _browserLastSnapshot.value = snapshot
            try {
                val corr = repo.recomputeCorrelation()
                val netCtx = AiNetworkAnalyzer.buildRedactedSnapshot(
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
                val adv = repo.aiAdvancedSettings.value
                val res = AiNetworkAnalyzer.analyzeWebAdminPage(
                    config = cfg,
                    page = snapshot,
                    networkContext = netCtx,
                    userGoal = userGoal,
                    advanced = adv
                )
                if (res.success) {
                    _browserAiReply.value = AiUserReportParser.stripAllControlTags(res.content)
                    _browserWebActions.value = res.suggestedWebActions
                    _browserRouterActions.value = res.suggestedRouterActions
                    // In FULL_AUTOPILOT + browserAiAutoDrive, auto-fill/select/toggle form fields (keep final submit safe or driven)
                    if (adv.browserAiAutoDrive && adv.authorityLevel == AiAuthorityLevel.FULL_AUTOPILOT && res.suggestedWebActions.isNotEmpty()) {
                        val safeDomOps = res.suggestedWebActions.filter {
                            it.type == WebDomActionType.FILL || it.type == WebDomActionType.SELECT || it.type == WebDomActionType.TOGGLE
                        }
                        if (safeDomOps.isNotEmpty()) {
                            onAutoDriveWebActions(safeDomOps)
                            postToast("AI đã tự điền ${safeDomOps.size} trường cấu hình trên trang — kiểm tra rồi bấm Áp dụng!")
                        } else {
                            postToast("AI đã phân tích xong trang (${res.suggestedWebActions.size} thao tác sẵn sàng)")
                        }
                    } else {
                        postToast("AI đã đọc xong trang (${res.latencyMs}ms)")
                    }
                } else {
                    _browserAiReply.value = "Lỗi gọi AI: ${res.error}"
                    postToast("Lỗi AI Trình duyệt: ${res.error}")
                }
            } finally {
                _browserAiBusy.value = false
            }
        }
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
        fullSweepJob?.cancel()
        fullSweepJob = viewModelScope.launch {
            _fullSweepBusy.value = true
            _autopilotProgress.value = 0.08f
            try {
                // 1. Local network state
                _fullSweepStatus.value = "AI đang kiểm tra kết nối Wi-Fi và mạng hiện tại..."
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val switched = repo.updateLocalNetwork(snap)
                if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false)
                initDefaultSlaTargets(snap, forceReplaceDefaults = switched)
                var epoch = repo.currentProfileEpoch()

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
                    val wanJob = async { WanMonitorEngine.fetchPublicWanInfo(repo.wanTelemetry.value) }
                    val gwJob = async {
                        if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        } else null
                    }
                    wanJob.await() to gwJob.await()
                }
                val wanSwitched = repo.reconcileActiveProfileWithHardwareAndWan(gwSigQuick, updatedWan, snap, expectedEpoch = epoch)
                if (wanSwitched) {
                    handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false)
                    epoch = repo.currentProfileEpoch()
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true)
                    if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                        val refound = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, _ ->
                            _scanProgress.value = pct
                        }
                        repo.upsertDevices(refound, markMissingOffline = true, expectedEpoch = epoch)
                    }
                }
                val (dnsOk, dnsNote) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                repo.updateWanTelemetry(repo.wanTelemetry.value.copy(dnsIntegrityOk = dnsOk, dnsIntegrityNote = dnsNote), expectedEpoch = epoch)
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
                    repo.updatePingTargets(syncedTargets)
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
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan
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
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan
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

                // 5. Mesh Topology + Full Deep Active Audit (12-protocol Exploit Verify, UPnP NAT, SNMP ARP, Upstream ONT, Kernel/Root)
                val meshReport = MeshNetworkAnalyzer.analyzeMeshTopology(
                    localNet = repo.localNetwork.value,
                    wifiScan = repo.wifiScan.value,
                    devices = repo.devices.value,
                    roamingHistory = repo.roamingHistory.value
                )
                repo.updateMeshReport(meshReport, expectedEpoch = epoch)

                val deepAuditReport = if (repo.aiAdvancedSettings.value.enableAggressiveAudit) {
                    _autopilotProgress.value = 0.76f
                    val audit = ActiveServiceExploitAuditor.runFullSystemAudit(
                        context = getApplication(),
                        localNet = repo.localNetwork.value,
                        devices = repo.devices.value,
                        natPathSummary = forensicsReport.natPathSummary
                    ) { st -> _fullSweepStatus.value = st }
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    repo.updateDeepAuditReport(audit, expectedEpoch = epoch)
                    audit
                } else repo.lastDeepAuditReport.value

                val corr = repo.recomputeCorrelation()
                val aiCfg = repo.aiConfig.value
                val autoFixOn = repo.aiAutoObserver.value.aiAutoFixSafeEnabled

                if (!aiCfg.isConfigured) {
                    _autopilotProgress.value = 1f
                    val fallback = AiUserReportParser.buildLocalFallbackUserReport(
                        userRequest = cleanRequest,
                        localNet = repo.localNetwork.value,
                        wan = repo.wanTelemetry.value,
                        devices = repo.devices.value,
                        wifiScan = repo.wifiScan.value,
                        correlation = corr,
                        forensics = forensicsReport,
                        meshReport = meshReport,
                        deepAudit = deepAuditReport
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
                val riskyPkts = repo.packets.value.filter {
                    it.action != PacketAction.ALLOWED ||
                        it.risk.weight >= RiskLevel.MEDIUM.weight ||
                        it.protocol == PacketProtocol.SYSLOG
                }
                val redacted = AiNetworkAnalyzer.buildRedactedSnapshot(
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

                val advSettings = repo.aiAdvancedSettings.value
                val aiRes = AiNetworkAnalyzer.runTwoPassDeepInvestigation(
                    config = aiCfg,
                    snapshotText = redacted,
                    userRequest = cleanRequest,
                    autoFixEnabled = autoFixOn,
                    advanced = advSettings,
                    onExecuteTool = { call -> executeAiLiveTool(call, epoch) },
                    onToolRecorded = { rec -> _liveAiToolEvents.value = _liveAiToolEvents.value + rec }
                ) { stage ->
                    _fullSweepStatus.value = stage
                    if (stage.contains("Vòng 2")) _autopilotProgress.value = 0.89f
                }
                if (epoch != repo.currentProfileEpoch()) return@launch

                if (aiRes.success) {
                    // 7. Authority-aware Autonomous Execution (ADVISORY_ONLY / SAFE_AUTO / FULL_AUTOPILOT!)
                    val autoFixedLog = mutableListOf<String>()
                    val succeededActions = mutableListOf<AiRouterAction>()
                    val effectiveAuthority = if (!autoFixOn) AiAuthorityLevel.ADVISORY_ONLY else advSettings.authorityLevel
                    val (autoExecActions, remainingActions) = AiUserReportParser.splitActionsByAuthority(aiRes.content, effectiveAuthority)
                    val pendingActionsList = remainingActions.toMutableList()
                    val pendingRulesList = aiRes.suggestedRules.toMutableList()

                    if (effectiveAuthority != AiAuthorityLevel.ADVISORY_ONLY) {
                        _autopilotProgress.value = 0.93f
                        _fullSweepStatus.value = if (effectiveAuthority == AiAuthorityLevel.FULL_AUTOPILOT) {
                            "AI Toàn quyền đang tự cấu hình & xử lý lỗi giúp bạn..."
                        } else {
                            "AI đang tự động xử lý các lỗi an toàn giúp bạn..."
                        }
                        for (rule in aiRes.suggestedRules) {
                            if (repo.addFirewallRule(rule.type, rule.value, "[AI Tự xử lý] ${rule.reason}")) {
                                autoFixedLog += "Đã tự động bật chặn ${rule.value} (${rule.reason})"
                            }
                        }
                        pendingRulesList.clear()

                        // Auto-backup router config once before FULL_AUTOPILOT mutations when enabled
                        if (advSettings.autoBackupBeforeRouterWrite && primaryRouter != null && autoExecActions.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE }) {
                            val hostOnly = primaryRouter.urlOrHost.removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
                            val bkCmd = if (primaryRouter.connectorType == RouterConnectorType.OPENWRT_SSH) "uci export" else "/export terse"
                            runCatching {
                                val bk = SshClientManager.executeCommand(hostOnly, if (primaryRouter.connectorType == RouterConnectorType.SSH_CLI || primaryRouter.connectorType == RouterConnectorType.OPENWRT_SSH) primaryRouter.port else 22, primaryRouter.username, primaryRouter.password, bkCmd)
                                bk.getOrNull()?.takeIf { it.isNotBlank() }?.let { content ->
                                    repo.addConfigBackup(hostOnly, primaryRouter.name, "Auto-Backup trước AI Autopilot", content, expectedEpoch = epoch)
                                }
                            }
                        }

                        for (act in autoExecActions) {
                            if (epoch != repo.currentProfileEpoch()) break
                            if (act.target == RouterCommandTarget.LOCAL_DPI_RULE || primaryRouter != null) {
                                val execRes = RouterAutomationEngine.executeAction(
                                    cmd = act,
                                    router = primaryRouter,
                                    onApplyLocalDpiRule = { type, v, desc -> repo.addFirewallRule(type, v, desc) }
                                )
                                execRes.fold(
                                    onSuccess = { out ->
                                        succeededActions += act
                                        val friendly = AiUserReportParser.toPlainVietnameseActionLabel(act)
                                        autoFixedLog += "Đã tự động thực hiện: $friendly"
                                        repo.addRouterExecutionLog(
                                            routerName = primaryRouter?.name ?: "Tường lửa máy",
                                            commandSummary = "[AI ${effectiveAuthority.labelVi}] $friendly",
                                            success = true,
                                            output = out,
                                            rollbackHint = act.rollbackHint,
                                            expectedEpoch = epoch
                                        )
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
                    }

                    // Stage 3: Closed-Loop Post-Fix Verification (re-probe ONLY actually succeeded actions!)
                    val verifiedAfterFix = mutableListOf<String>()
                    if (autoFixedLog.isNotEmpty() && epoch == repo.currentProfileEpoch()) {
                        _autopilotProgress.value = 0.96f
                        _fullSweepStatus.value = "Vòng 3/3 • AI đang kiểm chứng thực tế sau khi xử lý..."
                        val executedTargets = succeededActions.map { it.target }.toSet()
                        if (aiRes.suggestedRules.isNotEmpty() || RouterCommandTarget.LOCAL_DPI_RULE in executedTargets) {
                            val activeValues = repo.rules.value.filter { it.enabled }.map { it.value.lowercase() }.toSet()
                            val confirmedRules = aiRes.suggestedRules.count { it.value.lowercase() in activeValues }
                            if (confirmedRules > 0) {
                                verifiedAfterFix += "Đã xác nhận $confirmedRules luật chặn đang hoạt động trực tiếp trong bộ lọc tường lửa"
                            }
                        }
                        if (RouterCommandTarget.MIKROTIK_DNS_HARDEN in executedTargets) {
                            val (reDnsOk, reDnsNote) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                            verifiedAfterFix += "Kiểm chứng lại DNS sau tối ưu: ${if (reDnsOk) "Thông suốt ($reDnsNote)" else reDnsNote}"
                        }
                        val touchedRouterPorts = executedTargets.any {
                            it == RouterCommandTarget.MIKROTIK_DISABLE_SERVICE ||
                                it == RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT ||
                                it == RouterCommandTarget.MIKROTIK_BLOCK_IP
                        }
                        if (touchedRouterPorts && snap.gatewayIp.isNotBlank() && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                            val reprobed = DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                            if (reprobed.probedAtMs > 0L) {
                                val openStr = reprobed.openMgmtPorts.joinToString().ifBlank { "đã khóa kín" }
                                verifiedAfterFix += "Kiểm chứng lại cổng quản trị trên cục phát (${snap.gatewayIp}): [$openStr]"
                            }
                        }
                        if (primaryRouter != null && primaryRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS &&
                            succeededActions.any { it.target != RouterCommandTarget.LOCAL_DPI_RULE }
                        ) {
                            runCatching {
                                val postMk = MikroTikRestClient.fetchRouterSnapshot(
                                    baseUrl = primaryRouter.urlOrHost,
                                    username = primaryRouter.username,
                                    password = primaryRouter.password,
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan
                                )
                                if (postMk.error == null && epoch == repo.currentProfileEpoch()) {
                                    _mikrotikRestState.value = postMk
                                    repo.updateMikroTikRestSnapshot(postMk, expectedEpoch = epoch)
                                    val insecureNow = postMk.enabledInsecureServices.joinToString().ifBlank { "không còn dịch vụ hở" }
                                    verifiedAfterFix += "Đã đọc lại cấu hình RouterOS thực tế: dịch vụ kém an toàn = $insecureNow"
                                }
                            }
                        }
                    }

                    val postCorr = repo.recomputeCorrelation()
                    val overallScore = minOf(repo.computeSecurityScore(), postCorr.healthScore).coerceIn(0, 100)
                    val fallbackStatus = when {
                        postCorr.findings.any { it.severity == AlertSeverity.CRITICAL } || overallScore < 55 -> SimpleHealthStatus.NGUY_HIEM
                        postCorr.findings.isNotEmpty() || overallScore < 85 -> SimpleHealthStatus.CAN_CHU_Y
                        else -> SimpleHealthStatus.AN_TOAN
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
                        aiToolHistory = aiRes.toolHistory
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
                            suggestedRouterActions = pendingActionsList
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
                    val fallback = AiUserReportParser.buildLocalFallbackUserReport(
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
                        aiErrorNote = aiRes.error.orEmpty()
                    ).copy(
                        plainSummary = "Đã hoàn tất điều tra sâu trên máy, nhưng không gọi được máy chủ AI (${aiRes.error}). Dưới đây là kết quả đo đạc trực tiếp:"
                    )
                    repo.updateFinalUserReport(fallback, expectedEpoch = epoch)
                    _fullSweepStatus.value = "Không gọi được AI (${aiRes.error}) — đã hiển thị kết quả quét trực tiếp"
                    postToast("AI tạm lỗi: ${aiRes.error}")
                }
            } finally {
                _isScanningLan.value = false
                _aiBusy.value = false
                _fullSweepBusy.value = false
            }
        }
    }

    fun runFull360SweepAndAiObserve(triggerAi: Boolean = true) {
        if (_fullSweepBusy.value) return
        fullSweepJob?.cancel()
        fullSweepJob = viewModelScope.launch {
            _fullSweepBusy.value = true
            try {
                // 1. Local network snapshot
                _fullSweepStatus.value = "1/5 • Đọc trạng thái LAN, Gateway, DNS & Wi-Fi..."
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val switched = repo.updateLocalNetwork(snap)
                if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false)
                initDefaultSlaTargets(snap, forceReplaceDefaults = switched)
                var epoch = repo.currentProfileEpoch()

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

                // 4. WAN + DNS integrity + primary Router DHCP lease fusion (if configured)
                _fullSweepStatus.value = "4/5 • Kiểm tra WAN, DNS Hijack & đồng bộ Router..."
                val updatedWan = WanMonitorEngine.fetchPublicWanInfo(repo.wanTelemetry.value)
                val wanSwitched = repo.reconcileActiveProfileWithWan(updatedWan, snap, expectedEpoch = epoch)
                if (wanSwitched) {
                    handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false)
                    epoch = repo.currentProfileEpoch()
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true)
                    if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                        val refound = LanDiscoveryEngine.discoverSubnet(getApplication(), snap) { pct, msg ->
                            _scanProgress.value = pct
                            _scanStatus.value = msg
                        }
                        repo.upsertDevices(refound, markMissingOffline = true, expectedEpoch = epoch)
                    }
                }
                val (dnsOk, dnsNote) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                repo.updateWanTelemetry(repo.wanTelemetry.value.copy(dnsIntegrityOk = dnsOk, dnsIntegrityNote = dnsNote), expectedEpoch = epoch)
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
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan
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
                                    allowSelfSignedLan = primaryRouter.allowSelfSignedLan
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
                    vpnRunning = repo.vpnRunning.value
                ) { st -> _fullSweepStatus.value = "4/5 • $st" }
                if (epoch != repo.currentProfileEpoch()) return@launch
                if (sweepAudited.isNotEmpty()) {
                    repo.upsertDevices(sweepAudited, markMissingOffline = false, expectedEpoch = epoch)
                }
                repo.updateForensicsReport(sweepForensics, expectedEpoch = epoch)

                // 4.8 Full Active Deep Audit (guarded by enableAggressiveAudit setting)
                val sweepDeepAudit = if (repo.aiAdvancedSettings.value.enableAggressiveAudit) {
                    val audit = ActiveServiceExploitAuditor.runFullSystemAudit(
                        context = getApplication(),
                        localNet = snap,
                        devices = repo.devices.value,
                        natPathSummary = sweepForensics.natPathSummary
                    ) { st -> _fullSweepStatus.value = "4/5 • $st" }
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    repo.updateDeepAuditReport(audit, expectedEpoch = epoch)
                    audit
                } else repo.lastDeepAuditReport.value

                // 5. Cross-layer correlation + Autonomous AI Guardian Verdict
                val corr = repo.recomputeCorrelation()
                val aiCfg = repo.aiConfig.value
                if (triggerAi && aiCfg.isConfigured) {
                    _aiBusy.value = true
                    _fullSweepStatus.value = "5/5 • AI Guardian đang tổng hợp toàn bộ 10 tầng cảm biến & hồ sơ lỗ hổng..."
                    val riskyPkts = repo.packets.value.filter {
                        it.action != PacketAction.ALLOWED ||
                            it.risk.weight >= RiskLevel.MEDIUM.weight ||
                            it.protocol == PacketProtocol.SYSLOG
                    }
                    val redacted = AiNetworkAnalyzer.buildRedactedSnapshot(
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
                    val prompt = AiAutoSentinelEngine.buildAutonomousObserverPrompt("Quét toàn mạng 360° theo lệnh quản trị viên IT")
                    val aiRes = AiNetworkAnalyzer.analyzeSnapshot(
                        config = aiCfg,
                        mode = AiAnalysisMode.DEEP_ROOT_CAUSE_FIX,
                        snapshotText = redacted,
                        history = emptyList(),
                        customQuestion = prompt,
                        advanced = repo.aiAdvancedSettings.value
                    )
                    if (epoch != repo.currentProfileEpoch()) return@launch
                    if (aiRes.success) {
                        val fallbackSev = when {
                            corr.findings.any { it.severity == AlertSeverity.CRITICAL } -> AlertSeverity.CRITICAL
                            corr.findings.any { it.severity == AlertSeverity.HIGH } -> AlertSeverity.HIGH
                            corr.findings.isNotEmpty() -> AlertSeverity.WARNING
                            else -> AlertSeverity.INFO
                        }
                        val verdict = AiAutoSentinelEngine.parseExecutiveVerdict(
                            aiText = aiRes.content,
                            modelUsed = aiRes.modelUsed,
                            fallbackSeverity = fallbackSev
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
                _isScanningLan.value = false
                _aiBusy.value = false
                _fullSweepBusy.value = false
            }
        }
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
        viewModelScope.launch {
            _routerActionBusy.value = true
            try {
                val routers = repo.routers.value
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
                    return@launch
                }
                val routerLabel = if (action.target == RouterCommandTarget.LOCAL_DPI_RULE) {
                    "DPI Firewall cục bộ"
                } else {
                    targetRouter?.name ?: "Chưa chọn Router"
                }

                // Auto-backup config via SSH before router mutation when enabled (use port 22 for non-SSH connectors)
                val epoch = repo.currentProfileEpoch()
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
                    runCatching {
                        val bk = SshClientManager.executeCommand(hostOnly, sshPort, targetRouter.username, targetRouter.password, backupCmd)
                        bk.getOrNull()?.takeIf { it.isNotBlank() }?.let { content ->
                            repo.addConfigBackup(hostOnly, targetRouter.name, "Auto-Backup trước AI Action", content, expectedEpoch = epoch)
                        }
                    }
                }

                val res = RouterAutomationEngine.executeAction(
                    cmd = action,
                    router = targetRouter,
                    onApplyLocalDpiRule = { type, value, desc ->
                        repo.addFirewallRule(type, value, desc)
                    }
                )
                res.fold(
                    onSuccess = { msg ->
                        repo.addRouterExecutionLog(
                            routerName = routerLabel,
                            commandSummary = "${action.target.labelVi}: ${action.description}",
                            success = true,
                            output = msg,
                            rollbackHint = action.rollbackHint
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
                            rollbackHint = action.rollbackHint
                        )
                        _aiStatusNote.value = "Lỗi thực thi Router: $errMsg"
                        postToast("Lỗi thực thi ($routerLabel): $errMsg")
                    }
                )
            } finally {
                _routerActionBusy.value = false
            }
        }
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
    }

    fun refreshNetworkAndWan(autoScanIfSwitched: Boolean = false) {
        val next = viewModelScope.launch {
            val snap = withContext(Dispatchers.IO) {
                LocalNetworkInfoProvider.readSnapshot(getApplication())
            }
            val switched = repo.updateLocalNetwork(snap)
            if (switched) {
                handleProfileTransition(snap)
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
            initDefaultSlaTargets(snap, forceReplaceDefaults = switched)
            var epoch = repo.currentProfileEpoch()

            if (snap.isConnected) {
                val (updatedWan, gwSig) = coroutineScope {
                    val wanJob = async { WanMonitorEngine.fetchPublicWanInfo(repo.wanTelemetry.value) }
                    val gwJob = async {
                        if (!snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            DeepNetworkForensicsEngine.probeGatewayHardwareSignature(snap.gatewayIp)
                        } else null
                    }
                    wanJob.await() to gwJob.await()
                }
                val hwWanSwitched = repo.reconcileActiveProfileWithHardwareAndWan(gwSig, updatedWan, snap, expectedEpoch = epoch)
                if (hwWanSwitched) {
                    handleProfileTransition(snap)
                    epoch = repo.currentProfileEpoch()
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true)
                    val profName = repo.activeProfile()?.name ?: NetworkContextManager.describeNetworkLabel(snap)
                    val hwTag = gwSig?.friendlyRouterLabel?.takeIf { it.isNotBlank() } ?: updatedWan.isp
                    postToast("Tự nhận diện mạng khác ($hwTag) → Profile: $profName")
                    scanWifiSpectrum()
                }
                val (ok, note) = WanMonitorEngine.verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                repo.updateWanTelemetry(repo.wanTelemetry.value.copy(dnsIntegrityOk = ok, dnsIntegrityNote = note), expectedEpoch = epoch)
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

    private fun initDefaultSlaTargets(snap: LocalNetworkSnapshot, forceReplaceDefaults: Boolean = false) {
        val current = repo.pingTargets.value
        val defaultLabels = setOf("LAN Gateway", "Company/ISP DNS", "Cloudflare WAN", "Google WAN")
        if (current.any { it.label in defaultLabels } && !forceReplaceDefaults) return
        val profileCustom = repo.activeProfile()?.customSlaTargets.orEmpty()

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
        repo.updatePingTargets(targets.distinctBy { it.host.lowercase() })
    }

    fun addCustomSlaTarget(label: String, host: String) {
        val cleanHost = host.trim()
        if (cleanHost.isBlank() || cleanHost.startsWith("-") || cleanHost.any { it.isWhitespace() || it in ";|&`$" }) {
            postToast("Địa chỉ IP hoặc tên miền SLA không hợp lệ")
            return
        }
        val existing = repo.pingTargets.value
        if (existing.any { it.host.equals(cleanHost, ignoreCase = true) }) {
            postToast("Mục tiêu '$cleanHost' đã có trong danh sách SLA")
            return
        }
        repo.updatePingTargets(existing + PingTargetStats(label.ifBlank { cleanHost }, cleanHost))
        repo.savePersistedState()
        postToast("Đã thêm mục tiêu SLA: $cleanHost")
    }

    fun removeCustomSlaTarget(host: String) {
        val clean = host.trim()
        val updated = repo.pingTargets.value.filterNot { it.host.equals(clean, ignoreCase = true) }
        repo.updatePingTargets(updated)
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
        _slaMonitoring.value = true
        slaJob = viewModelScope.launch {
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
                        repo.updatePingTargets(merged)
                    }
                    delay(2500L)
                }
            } finally {
                _slaMonitoring.value = false
            }
        }
    }

    fun startLanDiscovery() {
        if (_isScanningLan.value) return
        lanScanJob?.cancel()
        lanScanJob = viewModelScope.launch {
            _isScanningLan.value = true
            _scanProgress.value = 0.02f
            try {
                val snap = withContext(Dispatchers.IO) {
                    LocalNetworkInfoProvider.readSnapshot(getApplication())
                }
                val switched = repo.updateLocalNetwork(snap)
                if (switched) {
                    handleProfileTransition(snap, cancelLanScan = false, cancelFullSweep = true)
                    initDefaultSlaTargets(snap, forceReplaceDefaults = true)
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
                _isScanningLan.value = false
            }
        }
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
        portScanJob?.cancel()
        portScanJob = viewModelScope.launch {
            _isScanningPorts.value = true
            _portScanProgress.value = 0f
            val epoch = repo.currentProfileEpoch()
            try {
                val findings = PortVulnerabilityScanner.scanHost(
                    ip = ip,
                    ports = profile.ports,
                    timeoutMs = 380,
                    grabBanner = true
                ) { pct -> _portScanProgress.value = pct }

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
                _isScanningPorts.value = false
            }
        }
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

    // --- Infrastructure Management ---
    fun queryMikroTik(ip: String, port: Int, user: String, pass: String, useTls: Boolean) {
        viewModelScope.launch {
            _mikrotikBusy.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val creds = repo.getDeviceCredentials(ip).copy(
                    mikrotikApiPort = port,
                    mikrotikUser = user,
                    mikrotikPassword = pass,
                    mikrotikUseTls = useTls
                )
                repo.saveDeviceCredentials(creds)
                val mkRes = MikroTikApiClient.fetchDashboard(ip, port, user, pass, useTls, allowSelfSignedLan = true)
                if (epoch == repo.currentProfileEpoch()) {
                    _mikrotikState.value = mkRes
                    if (mkRes.error == null) repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                }
            } finally {
                _mikrotikBusy.value = false
            }
        }
    }

    fun blockIpOnMikroTik(routerIp: String, port: Int, user: String, pass: String, useTls: Boolean, ipToBlock: String) {
        viewModelScope.launch {
            _mikrotikBusy.value = true
            try {
                val res = MikroTikApiClient.blockIpOnRouter(routerIp, port, user, pass, useTls, ipToBlock, allowSelfSignedLan = true)
                postToast(res.fold({ it }, { "Lỗi MikroTik: ${it.message}" }))
            } finally {
                _mikrotikBusy.value = false
            }
        }
    }

    fun runSshCommand(ip: String, port: Int, user: String, pass: String, command: String) {
        viewModelScope.launch {
            _sshBusy.value = true
            try {
                val creds = repo.getDeviceCredentials(ip).copy(sshPort = port, sshUser = user, sshPassword = pass)
                repo.saveDeviceCredentials(creds)
                _sshOutput.value = "$ $user@$ip> $command\nĐang thực thi qua SSHv2..."
                val res = SshClientManager.executeCommand(ip, port, user, pass, command)
                _sshOutput.value = res.fold(
                    onSuccess = { "$ $user@$ip> $command\n\n$it" },
                    onFailure = { "Lỗi SSH ($ip:$port): ${it.message}" }
                )
            } finally {
                _sshBusy.value = false
            }
        }
    }

    fun runSnmpWalk(ip: String, port: Int, community: String, rootOid: String) {
        if (_snmpBusy.value) return
        viewModelScope.launch {
            _snmpBusy.value = true
            try {
                val creds = repo.getDeviceCredentials(ip).copy(snmpPort = port, snmpCommunity = community)
                repo.saveDeviceCredentials(creds)
                _snmpStatus.value = "Đang truy vấn SNMPv2c $rootOid..."
                val res = SnmpClient.snmpWalk(ip, port, community, rootOid)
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
            } finally {
                _snmpBusy.value = false
            }
        }
    }

    fun probeOnvifCamera(ip: String, port: Int, user: String, pass: String) {
        viewModelScope.launch {
            _onvifBusy.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val creds = repo.getDeviceCredentials(ip).copy(onvifPort = port, onvifUser = user, onvifPassword = pass)
                repo.saveDeviceCredentials(creds)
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
                _onvifBusy.value = false
            }
        }
    }

    fun sendWakeOnLan(mac: String) {
        viewModelScope.launch {
            val res = WakeOnLanSender.send(mac)
            postToast(res.fold({ it }, { "Lỗi WoL: ${it.message}" }))
        }
    }

    // --- WAN & Security Audit ---
    fun runWanSpeedTest() {
        if (_speedTestBusy.value) return
        speedTestJob?.cancel()
        speedTestJob = viewModelScope.launch {
            _speedTestBusy.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val (down, up) = WanMonitorEngine.runWanSpeedTest { status ->
                    repo.updateWanTelemetry(repo.wanTelemetry.value.copy(speedTestStatus = status), expectedEpoch = epoch)
                }
                repo.updateWanTelemetry(
                    repo.wanTelemetry.value.copy(
                        downloadMbps = down,
                        uploadMbps = up,
                        speedTestStatus = "Đo xong lúc ${com.lanwan.sentinel.ui.components.formatTimestamp(System.currentTimeMillis())}"
                    ),
                    expectedEpoch = epoch
                )
            } finally {
                _speedTestBusy.value = false
            }
        }
    }

    fun auditSslCertificate(host: String, port: Int) {
        viewModelScope.launch {
            _sslBusy.value = true
            try {
                _sslAuditResult.value = WanMonitorEngine.inspectSslCertificate(host, port)
            } finally {
                _sslBusy.value = false
            }
        }
    }

    fun exportAuditReportFile(): File =
        DnsWhoisSubnetTools.exportSecurityAuditReport(
            context = getApplication(),
            localNet = repo.localNetwork.value,
            wan = repo.wanTelemetry.value,
            devices = repo.devices.value,
            alerts = repo.alerts.value
        )

    fun exportAuditReportAsync(onReady: (File) -> Unit) {
        viewModelScope.launch {
            val file = withContext(Dispatchers.IO) { exportAuditReportFile() }
            onReady(file)
        }
    }

    fun clearPingToolLog() {
        _pingToolLog.value = emptyList()
        _pingToolHistory.value = emptyList()
    }

    // --- IT Pro Toolbox ---
    fun togglePingTool(host: String) {
        if (_pingRunning.value) {
            pingToolJob?.cancel()
            _pingRunning.value = false
            return
        }
        val target = host.trim()
        if (target.isBlank()) return
        _pingToolLog.value = listOf("PING $target — đang chạy...")
        _pingToolHistory.value = emptyList()
        _pingRunning.value = true
        pingToolJob = viewModelScope.launch {
            try {
                var seq = 1
                while (isActive && seq <= 60) {
                    val rtt = WanMonitorEngine.pingOnce(target, 1)
                    val line = if (rtt >= 0) {
                        "seq=$seq  reply from $target  time=${rtt} ms"
                    } else {
                        "seq=$seq  Request timed out (100% loss)"
                    }
                    _pingToolLog.value = (listOf(line) + _pingToolLog.value).take(40)
                    _pingToolHistory.value = (_pingToolHistory.value + rtt).takeLast(30)
                    seq++
                    delay(1000L)
                }
            } finally {
                _pingRunning.value = false
            }
        }
    }

    fun runTracerouteTool(host: String) {
        val target = host.trim()
        if (target.isBlank() || _tracerouteRunning.value) return
        viewModelScope.launch {
            _tracerouteRunning.value = true
            _tracerouteHops.value = emptyList()
            try {
                WanMonitorEngine.runTraceroute(target, 18) { hop ->
                    _tracerouteHops.value = _tracerouteHops.value + hop
                }
            } finally {
                _tracerouteRunning.value = false
            }
        }
    }

    fun runDnsDigTool(domain: String, type: String, server: String) {
        viewModelScope.launch {
            _toolBusy.value = true
            try {
                _dnsDigResult.value = DnsWhoisSubnetTools.dnsDig(domain, type, server.ifBlank { "1.1.1.1" })
            } finally {
                _toolBusy.value = false
            }
        }
    }

    fun runWhoisTool(query: String) {
        viewModelScope.launch {
            _toolBusy.value = true
            try {
                val res = DnsWhoisSubnetTools.whoisLookup(query)
                _whoisOutput.value = res.fold({ it }, { "Lỗi WHOIS: ${it.message}" })
            } finally {
                _toolBusy.value = false
            }
        }
    }

    fun runToolboxPortScan(ip: String, portsSpec: String) {
        viewModelScope.launch {
            _toolBusy.value = true
            try {
                val ports = PortVulnerabilityScanner.parsePortRangeSpec(portsSpec, maxPorts = 2048)
                _toolboxPortResults.value = PortVulnerabilityScanner.scanHost(ip.trim(), ports, 350, true)
            } finally {
                _toolBusy.value = false
            }
        }
    }

    fun runStandaloneMeshAudit() {
        if (_meshBusy.value) return
        meshJob?.cancel()
        meshJob = viewModelScope.launch {
            _meshBusy.value = true
            try {
                val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                val switched = repo.updateLocalNetwork(snap)
                if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false)
                val epoch = repo.currentProfileEpoch()
                val wifi = WifiSpectrumAnalyzer.scanWifiEnvironment(getApplication(), snap.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateWifiScan(wifi, expectedEpoch = epoch)
                val mesh = MeshNetworkAnalyzer.analyzeMeshTopology(
                    localNet = snap,
                    wifiScan = wifi,
                    devices = repo.devices.value,
                    roamingHistory = repo.roamingHistory.value
                )
                repo.updateMeshReport(mesh, expectedEpoch = epoch)
                val msg = if (mesh.isMeshDetected) {
                    "Mesh '${mesh.ssid}': ${mesh.nodeCount} Node (${mesh.meshHealthScore}/100) • ${mesh.issues.size} vấn đề"
                } else {
                    "Wi-Fi '${mesh.ssid.ifBlank { "N/A" }}': ${mesh.nodeCount} AP (${mesh.radioCount} radio)"
                }
                postToast(msg)
            } finally {
                _meshBusy.value = false
            }
        }
    }

    /**
     * Executes a single live ReAct tool call requested by APEX AI, returning (success, observationText).
     * Strictly enforces network profile epoch, IP/host validation, and authority boundaries.
     */
    private suspend fun executeAiLiveTool(call: AiToolCall, epoch: Long): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đã chuyển sang mạng khác — hủy công cụ"
        val adv = repo.aiAdvancedSettings.value
        val canMutate = repo.aiAutoObserver.value.aiAutoFixSafeEnabled && adv.authorityLevel != AiAuthorityLevel.ADVISORY_ONLY

        when (call.toolName.uppercase()) {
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
                if (!canMutate || !adv.autoRenameDiscoveredDevices) {
                    return@withContext false to "Bỏ qua đổi tên '$ip' (cần bật quyền tự xử lý VÀ tùy chọn Tự đặt tên thiết bị)"
                }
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
                if (!canMutate) return@withContext false to "Chế độ Chỉ tư vấn: không tự thay đổi trạng thái tin cậy của $ip"
                if (epoch != repo.currentProfileEpoch()) return@withContext false to "Đổi mạng giữa chừng"
                val dev = repo.devices.value.firstOrNull { it.ip == ip } ?: return@withContext false to "Không thấy thiết bị $ip"
                repo.updateSingleDevice(ip, expectedEpoch = epoch) { it.copy(isTrusted = trusted) }
                true to "Đã đánh dấu ${dev.displayName} ($ip) là ${if (trusted) "Tin cậy" else "Máy lạ cần theo dõi"}"
            }
            "WAKE_LAN" -> {
                val mac = call.arg1.trim()
                if (!canMutate) return@withContext false to "Chế độ Chỉ tư vấn: không tự gửi Wake-on-LAN tới $mac"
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
                if (!canMutate) return@withContext false to "Chế độ Chỉ tư vấn: đề xuất chặn $rType=$rVal (chưa tự áp dụng)"
                val added = repo.addFirewallRule(rType, rVal, "[AI Apex] $reason")
                if (added) {
                    true to "Đã bật luật chặn ${rType.labelVi} = $rVal trên tường lửa DPI"
                } else {
                    false to "Không thể thêm luật chặn ${rType.labelVi} = $rVal (sai định dạng hoặc đã tồn tại)"
                }
            }
            "FULL_NETWORK_SIEGE" -> {
                val snap = LocalNetworkInfoProvider.readSnapshot(getApplication())
                val audit = ActiveServiceExploitAuditor.runFullSystemAudit(
                    context = getApplication(),
                    localNet = snap,
                    devices = repo.devices.value,
                    natPathSummary = repo.lastForensicsReport.value?.natPathSummary.orEmpty()
                )
                if (epoch == repo.currentProfileEpoch()) {
                    repo.updateDeepAuditReport(audit, expectedEpoch = epoch)
                }
                val txt = buildString {
                    appendLine(audit.summaryLine)
                    audit.exploitFindings.take(12).forEach { f ->
                        appendLine("- [${f.severity.name} CVSS ${f.cvssScore}] ${f.targetIp}:${f.port} ${f.title} | ${f.wireProof.take(90)}")
                    }
                    audit.upnpIgdReport?.let { u ->
                        appendLine("UPnP IGD: extIp=${u.externalIp}, mappings=${u.portMappings.size} (risky=${u.riskyMappingsCount})")
                    }
                    audit.upstreamModems.forEach { um ->
                        appendLine("Upstream ONT: Hop ${um.hopNumber} ${um.ip} -> ${um.notes}")
                    }
                }
                true to txt.trim()
            }
            "DEEP_HOST_AUDIT" -> {
                val ip = call.arg1.trim().ifBlank { repo.localNetwork.value.gatewayIp }
                if (!NetworkContextManager.isValidIpv4(ip)) return@withContext false to "IP không hợp lệ: $ip"
                val dev = repo.devices.value.firstOrNull { it.ip == ip }
                val findings = ActiveServiceExploitAuditor.auditSingleHostActive(
                    ip = ip,
                    displayName = dev?.displayName ?: ip,
                    knownOpenPorts = dev?.openPorts?.map { it.port }?.toSet().orEmpty(),
                    rescanTopPortsIfSparse = true
                )
                if (epoch == repo.currentProfileEpoch()) {
                    _hostAuditFindings.value = _hostAuditFindings.value + (ip to findings)
                }
                if (findings.isEmpty()) true to "Deep Audit $ip: không phát hiện lỗ hổng xác nhận trên 12 giao thức."
                else true to "Deep Audit $ip (${findings.size} phát hiện): " + findings.joinToString("; ") { "[${it.severity.name} ${it.cvssScore}] :${it.port} ${it.title} (${it.wireProof.take(70)})" }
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
        forensicsJob?.cancel()
        forensicsJob = viewModelScope.launch {
            _forensicsBusy.value = true
            try {
                val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                val switched = repo.updateLocalNetwork(snap)
                if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false)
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
                    repo.recomputeCorrelation()
                    postToast("Deep Forensics xong: ${report.bottleneckOrigin.labelVi} • ${report.hiddenFaults.size} lỗi ẩn")
                }
            } finally {
                _forensicsBusy.value = false
            }
        }
    }

    /**
     * Full System Deep Audit ("Tổng Kiểm Toán Sâu"):
     * Fires Kernel/Root Bridge + UPnP IGD NAT Port-Map Dump + SNMP Router ARP Harvest + Upstream ONT Hunter
     * + Active 12-protocol Exploit Verification across up to 16 LAN hosts!
     */
    fun runFullSystemDeepAudit() {
        if (_deepAuditBusy.value) return
        deepAuditJob?.cancel()
        deepAuditJob = viewModelScope.launch {
            _deepAuditBusy.value = true
            _deepAuditStatus.value = "Khởi chạy Tổng Kiểm Toán Sâu (12 giao thức • UPnP • SNMP ARP • ONT Ẩn • Kernel)..."
            try {
                val snap = withContext(Dispatchers.IO) { LocalNetworkInfoProvider.readSnapshot(getApplication()) }
                val switched = repo.updateLocalNetwork(snap)
                if (switched) handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false)
                val epoch = repo.currentProfileEpoch()

                val report = ActiveServiceExploitAuditor.runFullSystemAudit(
                    context = getApplication(),
                    localNet = snap,
                    devices = repo.devices.value,
                    natPathSummary = repo.lastForensicsReport.value?.natPathSummary.orEmpty()
                ) { st -> _deepAuditStatus.value = st }

                if (epoch == repo.currentProfileEpoch()) {
                    // Fuse SNMP-harvested real MACs back into existing LAN devices where Android hid the MAC!
                    if (report.snmpHarvestedMacs.isNotEmpty()) {
                        report.snmpHarvestedMacs.forEach { (ip, mac) ->
                            repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                                if (d.mac.isBlank()) d.copy(mac = mac) else d
                            }
                        }
                    }
                    // Raise critical security alerts for newly verified CRITICAL wire findings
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
                    repo.recomputeCorrelation()
                    _deepAuditStatus.value = report.summaryLine
                    postToast(report.summaryLine)
                }
            } finally {
                _deepAuditBusy.value = false
            }
        }
    }

    fun auditSingleHostDeep(ip: String) {
        if (_hostAuditBusy.value || !NetworkContextManager.isValidIpv4(ip)) return
        hostAuditJob?.cancel()
        hostAuditJob = viewModelScope.launch {
            _hostAuditBusy.value = true
            val epoch = repo.currentProfileEpoch()
            try {
                val dev = repo.devices.value.firstOrNull { it.ip == ip }
                val findings = ActiveServiceExploitAuditor.auditSingleHostActive(
                    ip = ip,
                    displayName = dev?.displayName ?: ip,
                    knownOpenPorts = dev?.openPorts?.map { it.port }?.toSet().orEmpty(),
                    rescanTopPortsIfSparse = true
                )
                if (epoch == repo.currentProfileEpoch()) {
                    _hostAuditFindings.value = _hostAuditFindings.value + (ip to findings)
                    if (findings.isNotEmpty()) {
                        repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                            val worst = findings.maxByOrNull { it.severity.weight }?.severity ?: d.riskLevel
                            val newFaults = findings.map { "[CVSS ${it.cvssScore}] ${it.title}" }
                            d.copy(
                                riskLevel = if (worst.weight > d.riskLevel.weight) worst else d.riskLevel,
                                detectedFaults = (d.detectedFaults + newFaults).distinct()
                            )
                        }
                        postToast("Audit $ip: xác minh ${findings.size} lỗ hổng thực chiến!")
                    } else {
                        postToast("Audit $ip: sạch lỗ hổng trên 12 giao thức kiểm chứng!")
                    }
                }
            } finally {
                _hostAuditBusy.value = false
            }
        }
    }

    fun runToolboxCustomPortScan(targetIp: String, portSpec: String) {
        val clean = targetIp.trim()
        if (!NetworkContextManager.isValidIpv4(clean)) {
            postToast("Địa chỉ IPv4 không hợp lệ (VD: 192.168.1.1)")
            return
        }
        viewModelScope.launch {
            _toolBusy.value = true
            _customPortScanOutput.value = "Đang quét cổng '$portSpec' trên $clean..."
            val epoch = repo.currentProfileEpoch()
            try {
                val ports = PortVulnerabilityScanner.parsePortRangeSpec(portSpec, maxPorts = 4096)
                val t0 = System.currentTimeMillis()
                val found = PortVulnerabilityScanner.scanHost(clean, ports, timeoutMs = 220, grabBanner = true)
                val ms = System.currentTimeMillis() - t0
                if (epoch != repo.currentProfileEpoch()) return@launch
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
                _toolBusy.value = false
            }
        }
    }

    fun runToolboxGatewayAudit(targetIp: String) {
        val clean = targetIp.trim()
        if (!NetworkContextManager.isValidIpv4(clean)) {
            postToast("Địa chỉ IPv4 không hợp lệ (VD: 192.168.1.1)")
            return
        }
        viewModelScope.launch {
            _toolBusy.value = true
            try {
                val sig = DeepNetworkForensicsEngine.auditHostGateway(clean)
                _toolboxGwAudit.value = sig
                postToast("Đã audit $clean • ${sig.openMgmtPorts.size} cổng mở")
            } finally {
                _toolBusy.value = false
            }
        }
    }

    fun runRawSocketTool(host: String, port: Int, isUdp: Boolean, payload: String, isHex: Boolean) {
        viewModelScope.launch {
            _toolBusy.value = true
            try {
                val res = DnsWhoisSubnetTools.sendRawSocketPayload(host.trim(), port, isUdp, payload, isHex)
                _rawSocketOutput.value = res.fold({ it }, { "Lỗi Socket: ${it.message}" })
            } finally {
                _toolBusy.value = false
            }
        }
    }

    override fun onCleared() {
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
        refreshNetworkJobRef.getAndSet(null)?.cancel()
        networkChangeDebounceJobRef.getAndSet(null)?.cancel()
        defaultNetworkCallback?.let { cb ->
            val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        defaultNetworkCallback = null
        super.onCleared()
    }

    companion object {
        private val SHELL_CHAIN_OR_REDIR_REGEX = Regex("""[;|`><\r\n]|&&|\|\||\$\(""")
        private val MUTATING_VERB_REGEX = Regex(
            """(?i)(?:^|\s)(?:set|add|remove|delete|del|disable|enable|reset|reboot|shutdown|poweroff|commit|rm|mv|cp|chmod|chown|kill|pkill|passwd|write|erase|reload|configure|edit|iptables\s+-[ADIFRN]|nft\s+(?:add|delete|flush))(?:\s|$|=)"""
        )
        private val READ_ONLY_PREFIX_REGEX = Regex(
            """(?i)^(?:/[a-z0-9/_ -]+\bprint\b|/export\b|/system\s+resource\b|show\s+|uci\s+show\b|ip\s+(?:addr|route|neigh|link|rule)\b|iwinfo\b|iw\s+dev\b|ss\s+-|netstat\s+-|uname\b|uptime\b|free\b|df\b|cat\s+/(?:etc/openwrt_release|tmp/dhcp\.leases|proc/net/|proc/uptime|proc/meminfo)|iptables\s+-(?:L|S)\b|nft\s+list\b|logread\b|dmesg\b)"""
        )

        /**
         * Strict allowlist for AI's live [AI_TOOL:ROUTER_READ] tool so the model can NEVER execute
         * mutating, chained, or destructive shell commands under the guise of a read-only probe.
         */
        fun isSafeReadOnlyRouterCommand(rawCmd: String): Boolean {
            val cmd = rawCmd.trim()
            if (cmd.isEmpty() || cmd.length > 200) return false
            if (SHELL_CHAIN_OR_REDIR_REGEX.containsMatchIn(cmd)) return false
            if (MUTATING_VERB_REGEX.containsMatchIn(cmd)) return false
            return READ_ONLY_PREFIX_REGEX.containsMatchIn(cmd)
        }
    }
}
