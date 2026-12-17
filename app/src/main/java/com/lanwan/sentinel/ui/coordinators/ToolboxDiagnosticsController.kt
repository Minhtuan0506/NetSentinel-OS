package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.dpi.NetSentinelVpnService
import com.lanwan.sentinel.engine.dpi.PcapLiveStats
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.lan.PortVulnerabilityScanner
import com.lanwan.sentinel.engine.lan.UpnpIgdAuditor
import com.lanwan.sentinel.engine.mgmt.OnvifCameraClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.engine.mgmt.WakeOnLanSender
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.math.abs

/**
 * Handles IT Pro diagnostics & hardware/capture toolbox operations:
 * parallel SLA pings (**M19**), PCAP Capture Manager pruning (20 files / 100 MB),
 * HTTPS-443-before-HTTP-80 gateway probe (**M20**), ONVIF snapshot + Camera WAN isolation,
 * WoL directed subnet broadcast + verify, and confirmation-gated UPnP DeletePortMapping.
 */
class ToolboxDiagnosticsController(
    private val repo: SentinelRepository,
    private val scope: CoroutineScope,
    private val profileCoordinator: ProfileLifecycleCoordinator,
    private val postToast: (String) -> Unit = {},
    private val exportDirProvider: () -> File = { File(System.getProperty("java.io.tmpdir"), "netsentinel_exports") },
    private val pingOnceFn: suspend (String) -> Long = { host -> WanMonitorEngine.pingOnce(host, timeoutSec = 1) },
    private val probeTcpFn: suspend (String, Int) -> Boolean = { host, port -> defaultTcpProbe(host, port) },
    private val upnpDeleteFn: suspend (String, String, Int, String) -> Result<String> = { url, svc, extPort, proto ->
        UpnpIgdAuditor.deletePortMapping(url, svc, extPort, proto)
    },
    private val wolSendAndVerifyFn: suspend (String, String, String) -> Result<String> = { mac, cidr, ip ->
        WakeOnLanSender.sendAndVerifyWake(mac, cidr, ip)
    },
    private val onvifProbeFn: suspend (String, Int, String, String, Boolean) -> OnvifProbeResult = { ip, port, user, pass, cleartext ->
        OnvifCameraClient.probeCamera(ip, port, user, pass, allowCleartextBasicFallback = cleartext)
    },
    private val auditReportExporter: () -> File = { throw UnsupportedOperationException("Android Context required") },
    private val vpnStartAction: () -> Result<Unit> = { Result.success(Unit) },
    private val vpnStopAction: () -> Result<Unit> = { Result.success(Unit) },
    private val vpnRestartModeAction: () -> Result<Unit> = { Result.success(Unit) },
    private val vpnTogglePcapAction: () -> Result<Unit> = { Result.success(Unit) },
    private val vpnConsentPrepared: () -> Boolean = { true },
    private val emitVpnConsentEvent: () -> Unit = {},
    private val watchdogToggleAction: (Boolean) -> Result<Unit> = { Result.success(Unit) },
    private val collectorToggleAction: (Boolean) -> Result<Unit> = { Result.success(Unit) },
    private val onIsolateCameraRouterAction: (ip: String, routerId: String?) -> Unit = { _, _ -> }
) {
    private val _snmpResults = MutableStateFlow<List<SnmpVarBind>>(emptyList())
    val snmpResults: StateFlow<List<SnmpVarBind>> = _snmpResults.asStateFlow()
    private val _snmpStatus = MutableStateFlow("")
    val snmpStatus: StateFlow<String> = _snmpStatus.asStateFlow()
    private val _snmpBusy = MutableStateFlow(false)
    val snmpBusy: StateFlow<Boolean> = _snmpBusy.asStateFlow()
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
    private val _customPortScanOutput = MutableStateFlow("")
    val customPortScanOutput: StateFlow<String> = _customPortScanOutput.asStateFlow()
    private val _toolboxGwAudit = MutableStateFlow<GatewayHardwareSignature?>(null)
    val toolboxGwAudit: StateFlow<GatewayHardwareSignature?> = _toolboxGwAudit.asStateFlow()
    private val _browserUrl = MutableStateFlow("https://192.168.1.1")
    val browserUrl: StateFlow<String> = _browserUrl.asStateFlow()
    private val _browserOpenSeq = MutableStateFlow(0L)
    val browserOpenSeq: StateFlow<Long> = _browserOpenSeq.asStateFlow()
    val pcapStats: StateFlow<PcapLiveStats> = NetSentinelVpnService.pcapStats
    private val _pcapFiles = MutableStateFlow<List<File>>(emptyList())
    val pcapFiles: StateFlow<List<File>> = _pcapFiles.asStateFlow()

    private var slaJob: Job? = null
    private var pingToolJob: Job? = null
    private var speedTestJob: Job? = null
    private var exportReportJob: Job? = null
    private var snmpJob: Job? = null
    private var onvifJob: Job? = null
    private var sslJob: Job? = null
    private var tracerouteJob: Job? = null
    private var toolJob: Job? = null

    private fun launchSingleJob(
        busy: MutableStateFlow<Boolean>,
        getJob: () -> Job?,
        setJob: (Job?) -> Unit,
        block: suspend CoroutineScope.(epoch: Long) -> Unit
    ) {
        if (busy.value) return
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            busy.value = true
            try { block(epoch) } finally { if (getJob() === currentCoroutineContext()[Job]) busy.value = false }
        }
        getJob()?.cancel(); setJob(newJob); newJob.start()
    }

    fun resetBrowserUrlToDefault() {
        _browserUrl.value = "https://192.168.1.1"
    }
    fun setBrowserUrlDirect(url: String) {
        _browserUrl.value = url
        _browserOpenSeq.value += 1L
    }
    fun openInAdminBrowser(url: String) {
        val clean = url.trim().takeIf { it.isNotBlank() } ?: return
        _browserUrl.value = if (clean.startsWith("http://", true) || clean.startsWith("https://", true)) clean else "http://$clean"
        _browserOpenSeq.value += 1L
    }
    fun syncBrowserBarUrl(url: String) {
        val clean = url.trim().takeIf { it.isNotBlank() } ?: return
        _browserUrl.value = if (clean.startsWith("http://", true) || clean.startsWith("https://", true)) clean else "http://$clean"
    }
    suspend fun probeGatewayDefaultUrl(gatewayIp: String): String = Companion.probeGatewayDefaultUrl(gatewayIp, probeTcpFn)
    suspend fun resolveAndUpdateDefaultBrowserUrl(gatewayIp: String, onlyIfPlaceholder: Boolean) {
        val gw = gatewayIp.trim().takeIf { it.isNotBlank() } ?: return
        if (onlyIfPlaceholder && _browserUrl.value != "http://192.168.1.1" && _browserUrl.value != "https://192.168.1.1") return
        val probed = probeGatewayDefaultUrl(gw)
        if (!onlyIfPlaceholder || _browserUrl.value == "http://192.168.1.1" || _browserUrl.value == "https://192.168.1.1") _browserUrl.value = probed
    }

    fun cancelForProfileTransition(callerJob: Job?) {
        val specs: List<Triple<() -> Job?, (Job?) -> Unit, MutableStateFlow<Boolean>>> = listOf(
            Triple({ slaJob }, { slaJob = it }, _slaMonitoring), Triple({ pingToolJob }, { pingToolJob = it }, _pingRunning),
            Triple({ speedTestJob }, { speedTestJob = it }, _speedTestBusy), Triple({ exportReportJob }, { exportReportJob = it }, _exportReportBusy),
            Triple({ snmpJob }, { snmpJob = it }, _snmpBusy), Triple({ onvifJob }, { onvifJob = it }, _onvifBusy),
            Triple({ sslJob }, { sslJob = it }, _sslBusy), Triple({ tracerouteJob }, { tracerouteJob = it }, _tracerouteRunning),
            Triple({ toolJob }, { toolJob = it }, _toolBusy)
        )
        specs.forEach { (g, s, b) -> if (!g().isOrContainsJob(callerJob)) { g()?.cancel(); s(null); b.value = false } }
        _onvifResult.value = null; _snmpResults.value = emptyList(); _snmpStatus.value = ""; _sslAuditResult.value = null
        _pingToolLog.value = emptyList(); _pingToolHistory.value = emptyList(); _tracerouteHops.value = emptyList()
        _dnsDigResult.value = null; _whoisOutput.value = ""; _rawSocketOutput.value = ""; _toolboxPortResults.value = emptyList()
        _customPortScanOutput.value = ""; _toolboxGwAudit.value = null
        resetBrowserUrlToDefault()
    }

    fun prepareForDeviceDetail() { _snmpResults.value = emptyList(); _snmpStatus.value = "" }

    fun initDefaultSlaTargets(snap: LocalNetworkSnapshot, forceReplaceDefaults: Boolean = false, expectedEpoch: Long = repo.currentProfileEpoch()) {
        if (expectedEpoch != repo.currentProfileEpoch()) return
        val current = repo.pingTargets.value
        if (current.any { it.label in DEFAULT_SLA_LABELS } && !forceReplaceDefaults) return
        val targets = buildList {
            if (snap.gatewayIp.isNotBlank() && !snap.transportType.equals("CELLULAR", true)) add(PingTargetStats("LAN Gateway", snap.gatewayIp))
            snap.dnsServers.firstOrNull()?.trim()?.takeIf { it.isNotBlank() && it !in setOf(snap.gatewayIp, "1.1.1.1", "8.8.8.8") }?.let { add(PingTargetStats("Company/ISP DNS", it)) }
            add(PingTargetStats("Cloudflare WAN", "1.1.1.1")); add(PingTargetStats("Google WAN", "8.8.8.8"))
            addAll(repo.activeProfile()?.customSlaTargets.orEmpty().take(MAX_CUSTOM_SLA_TARGETS))
        }.distinctBy { it.host.lowercase() }
        repo.updatePingTargets(targets, expectedEpoch = expectedEpoch)
    }

    fun addCustomSlaTarget(label: String, host: String) {
        val cleanHost = host.trim()
        if (cleanHost.isBlank() || cleanHost.startsWith("-") || cleanHost.any { it.isWhitespace() || it in ";|&`$" }) { postToast("Host SLA không hợp lệ"); return }
        val epoch = repo.currentProfileEpoch(); val existing = repo.pingTargets.value
        if (existing.any { it.host.equals(cleanHost, true) }) { postToast("Mục tiêu '$cleanHost' đã tồn tại"); return }
        if (existing.count { it.label !in DEFAULT_SLA_LABELS } >= MAX_CUSTOM_SLA_TARGETS) { postToast("Đạt tối đa $MAX_CUSTOM_SLA_TARGETS SLA"); return }
        repo.updatePingTargets(existing + PingTargetStats(label.ifBlank { cleanHost }, cleanHost), expectedEpoch = epoch)
        repo.savePersistedState(); postToast("Đã thêm mục tiêu SLA: $cleanHost")
    }

    fun removeCustomSlaTarget(host: String) {
        val clean = host.trim()
        repo.updatePingTargets(repo.pingTargets.value.filterNot { it.host.equals(clean, true) }, expectedEpoch = repo.currentProfileEpoch())
        repo.savePersistedState(); postToast("Đã gỡ mục tiêu SLA: $clean")
    }

    fun toggleSlaMonitor() {
        if (_slaMonitoring.value) { slaJob?.cancel(); slaJob = null; _slaMonitoring.value = false; return }
        launchSingleJob(_slaMonitoring, { slaJob }, { slaJob = it }) { _ ->
            while (currentCoroutineContext().isActive) {
                val epoch = repo.currentProfileEpoch()
                val updated = measureSlaTargetsBatch(repo.pingTargets.value, pingOnceFn) { target, lost, sent ->
                    if (epoch == repo.currentProfileEpoch()) repo.addAlert(AlertSeverity.HIGH, AlertCategory.WAN_OUTAGE, "Gián đoạn ${target.label}", "Mất $lost/$sent gói!", targetIp = target.host, expectedEpoch = epoch)
                }
                if (epoch == repo.currentProfileEpoch()) {
                    val map = updated.associateBy { it.host.lowercase() }
                    repo.updatePingTargets(repo.pingTargets.value.map { map[it.host.lowercase()] ?: it }, expectedEpoch = epoch)
                }
                delay(2500L)
            }
        }
    }

    fun pruneAndListPcaps(maxFiles: Int = 20, maxTotalBytes: Long = 100L * 1024L * 1024L): List<File> {
        val dir = exportDirProvider().apply { mkdirs() }
        val activePath = pcapStats.value.activePath?.takeIf { repo.pcapRecording.value }
        return prunePcapFiles(dir, maxFiles, maxTotalBytes, activePath).also { _pcapFiles.value = it }
    }

    suspend fun deleteUpnpMappingConfirmed(controlUrl: String, serviceType: String, externalPort: Int, protocol: String, confirmedByUser: Boolean): Result<String> {
        if (!confirmedByUser) return Result.failure(SecurityException("Xóa cổng UPnP NAT yêu cầu xác nhận thủ công từ người dùng"))
        return upnpDeleteFn(controlUrl, serviceType, externalPort, protocol).onSuccess { postToast(it) }.onFailure { postToast("Lỗi xóa UPnP NAT: ${it.message}") }
    }

    fun isolateCameraFromWan(ip: String, routerId: String? = null) {
        val cleanIp = ip.trim()
        if (!NetworkContextManager.isValidIpv4(cleanIp)) { postToast("IP Camera/IoT không hợp lệ: $ip"); return }
        onIsolateCameraRouterAction(cleanIp, routerId)
    }

    fun setVpnModeAndNotify(mode: VpnInspectionMode) {
        val prev = repo.vpnMode.value; repo.setVpnMode(mode)
        if (prev != mode && repo.vpnRunning.value) { vpnRestartModeAction(); postToast("Đã áp dụng chế độ VPN: ${mode.labelVi}") }
    }
    fun startVpnService() { vpnStartAction().onFailure { postToast("Không thể bật DPI VPN: ${it.message}") } }
    fun stopVpnService() { vpnStopAction().onFailure { repo.setVpnRunning(false) } }
    fun togglePcapRecording() {
        if (!repo.vpnRunning.value) { postToast("Hãy bật DPI Firewall Shield trước để ghi .pcap!"); return }
        val res = if (NetSentinelVpnService.requestTogglePcapInProcess()) Result.success(Unit) else vpnTogglePcapAction()
        res.onFailure { postToast("Lỗi bật/tắt PCAP: ${it.message}") }
        scope.launch(Dispatchers.IO) { pruneAndListPcaps() }
    }
    fun toggleCollectorService() {
        val running = repo.collectorRunning.value
        collectorToggleAction(!running).onSuccess { if (running) repo.setCollectorRunning(false, "Collector (Tắt)") }
            .onFailure { postToast("Lỗi Collector Service: ${it.message}") }
    }
    fun toggleWatchdogService() {
        val nextEnabled = !repo.watchdogRunning.value
        watchdogToggleAction(nextEnabled).onFailure { postToast("Lỗi Watchdog: ${it.message}"); return }
        repo.setWatchdogDesiredEnabled(nextEnabled)
        if (!nextEnabled) repo.setWatchdogRunning(false)
        postToast(if (!nextEnabled) "Đã tắt Watchdog 24/7" else "Đã bật Watchdog 24/7")
    }

    fun runSnmpWalk(ip: String, port: Int, community: String, rootOid: String) = launchSingleJob(_snmpBusy, { snmpJob }, { snmpJob = it }) { epoch ->
        repo.saveDeviceCredentials(repo.getDeviceCredentials(ip).copy(snmpPort = port, snmpCommunity = community), expectedEpoch = epoch)
        _snmpStatus.value = "Đang truy vấn SNMPv2c $rootOid..."
        val res = SnmpClient.snmpWalk(ip, port, community, rootOid)
        if (epoch == repo.currentProfileEpoch()) res.fold(
            onSuccess = { list -> _snmpResults.value = list; _snmpStatus.value = if (list.isEmpty()) "Không có bản ghi OID trả về" else "Thu được ${list.size} giá trị MIB" },
            onFailure = { err -> _snmpResults.value = emptyList(); _snmpStatus.value = "Lỗi SNMP: ${err.message}" }
        )
    }

    fun probeOnvifCamera(ip: String, port: Int, user: String, pass: String, allowCleartextBasicFallback: Boolean = false) =
        launchSingleJob(_onvifBusy, { onvifJob }, { onvifJob = it }) { epoch ->
            repo.saveDeviceCredentials(repo.getDeviceCredentials(ip).copy(onvifPort = port, onvifUser = user, onvifPassword = pass), expectedEpoch = epoch)
            val res = onvifProbeFn(ip, port, user, pass, allowCleartextBasicFallback)
            if (epoch == repo.currentProfileEpoch()) {
                _onvifResult.value = res
                if (res.securityFindings.any { it.contains("NGUY HIỂM") || it.contains("CẢNH BÁO") }) {
                    repo.addAlert(AlertSeverity.HIGH, AlertCategory.VULNERABILITY, "Lỗ hổng Camera IP ($ip)", res.securityFindings.joinToString(" • "), targetIp = ip, expectedEpoch = epoch)
                }
            }
        }

    fun saveOnvifSnapshotFileOffMain(ip: String, outDir: File = exportDirProvider()) {
        scope.launch(Dispatchers.IO) { saveOnvifSnapshotFile(ip, outDir) }
    }

    suspend fun saveOnvifSnapshotFileAsync(ip: String, outDir: File = exportDirProvider()): File? =
        withContext(Dispatchers.IO) { saveOnvifSnapshotFile(ip, outDir) }

    fun saveOnvifSnapshotFile(ip: String, outDir: File = exportDirProvider()): File? {
        val snapBytes = _onvifResult.value?.snapshotBytes?.takeIf { it.isNotEmpty() } ?: return null
        return runCatching {
            outDir.mkdirs()
            val file = File(outDir, "onvif_snap_${ip.trim().replace(Regex("[^A-Za-z0-9._-]"), "_")}_${System.currentTimeMillis()}.jpg")
            file.writeBytes(snapBytes); postToast("Đã lưu ảnh Camera ${file.name}"); file
        }.onFailure { postToast("Lỗi lưu ảnh Camera: ${it.message}") }.getOrNull()
    }

    fun sendWakeOnLan(mac: String, targetIp: String = "") {
        profileCoordinator.launchProfileJob(CoroutineStart.DEFAULT) { epoch ->
            val resolvedIp = targetIp.ifBlank { repo.devices.value.firstOrNull { it.mac.equals(mac.trim(), true) }?.ip.orEmpty() }
            val res = wolSendAndVerifyFn(mac, repo.localNetwork.value.subnetCidr, resolvedIp)
            if (epoch == repo.currentProfileEpoch()) postToast(res.fold({ it }, { "Lỗi WoL: ${it.message}" }))
        }
    }

    fun runWanSpeedTest() = launchSingleJob(_speedTestBusy, { speedTestJob }, { speedTestJob = it }) { epoch ->
        val (down, up) = WanMonitorEngine.runWanSpeedTest { st -> repo.updateWanTelemetryTransform(expectedEpoch = epoch) { it.copy(speedTestStatus = st) } }
        repo.updateWanTelemetryTransform(expectedEpoch = epoch) { it.copy(downloadMbps = down, uploadMbps = up, speedTestStatus = "Đo xong") }
    }

    fun auditSslCertificate(host: String, port: Int) = launchSingleJob(_sslBusy, { sslJob }, { sslJob = it }) { epoch ->
        val res = WanMonitorEngine.inspectSslCertificate(host, port)
        if (epoch == repo.currentProfileEpoch()) _sslAuditResult.value = res
    }

    fun exportAuditReportFile(): File = auditReportExporter()
    fun exportAuditReportAsync(onReady: (File) -> Unit, onFinished: () -> Unit = {}) {
        if (_exportReportBusy.value) return
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _exportReportBusy.value = true
            try {
                MainViewModel.runSuspendCatching { withContext(Dispatchers.IO) { auditReportExporter() } }
                    .fold({ if (epoch == repo.currentProfileEpoch()) onReady(it) }, { postToast("Lỗi xuất báo cáo: ${it.message}") })
            } finally {
                if (exportReportJob === currentCoroutineContext()[Job]) { exportReportJob = null; _exportReportBusy.value = false }
                onFinished()
            }
        }
        exportReportJob?.cancel(); exportReportJob = newJob; newJob.start()
    }

    fun clearPingToolLog() { _pingToolLog.value = emptyList(); _pingToolHistory.value = emptyList() }
    fun togglePingTool(host: String) {
        if (_pingRunning.value) { pingToolJob?.cancel(); pingToolJob = null; _pingRunning.value = false; return }
        val target = host.trim().takeIf { it.isNotBlank() } ?: return
        _pingToolLog.value = listOf("PING $target — đang chạy..."); _pingToolHistory.value = emptyList()
        launchSingleJob(_pingRunning, { pingToolJob }, { pingToolJob = it }) { epoch ->
            var seq = 1
            while (currentCoroutineContext().isActive && seq <= 60) {
                val rtt = pingOnceFn(target)
                if (epoch != repo.currentProfileEpoch()) break
                val line = if (rtt >= 0) "seq=$seq  reply from $target  time=${rtt} ms" else "seq=$seq  Request timed out (100% loss)"
                _pingToolLog.update { (listOf(line) + it).take(40) }; _pingToolHistory.update { (it + rtt).takeLast(30) }
                seq++; delay(1000L)
            }
        }
    }

    fun runTracerouteTool(host: String) {
        val target = host.trim().takeIf { it.isNotBlank() } ?: return
        launchSingleJob(_tracerouteRunning, { tracerouteJob }, { tracerouteJob = it }) { epoch ->
            _tracerouteHops.value = emptyList()
            WanMonitorEngine.runTraceroute(target, 18) { hop -> if (epoch == repo.currentProfileEpoch()) _tracerouteHops.update { it + hop } }
        }
    }

    fun runDnsDigTool(domain: String, type: String, server: String) = launchSingleJob(_toolBusy, { toolJob }, { toolJob = it }) { epoch ->
        val res = DnsWhoisSubnetTools.dnsDig(domain, type, server.ifBlank { "1.1.1.1" })
        if (epoch == repo.currentProfileEpoch()) _dnsDigResult.value = res
    }
    fun runWhoisTool(query: String) = launchSingleJob(_toolBusy, { toolJob }, { toolJob = it }) { epoch ->
        val res = DnsWhoisSubnetTools.whoisLookup(query)
        if (epoch == repo.currentProfileEpoch()) _whoisOutput.value = res.fold({ it }, { "Lỗi WHOIS: ${it.message}" })
    }
    fun runToolboxPortScan(ip: String, portsSpec: String) = launchSingleJob(_toolBusy, { toolJob }, { toolJob = it }) { epoch ->
        val results = PortVulnerabilityScanner.scanHost(ip.trim(), PortVulnerabilityScanner.parsePortRangeSpec(portsSpec, 2048), 350, true)
        if (epoch == repo.currentProfileEpoch()) _toolboxPortResults.value = results
    }
    fun runToolboxCustomPortScan(targetIp: String, portSpec: String) {
        val clean = targetIp.trim().takeIf { NetworkContextManager.isValidIpv4(it) } ?: run { postToast("Địa chỉ IPv4 không hợp lệ"); return }
        launchSingleJob(_toolBusy, { toolJob }, { toolJob = it }) { epoch ->
            _customPortScanOutput.value = "Đang quét cổng '$portSpec' trên $clean..."
            val ports = PortVulnerabilityScanner.parsePortRangeSpec(portSpec, 4096); val t0 = System.currentTimeMillis()
            val found = PortVulnerabilityScanner.scanHost(clean, ports, 220, true); val ms = System.currentTimeMillis() - t0
            if (epoch != repo.currentProfileEpoch()) return@launchSingleJob
            _customPortScanOutput.value = if (found.isEmpty()) "Không phát hiện cổng TCP mở ($clean, '$portSpec')."
            else found.joinToString("\n", "=== CUSTOM PORT SCAN: $clean (${found.size} cổng mở / ${ms}ms) ===\n") { "  • ${it.port}/TCP [${it.risk.name}] ${it.service}" }
            if (found.isNotEmpty()) repo.updateSingleDevice(clean, expectedEpoch = epoch) { d ->
                val merged = (d.openPorts + found).distinctBy { it.port }.sortedBy { it.port }
                val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(merged)
                d.copy(openPorts = merged, riskLevel = if (risk.weight > d.riskLevel.weight) risk else d.riskLevel, riskReasons = (d.riskReasons + reasons).distinct())
            }
            postToast("Quét xong ${ports.size} cổng trên $clean: mở ${found.size} cổng (${ms}ms)")
        }
    }
    fun runToolboxGatewayAudit(targetIp: String) {
        val clean = targetIp.trim().takeIf { NetworkContextManager.isValidIpv4(it) } ?: run { postToast("Địa chỉ IPv4 không hợp lệ"); return }
        launchSingleJob(_toolBusy, { toolJob }, { toolJob = it }) { epoch ->
            val sig = DeepNetworkForensicsEngine.auditHostGateway(clean)
            if (epoch == repo.currentProfileEpoch()) { _toolboxGwAudit.value = sig; postToast("Đã audit $clean • ${sig.openMgmtPorts.size} cổng mở") }
        }
    }
    fun runRawSocketTool(host: String, port: Int, isUdp: Boolean, payload: String, isHex: Boolean) =
        launchSingleJob(_toolBusy, { toolJob }, { toolJob = it }) { epoch ->
            val res = DnsWhoisSubnetTools.sendRawSocketPayload(host.trim(), port, isUdp, payload, isHex)
            if (epoch == repo.currentProfileEpoch()) _rawSocketOutput.value = res.fold({ it }, { "Lỗi Socket: ${it.message}" })
        }

    fun controlVpnIdempotent(rawAction: String): Triple<Boolean, String, String> {
        val up = rawAction.trim().uppercase()
        return when {
            up == "START" || up == "ON" -> when {
                repo.vpnRunning.value -> Triple(true, "DPI VPN Shield đã đang bật.", "")
                !vpnConsentPrepared() -> { emitVpnConsentEvent(); Triple(true, "Đã mở hộp thoại xin quyền VPN OS.", "") }
                else -> { startVpnService(); Triple(true, "Đã bật DPI VPN Shield.", "APP_VPN_CONTROL:STOP") }
            }
            up == "STOP" || up == "OFF" -> if (!repo.vpnRunning.value) Triple(true, "DPI VPN Shield đã đang tắt.", "") else { stopVpnService(); Triple(true, "Đã tắt DPI VPN Shield.", "APP_VPN_CONTROL:START") }
            up.startsWith("MODE:") || up == "FULL_DPI" || up == "DNS_GUARD" -> {
                val prev = repo.vpnMode.value; val next = if (up.contains("DNS_GUARD")) VpnInspectionMode.DNS_GUARD else VpnInspectionMode.FULL_DPI
                setVpnModeAndNotify(next); Triple(true, "Đã đặt chế độ VPN sang ${next.labelVi}.", if (prev != next) "APP_VPN_CONTROL:MODE:${prev.name}" else "")
            }
            up.startsWith("PCAP:") || up.startsWith("PCAP_") -> {
                val wantOn = up.endsWith("ON") || up.endsWith("TRUE")
                when {
                    wantOn && !repo.vpnRunning.value -> Triple(false, "Cần bật VPN trước khi ghi .pcap.", "")
                    repo.pcapRecording.value == wantOn -> Triple(true, "Ghi .pcap đã ${if (wantOn) "BẬT" else "TẮT"}.", "")
                    else -> { togglePcapRecording(); Triple(true, "Đã ${if (wantOn) "bật" else "tắt"} ghi .pcap.", "APP_VPN_CONTROL:PCAP:${if (wantOn) "OFF" else "ON"}") }
                }
            }
            else -> Triple(false, "Tham số VPN không hợp lệ: '$rawAction'", "")
        }
    }

    fun setServiceStateIdempotent(serviceKey: String, rawValue: String): Triple<Boolean, String, String> {
        val key = serviceKey.trim().uppercase().substringBefore(":")
        val valClean = (serviceKey.trim().substringAfter(":", "").takeIf { serviceKey.contains(":") } ?: rawValue).trim()
        val wantOn = when (valClean.uppercase()) {
            "ON", "START", "TRUE", "1", "ENABLE" -> true; "OFF", "STOP", "FALSE", "0", "DISABLE" -> false
            "DARK" -> if (key == "DARK_THEME") true else null; "LIGHT" -> if (key == "DARK_THEME") false else null; else -> null
        }
        return when (key) {
            "WATCHDOG" -> (wantOn ?: return Triple(false, "WATCHDOG cần ON/OFF", "")).let { t ->
                if (repo.watchdogRunning.value == t) {
                    if (repo.watchdogDesiredEnabled.value != t) repo.setWatchdogDesiredEnabled(t)
                    Triple(true, "Watchdog đã ${if (t) "BẬT" else "TẮT"}.", "")
                } else watchdogToggleAction(t).let { r ->
                    if (r.isSuccess) {
                        repo.setWatchdogDesiredEnabled(t)
                        if (!t) repo.setWatchdogRunning(false)
                        Triple(true, "Đã đổi Watchdog=$t", "APP_WATCHDOG_CONTROL:${if (t) "OFF" else "ON"}")
                    } else Triple(false, "Lỗi: ${r.exceptionOrNull()?.message}", "")
                }
            }
            "COLLECTOR" -> (wantOn ?: return Triple(false, "COLLECTOR cần ON/OFF", "")).let { t ->
                if (repo.collectorRunning.value == t) Triple(true, "Collector đã ${if (t) "BẬT" else "TẮT"}.", "")
                else collectorToggleAction(t).let { r -> if (!t && r.isSuccess) repo.setCollectorRunning(false, "Collector (Tắt)"); if (r.isSuccess) Triple(true, "Đã đổi Collector=$t", "APP_COLLECTOR_CONTROL:${if (t) "OFF" else "ON"}") else Triple(false, "Lỗi: ${r.exceptionOrNull()?.message}", "") }
            }
            "AI_OBSERVER" -> (wantOn ?: return Triple(false, "AI_OBSERVER cần ON/OFF", "")).let { t ->
                if (repo.aiAutoObserver.value.enabled == t) Triple(true, "AI Observer đã ${if (t) "BẬT" else "TẮT"}.", "")
                else {
                    repo.updateAiAutoObserver(repo.aiAutoObserver.value.copy(enabled = t, userCustomizedAutonomy = true))
                    if (t && !repo.watchdogRunning.value && repo.watchdogDesiredEnabled.value) watchdogToggleAction(true)
                    Triple(true, "Đã đổi AI Observer=$t", "APP_AI_OBSERVER_CONTROL:${if (t) "OFF" else "ON"}")
                }
            }
            "SLA_MONITOR" -> (wantOn ?: return Triple(false, "SLA_MONITOR cần ON/OFF", "")).let { t ->
                if (_slaMonitoring.value == t) Triple(true, "SLA Monitor đã ${if (t) "BẬT" else "TẮT"}.", "") else { toggleSlaMonitor(); Triple(true, "Đã đổi SLA=$t", "APP_SLA_MONITOR_CONTROL:${if (t) "OFF" else "ON"}") }
            }
            "AUTO_PROFILE_SWITCH" -> (wantOn ?: return Triple(false, "AUTO_PROFILE_SWITCH cần ON/OFF", "")).let { t ->
                val p = repo.autoProfileSwitchEnabled.value; repo.setAutoProfileSwitch(t); Triple(true, "AutoSwitch=$t", if (p != t) "APP_AUTO_PROFILE_SWITCH:${if (p) "ON" else "OFF"}" else "")
            }
            "DARK_THEME" -> (wantOn ?: return Triple(false, "DARK_THEME cần DARK/LIGHT", "")).let { t ->
                val p = repo.darkTheme.value; repo.setDarkTheme(t); Triple(true, "DarkTheme=$t", if (p != t) "APP_THEME_CONTROL:${if (p) "DARK" else "LIGHT"}" else "")
            }
            "DLP_THRESHOLD" -> valClean.removeSuffix("MB").removeSuffix("mb").trim().toIntOrNull()?.takeIf { it in 1..2048 }?.let { mb ->
                val p = repo.dlpThresholdMb.value; repo.setDlpThresholdMb(mb); Triple(true, "Ngưỡng DLP = $mb MB.", "APP_DLP_THRESHOLD:$p")
            } ?: Triple(false, "Ngưỡng DLP phải trong 1..2048 MB", "")
            else -> Triple(false, "Dịch vụ không hỗ trợ: '$serviceKey'", "")
        }
    }

    suspend fun verifyServiceControlPostState(cmd: AiAppCommand): Boolean {
        val spec = cmd.payload.ifBlank { cmd.action }.trim().uppercase()
        fun parseBool() = when (spec.lowercase()) {
            "true", "1", "on", "yes", "bat", "bật" -> true
            "false", "0", "off", "no", "tat", "tắt" -> false
            else -> null
        }
        return when (cmd.target) {
            AiAppCommandTarget.APP_SET_EXPERIENCE_MODE -> MainViewModel.parseExperienceModeTarget(cmd.payload, cmd.action)?.let { repo.appMode.value == it } ?: false
            AiAppCommandTarget.APP_THEME_CONTROL -> when {
                spec.contains("DARK") || spec.contains("ON") || spec.contains("TRUE") -> repo.darkTheme.value
                spec.contains("LIGHT") || spec.contains("OFF") || spec.contains("FALSE") -> !repo.darkTheme.value
                else -> false
            }
            AiAppCommandTarget.APP_AUTO_PROFILE_SWITCH -> parseBool()?.let { repo.autoProfileSwitchEnabled.value == it } ?: false
            AiAppCommandTarget.APP_AI_OBSERVER_CONTROL -> parseBool()?.let { repo.aiAutoObserver.value.enabled == it } ?: false
            AiAppCommandTarget.APP_SLA_MONITOR_CONTROL -> parseBool()?.let { _slaMonitoring.value == it } ?: false
            AiAppCommandTarget.APP_WATCHDOG_CONTROL -> parseBool()?.let { w -> repo.watchdogRunning.value == w || withTimeoutOrNull(450L) { repo.watchdogRunning.first { it == w } } != null } ?: false
            AiAppCommandTarget.APP_COLLECTOR_CONTROL -> parseBool()?.let { c -> repo.collectorRunning.value == c || withTimeoutOrNull(450L) { repo.collectorRunning.first { it == c } } != null } ?: false
            AiAppCommandTarget.APP_DLP_THRESHOLD -> spec.removeSuffix("MB").trim().toIntOrNull()?.let { repo.dlpThresholdMb.value == it } ?: false
            AiAppCommandTarget.APP_VPN_CONTROL -> when {
                spec.startsWith("MODE:") || spec == "FULL_DPI" || spec == "DNS_GUARD" ->
                    repo.vpnMode.value == if (spec.contains("DNS_GUARD")) VpnInspectionMode.DNS_GUARD else VpnInspectionMode.FULL_DPI
                spec.startsWith("PCAP:") || spec.startsWith("PCAP_") -> {
                    val wantPcap = spec.endsWith("ON") || spec.endsWith("TRUE")
                    repo.pcapRecording.value == wantPcap || withTimeoutOrNull(450L) { repo.pcapRecording.first { it == wantPcap } } != null
                }
                VPN_STOP_TOKEN_REGEX.containsMatchIn(spec) ->
                    !repo.vpnRunning.value || withTimeoutOrNull(450L) { repo.vpnRunning.first { !it } } != null
                VPN_START_TOKEN_REGEX.containsMatchIn(spec) ->
                    repo.vpnRunning.value || !vpnConsentPrepared() || withTimeoutOrNull(450L) { repo.vpnRunning.first { it } } != null
                else -> false
            }
            AiAppCommandTarget.APP_SLA_TARGET -> {
                val rawSpec = cmd.payload.ifBlank { cmd.action }.trim()
                val up = rawSpec.uppercase()
                when {
                    up.startsWith("ADD:") -> {
                        val parts = rawSpec.substringAfter(":").split(":", "|")
                        val host = (if (parts.size >= 2) parts[1] else parts.getOrNull(0).orEmpty()).trim()
                        host.isBlank() || repo.pingTargets.value.any { it.host.equals(host, ignoreCase = true) }
                    }
                    up.startsWith("REMOVE:") -> {
                        val host = rawSpec.substringAfter(":").trim()
                        host.isBlank() || repo.pingTargets.value.none { it.host.equals(host, ignoreCase = true) }
                    }
                    else -> false
                }
            }
            else -> true
        }
    }

    fun manageSlaTargetByAi(rawSpec: String): Triple<Boolean, String, String> {
        val clean = rawSpec.trim(); val up = clean.uppercase()
        return when {
            up.startsWith("ADD:") -> {
                val parts = clean.substringAfter(":").split(":", "|")
                val label = if (parts.size >= 2) parts[0].trim() else clean.substringAfter(":").trim()
                val host = if (parts.size >= 2) parts[1].trim() else clean.substringAfter(":").trim()
                if (host.isBlank() || host.startsWith("-") || host.any { it.isWhitespace() || it in ";|&`$" }) Triple(false, "Host SLA không hợp lệ", "")
                else if (repo.pingTargets.value.any { it.host.equals(host, true) }) Triple(true, "SLA '$host' đã có.", "")
                else { addCustomSlaTarget(label.ifBlank { host }, host); Triple(true, "Đã thêm SLA: $host", "APP_SLA_TARGET:REMOVE:$host") }
            }
            up.startsWith("REMOVE:") -> {
                val host = clean.substringAfter(":").trim()
                val ex = repo.pingTargets.value.firstOrNull { it.host.equals(host, true) }
                if (ex == null) Triple(false, "Không thấy SLA '$host'", "")
                else { removeCustomSlaTarget(ex.host); Triple(true, "Đã xóa SLA: ${ex.host}", "APP_SLA_TARGET:ADD:${ex.label}:${ex.host}") }
            }
            else -> Triple(false, "Cú pháp: ADD:<Nhan>:<host> hoặc REMOVE:<host>", "")
        }
    }

    companion object {
        private const val MAX_CUSTOM_SLA_TARGETS = 16
        private val DEFAULT_SLA_LABELS = setOf("LAN Gateway", "Company/ISP DNS", "Cloudflare WAN", "Google WAN")
        private val VPN_STOP_TOKEN_REGEX = Regex("""\b(?:STOP|OFF)\b""")
        private val VPN_START_TOKEN_REGEX = Regex("""\b(?:START|ON)\b""")

        private suspend fun defaultTcpProbe(host: String, port: Int): Boolean = withContext(Dispatchers.IO) {
            try { Socket().use { s -> s.connect(InetSocketAddress(host, port), 500); true } }
            catch (ce: CancellationException) { throw ce }
            catch (_: Throwable) { false }
        }

        /** M20: Probes HTTPS (443) BEFORE HTTP (80), wrapping bare IPv6 literals as `[host]`. */
        suspend fun probeGatewayDefaultUrl(gatewayIp: String, probeTcpFn: suspend (String, Int) -> Boolean = { h, p -> defaultTcpProbe(h, p) }): String {
            val clean = RouterAutomationEngine.extractHostFromUrlOrHost(gatewayIp)
            if (clean.isBlank()) return "https://192.168.1.1"
            val formattedHost = if (clean.contains(':')) "[$clean]" else clean
            val httpsOk = try {
                probeTcpFn(clean, 443)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                false
            }
            return if (httpsOk) "https://$formattedHost" else "http://$formattedHost"
        }

        /** M19: Concurrent SLA target probing via `coroutineScope { async }`. */
        suspend fun measureSlaTargetsBatch(
            targets: List<PingTargetStats>,
            pingFn: suspend (String) -> Long,
            onOutage: (target: PingTargetStats, lost: Long, sent: Long) -> Unit = { _, _, _ -> }
        ): List<PingTargetStats> = coroutineScope {
            if (targets.isEmpty()) return@coroutineScope emptyList()
            targets.map { target ->
                async(Dispatchers.IO) {
                    val rtt = pingFn(target.host); val sent = target.sent + 1; val lost = if (rtt < 0) target.lost + 1 else target.lost
                    val hist = (target.historyMs + rtt).takeLast(24); val valid = hist.filter { it >= 0 }
                    val avg = if (valid.isEmpty()) -1.0 else valid.average()
                    val jitter = if (valid.size >= 2) valid.zipWithNext { a, b -> abs(a - b) }.average() else 0.0
                    if (lost >= 3 && sent >= 3 && rtt < 0) onOutage(target, lost.toLong(), sent.toLong())
                    target.copy(lastRttMs = rtt, minRttMs = valid.minOrNull() ?: -1L, avgRttMs = avg, maxRttMs = valid.maxOrNull() ?: -1L, jitterMs = jitter, sent = sent, lost = lost, historyMs = hist)
                }
            }.awaitAll()
        }

        /** Prunes `.pcap` capture files keeping newest <= [maxFiles] (20) & <= [maxTotalBytes] (100 MB), preserving [activeCapturePath]. */
        fun prunePcapFiles(dir: File, maxFiles: Int = 20, maxTotalBytes: Long = 100L * 1024L * 1024L, activeCapturePath: String? = null): List<File> {
            val all = dir.listFiles()?.filter { it.isFile && it.name.endsWith(".pcap", ignoreCase = true) }
                ?.sortedWith(compareByDescending<File> { it.lastModified() }.thenByDescending { it.name })?.toMutableList() ?: return emptyList()
            val activeCanon = activeCapturePath?.takeIf { it.isNotBlank() }?.let { runCatching { File(it).canonicalPath }.getOrNull() }
            fun isActive(f: File): Boolean = activeCanon != null && runCatching { f.canonicalPath == activeCanon }.getOrDefault(false)
            var totalBytes = all.sumOf { it.length() }
            while (all.size > maxFiles || totalBytes > maxTotalBytes) {
                val victimIdx = all.indexOfLast { !isActive(it) }.takeIf { it >= 0 } ?: break
                totalBytes -= all.removeAt(victimIdx).also { runCatching { it.delete() } }.length()
            }
            return all.toList()
        }
    }
}
