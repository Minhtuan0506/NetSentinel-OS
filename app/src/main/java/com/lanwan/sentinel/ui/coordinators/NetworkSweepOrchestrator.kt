package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.lan.*
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

/**
 * Coordinates LAN discovery, Wi-Fi RF & Mesh analysis, shared 360° telemetry sweep
 * ([performUnified360Sweep]), Deep Defensive Posture Audit with SNMP ARP Harvest +
 * Upstream ONT Probe (**Important #9**), and offline `ShieldPackManager` indexing.
 */
class NetworkSweepOrchestrator(
    private val repo: SentinelRepository,
    private val scope: CoroutineScope,
    private val profileCoordinator: ProfileLifecycleCoordinator,
    val shieldPackManager: ShieldPackManager = ShieldPackManager.fromContext(null),
    private val postToast: (String) -> Unit = {},
    private val recomputeCorrelationOffMain: suspend (Long) -> CorrelationReport = { ep ->
        withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = ep) }
    },
    private val networkSnapshotProvider: suspend () -> LocalNetworkSnapshot = { repo.localNetwork.value },
    private val discoverLan: suspend (LocalNetworkSnapshot, (Float, String) -> Unit) -> List<NetworkDevice> = { _, _ -> emptyList() },
    private val scanWifi: suspend (String) -> WifiScanSnapshot = { WifiScanSnapshot() },
    private val fetchWanInfo: suspend () -> WanTelemetry = { WanMonitorEngine.fetchPublicWanInfo(WanTelemetry()) },
    private val probeGatewaySig: suspend (String) -> GatewayHardwareSignature? = { gw ->
        DeepNetworkForensicsEngine.probeGatewayHardwareSignature(gw)
    },
    private val verifyDnsIntegrity: suspend (String?) -> Pair<Boolean, String> = { dns ->
        WanMonitorEngine.verifyDnsIntegrity(dns)
    },
    private val runForensics: suspend (
        LocalNetworkSnapshot, WanTelemetry, WifiScanSnapshot, List<NetworkDevice>, GatewayHardwareSignature?, Boolean, (String) -> Unit
    ) -> Pair<DeepForensicsReport, List<NetworkDevice>> = { ln, w, ws, d, gw, vpn, onSt ->
        DeepNetworkForensicsEngine.runDeepForensics(ln, w, ws, d, gw, vpn, onSt)
    },
    private val kernelProbe: suspend () -> PrivilegedKernelReport = { PrivilegedKernelReport() },
    private val upnpAuditor: suspend (String) -> UpnpIgdAuditReport? = { gw -> UpnpIgdAuditor.auditGatewayUpnpIgd(gw) },
    private val gatewayHostAuditor: suspend (String) -> GatewayHardwareSignature? = { gw -> DeepNetworkForensicsEngine.auditHostGateway(gw) },
    private val hostPortScanner: suspend (String, List<Int>) -> List<PortFinding> = { ip, ports ->
        PortVulnerabilityScanner.scanHost(ip, ports, timeoutMs = 260, grabBanner = true)
    },
    private val snmpHarvester: suspend (String) -> ActiveServiceExploitAuditor.SnmpHarvestResult = { gw ->
        ActiveServiceExploitAuditor.harvestSnmpRouterTables(gw, walkFullTables = true)
    },
    private val upstreamModemProber: suspend (LocalNetworkSnapshot, String) -> List<UpstreamModemFinding> = { ln, nat ->
        ActiveServiceExploitAuditor.probeUpstreamModems(ln, nat)
    },
    private val syncMatchedRouterSnapshot: suspend (RouterProfile, Long) -> Unit = { _, _ -> },
    private val onInitSlaTargets: (LocalNetworkSnapshot, Boolean, Long) -> Unit = { _, _, _ -> },
    private val onNotifyVpnRulesChanged: () -> Unit = {}
) {
    data class UnifiedSweepResult(
        val snap: LocalNetworkSnapshot,
        val epoch: Long,
        val forensicsReport: DeepForensicsReport,
        val meshReport: MeshTopologyReport,
        val deepAuditReport: DeepSystemAuditReport?,
        val correlation: CorrelationReport,
        val primaryRouter: RouterProfile?
    )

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
    private val _wifiScanning = MutableStateFlow(false)
    val wifiScanning: StateFlow<Boolean> = _wifiScanning.asStateFlow()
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
    private val _fullSweepBusy = MutableStateFlow(false)
    val fullSweepBusy: StateFlow<Boolean> = _fullSweepBusy.asStateFlow()
    private val _fullSweepStatus = MutableStateFlow("Sẵn sàng để AI kiểm tra & xử lý mạng")
    val fullSweepStatus: StateFlow<String> = _fullSweepStatus.asStateFlow()
    private val _autopilotProgress = MutableStateFlow(0f)
    val autopilotProgress: StateFlow<Float> = _autopilotProgress.asStateFlow()

    private var lanScanJob: Job? = null
    private var fullSweepJob: Job? = null
    private var wifiScanJob: Job? = null
    private var deepAuditJob: Job? = null
    private var forensicsJob: Job? = null
    private var meshJob: Job? = null
    private var hostAuditJob: Job? = null
    private var portScanJob: Job? = null

    fun setFullSweepBusyForExternal(busy: Boolean) { _fullSweepBusy.value = busy }
    fun setFullSweepStatusForExternal(status: String) { _fullSweepStatus.value = status }
    fun setAutopilotProgressForExternal(progress: Float) { _autopilotProgress.value = progress }
    fun setFullSweepJobRef(job: Job?) { fullSweepJob = job }
    fun getFullSweepJobRef(): Job? = fullSweepJob
    fun clearLanScanningFlag() { _isScanningLan.value = false }
    fun putHostAuditFindings(ip: String, findings: List<ExploitFinding>) {
        _hostAuditFindings.update { MainViewModel.putBoundedMapEntry(it, ip, findings, 64) }
    }

    fun cancelForProfileTransition(callerJob: Job?, cancelLanScan: Boolean, cancelFullSweep: Boolean) {
        if (cancelLanScan && !lanScanJob.isOrContainsJob(callerJob)) {
            lanScanJob?.cancel(); lanScanJob = null; _isScanningLan.value = false; _scanProgress.value = 0f
        }
        if (!lanScanJob.isOrContainsJob(callerJob)) _scanStatus.value = "Sẵn sàng quét toàn bộ LAN"
        if (cancelFullSweep && !fullSweepJob.isOrContainsJob(callerJob)) {
            fullSweepJob?.cancel(); fullSweepJob = null; _fullSweepBusy.value = false
            _autopilotProgress.value = 0f; _fullSweepStatus.value = "Sẵn sàng để AI kiểm tra & xử lý mạng"
        }
        if (!deepAuditJob.isOrContainsJob(callerJob)) {
            deepAuditJob?.cancel(); deepAuditJob = null; _deepAuditBusy.value = false
            _deepAuditStatus.value = "Sẵn sàng Kiểm Toán Tư Thế Phòng Thủ"
        }
        if (!forensicsJob.isOrContainsJob(callerJob)) { forensicsJob?.cancel(); forensicsJob = null; _forensicsBusy.value = false }
        if (!meshJob.isOrContainsJob(callerJob)) { meshJob?.cancel(); meshJob = null; _meshBusy.value = false }
        if (!hostAuditJob.isOrContainsJob(callerJob)) { hostAuditJob?.cancel(); hostAuditJob = null; _hostAuditBusy.value = false }
        if (!portScanJob.isOrContainsJob(callerJob)) { portScanJob?.cancel(); portScanJob = null; _isScanningPorts.value = false; _portScanProgress.value = 0f }
        if (!wifiScanJob.isOrContainsJob(callerJob)) { wifiScanJob?.cancel(); wifiScanJob = null; _wifiScanning.value = false }
        _hostAuditFindings.value = emptyMap()
    }

    fun startLanDiscovery() {
        if (_isScanningLan.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]
            _isScanningLan.value = true; _scanProgress.value = 0.02f
            try {
                val snap = withContext(Dispatchers.IO) { networkSnapshotProvider() }
                val switched = profileCoordinator.runLocalProfileMutation {
                    repo.updateLocalNetwork(snap).also {
                        if (it) profileCoordinator.handleProfileTransition(snap, cancelLanScan = false, cancelFullSweep = true, callerJob = myJob)
                    }
                }
                if (switched) onInitSlaTargets(snap, true, repo.currentProfileEpoch())
                val epoch = repo.currentProfileEpoch()
                if (!snap.isConnected || snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                    _scanStatus.value = if (snap.transportType.equals("CELLULAR", true)) "Đang dùng 4G/5G — không có LAN!" else "Chưa kết nối Wi-Fi/LAN!"
                    return@launch
                }
                val found = discoverLan(snap) { pct, msg ->
                    if (epoch == repo.currentProfileEpoch()) { _scanProgress.value = pct; _scanStatus.value = msg }
                }
                repo.upsertDevices(found, markMissingOffline = true, expectedEpoch = epoch)
            } finally {
                if (lanScanJob === currentCoroutineContext()[Job]) _isScanningLan.value = false
            }
        }
        lanScanJob?.cancel(); lanScanJob = newJob; newJob.start()
    }

    suspend fun runLanDiscoveryForTool(epoch: Long): Pair<Boolean, String> {
        val snap = networkSnapshotProvider()
        if (!snap.isConnected || snap.transportType.equals("CELLULAR", true)) return false to "Không kết nối Wi-Fi/LAN để quét"
        val found = discoverLan(snap) { pct, _ -> _scanProgress.value = pct }
        if (epoch != repo.currentProfileEpoch()) return false to "Đổi mạng giữa chừng"
        repo.upsertDevices(found, markMissingOffline = true, expectedEpoch = epoch)
        return true to "Quét LAN xong: ${found.size} thiết bị (SmartTV=${found.count { it.category == DeviceCategory.SMART_TV_MEDIA }}, Camera=${found.count { it.category == DeviceCategory.CAMERA_NVR }}, Mesh=${found.count { it.category == DeviceCategory.MESH_NODE }})."
    }

    fun addManualDevice(ip: String, label: String, category: DeviceCategory) {
        val cleanIp = ip.trim().takeIf { it.isNotBlank() } ?: return
        repo.upsertDevices(
            listOf(NetworkDevice(ip = cleanIp, customLabel = label.trim(), category = category, vendor = "Quản trị thủ công", isOnline = true, isTrusted = true, webAdminPort = 80)),
            markMissingOffline = false
        )
        postToast("Đã thêm thiết bị $cleanIp vào danh sách giám sát")
    }

    fun deepScanDevicePorts(ip: String, profile: PortVulnerabilityScanner.ScanProfile) {
        if (_isScanningPorts.value) return
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _isScanningPorts.value = true; _portScanProgress.value = 0f
            try {
                val findings = PortVulnerabilityScanner.scanHost(ip, profile.ports, timeoutMs = 380, grabBanner = true) { pct ->
                    if (epoch == repo.currentProfileEpoch()) _portScanProgress.value = pct
                }
                if (epoch == repo.currentProfileEpoch()) {
                    val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(findings)
                    val webPort = findings.firstOrNull { it.port in listOf(443, 80, 8080, 8443, 8000, 8006, 5000, 5001) }?.port
                    val rtsp = if (findings.any { it.port == 554 || it.port == 8554 }) "rtsp://$ip:554/stream1" else ""
                    repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                        d.copy(isOnline = findings.isNotEmpty() || d.isOnline, openPorts = findings, riskLevel = risk, riskReasons = reasons, webAdminPort = webPort ?: d.webAdminPort, rtspUrl = rtsp.ifBlank { d.rtspUrl })
                    }
                    if (risk == RiskLevel.CRITICAL || risk == RiskLevel.HIGH) {
                        repo.addAlert(if (risk == RiskLevel.CRITICAL) AlertSeverity.CRITICAL else AlertSeverity.HIGH, AlertCategory.VULNERABILITY, "Phát hiện cổng dịch vụ rủi ro trên $ip", reasons.take(3).joinToString(" • "), targetIp = ip, expectedEpoch = epoch)
                    }
                    postToast("Hoàn tất quét cổng $ip: ${findings.size} cổng mở")
                }
            } finally {
                if (portScanJob === currentCoroutineContext()[Job]) _isScanningPorts.value = false
            }
        }
        portScanJob?.cancel(); portScanJob = newJob; newJob.start()
    }

    fun scanWifiSpectrum() {
        if (_wifiScanning.value) return
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _wifiScanning.value = true
            try {
                val snap = scanWifi(repo.localNetwork.value.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                repo.updateWifiScan(snap, expectedEpoch = epoch)
                snap.accessPoints.firstOrNull { it.isCurrentAp && it.isInsecure }?.let { ap ->
                    repo.addAlert(AlertSeverity.HIGH, AlertCategory.VULNERABILITY, "Wi-Fi hiện tại dùng bảo mật yếu (${ap.securitySummary})", "SSID ${ap.ssid} (${ap.bssid}) — nên nâng cấp WPA2-AES/WPA3.", expectedEpoch = epoch)
                }
            } finally {
                if (wifiScanJob === currentCoroutineContext()[Job]) _wifiScanning.value = false
            }
        }
        wifiScanJob?.cancel(); wifiScanJob = newJob; newJob.start()
    }

    suspend fun performUnified360Sweep(callerJob: Job?, syncLatencyTargets: Boolean, isAutopilot: Boolean): UnifiedSweepResult? {
        _fullSweepStatus.value = if (isAutopilot) "AI đang kiểm tra Wi-Fi và mạng hiện tại..." else "1/5 • Đọc trạng thái LAN, Gateway, DNS & Wi-Fi..."
        val snap = withContext(Dispatchers.IO) { networkSnapshotProvider() }
        val switched = profileCoordinator.runLocalProfileMutation {
            repo.updateLocalNetwork(snap).also {
                if (it) profileCoordinator.handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = callerJob)
            }
        }
        var epoch = repo.currentProfileEpoch()
        onInitSlaTargets(snap, switched, epoch)

        if (isAutopilot) _autopilotProgress.value = 0.22f
        if (snap.isConnected && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
            _isScanningLan.value = true
            _fullSweepStatus.value = if (isAutopilot) "AI đang tìm thiết bị trong mạng..." else "2/5 • Quét thiết bị trên subnet ${snap.subnetCidr}..."
            val found = discoverLan(snap) { pct, msg ->
                _scanProgress.value = pct; _scanStatus.value = msg
                if (isAutopilot) _autopilotProgress.value = 0.22f + pct * 0.34f else _fullSweepStatus.value = "2/5 • $msg"
            }
            if (epoch != repo.currentProfileEpoch()) return null
            repo.upsertDevices(found, markMissingOffline = true, expectedEpoch = epoch)
            _isScanningLan.value = false
        }

        if (isAutopilot) _autopilotProgress.value = 0.60f
        _fullSweepStatus.value = if (isAutopilot) "AI đang kiểm tra sóng Wi-Fi..." else "3/5 • Quét phổ Wi-Fi RF & Evil Twin..."
        val wifi = scanWifi(snap.wifiBssid)
        if (epoch != repo.currentProfileEpoch()) return null
        repo.updateWifiScan(wifi, expectedEpoch = epoch)

        if (isAutopilot) _autopilotProgress.value = 0.62f
        _fullSweepStatus.value = "4/5 • Kiểm tra WAN, phần cứng Gateway, DNS Hijack & Router..."
        val (updatedWan, gwSig) = coroutineScope {
            val wanJob = async { fetchWanInfo() }
            val gwJob = async { if (snap.isConnected && !snap.transportType.equals("CELLULAR", true) && snap.gatewayIp.isNotBlank()) probeGatewaySig(snap.gatewayIp) else null }
            wanJob.await() to gwJob.await()
        }
        val wanSwitched = profileCoordinator.runLocalProfileMutation {
            repo.reconcileActiveProfileWithHardwareAndWan(gwSig, updatedWan, snap, expectedEpoch = epoch).also {
                if (it) profileCoordinator.handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = callerJob)
            }
        }
        if (wanSwitched) {
            epoch = repo.currentProfileEpoch()
            onInitSlaTargets(snap, true, epoch)
            if (snap.isConnected && !snap.transportType.equals("CELLULAR", true)) {
                val refound = discoverLan(snap) { pct, msg -> _scanProgress.value = pct; _scanStatus.value = msg }
                if (epoch != repo.currentProfileEpoch()) return null
                repo.upsertDevices(refound, markMissingOffline = true, expectedEpoch = epoch)
            }
            val refreshedWifi = scanWifi(snap.wifiBssid)
            if (epoch != repo.currentProfileEpoch()) return null
            repo.updateWifiScan(refreshedWifi, expectedEpoch = epoch)
        }

        val (dnsOk, dnsNote) = verifyDnsIntegrity(snap.dnsServers.firstOrNull())
        repo.updateWanTelemetryTransform(expectedEpoch = epoch) { it.copy(dnsIntegrityOk = dnsOk, dnsIntegrityNote = dnsNote) }
        if (!dnsOk && epoch == repo.currentProfileEpoch()) {
            repo.addAlert(AlertSeverity.HIGH, AlertCategory.DNS_TUNNEL, "Bất thường hệ thống tên miền (DNS)", dnsNote, expectedEpoch = epoch)
        }

        val primaryRouter = repo.findMatchingRouterForCurrentNetwork()
        if (primaryRouter != null) syncMatchedRouterSnapshot(primaryRouter, epoch)

        if (isAutopilot) _autopilotProgress.value = 0.72f
        val (forensicsReport, auditedDevices) = runForensics(
            snap, repo.wanTelemetry.value, repo.wifiScan.value, repo.devices.value, gwSig, repo.vpnRunning.value
        ) { st -> _fullSweepStatus.value = if (isAutopilot) st else "4/5 • $st" }
        if (epoch != repo.currentProfileEpoch()) return null
        if (auditedDevices.isNotEmpty()) repo.upsertDevices(auditedDevices, markMissingOffline = false, expectedEpoch = epoch)
        repo.updateForensicsReport(forensicsReport, expectedEpoch = epoch)
        if (syncLatencyTargets) syncForensicsIntoSlaTargets(forensicsReport, epoch)

        val meshReport = withContext(Dispatchers.Default) {
            MeshNetworkAnalyzer.analyzeMeshTopology(repo.localNetwork.value, repo.wifiScan.value, repo.devices.value, repo.roamingHistory.value)
        }
        if (epoch != repo.currentProfileEpoch()) return null
        repo.updateMeshReport(meshReport, expectedEpoch = epoch)
        return UnifiedSweepResult(snap, epoch, forensicsReport, meshReport, repo.lastDeepAuditReport.value, recomputeCorrelationOffMain(epoch), primaryRouter)
    }

    private fun syncForensicsIntoSlaTargets(f: DeepForensicsReport, epoch: Long) {
        val defaults = setOf("LAN Gateway", "Company/ISP DNS", "Cloudflare WAN", "Google WAN")
        val existingCustom = repo.pingTargets.value.filterNot { it.label in defaults }
        val targets = buildList {
            val gw = f.gatewayLatency.host.trim()
            if (f.gatewayLatency.sent > 0 && gw.isNotBlank()) f.gatewayLatency.let { add(PingTargetStats("LAN Gateway", gw, it.avgMs.toLong(), it.minMs, it.avgMs, it.maxMs, it.jitterMs, it.sent, it.lost)) }
            val dns = f.ispDnsLatency.host.trim()
            if (f.ispDnsLatency.sent > 0 && dns.isNotBlank() && dns !in setOf(gw, "1.1.1.1", "8.8.8.8")) f.ispDnsLatency.let { add(PingTargetStats("Company/ISP DNS", dns, it.avgMs.toLong(), it.minMs, it.avgMs, it.maxMs, it.jitterMs, it.sent, it.lost)) }
            if (f.cloudflareLatency.sent > 0) f.cloudflareLatency.let { add(PingTargetStats("Cloudflare WAN", it.host, it.avgMs.toLong(), it.minMs, it.avgMs, it.maxMs, it.jitterMs, it.sent, it.lost)) }
            if (f.googleLatency.sent > 0) f.googleLatency.let { add(PingTargetStats("Google WAN", it.host, it.avgMs.toLong(), it.minMs, it.avgMs, it.maxMs, it.jitterMs, it.sent, it.lost)) }
            addAll(existingCustom)
        }.distinctBy { it.host.lowercase() }
        if (targets.isNotEmpty() && epoch == repo.currentProfileEpoch()) repo.updatePingTargets(targets, expectedEpoch = epoch)
    }

    fun runStandaloneDeepForensics() {
        if (_forensicsBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]; _forensicsBusy.value = true
            try {
                val snap = withContext(Dispatchers.IO) { networkSnapshotProvider() }
                profileCoordinator.runLocalProfileMutation {
                    if (repo.updateLocalNetwork(snap)) profileCoordinator.handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                }
                val epoch = repo.currentProfileEpoch()
                val (report, audited) = runForensics(snap, repo.wanTelemetry.value, repo.wifiScan.value, repo.devices.value, null, repo.vpnRunning.value) { _fullSweepStatus.value = it }
                if (epoch == repo.currentProfileEpoch()) {
                    if (audited.isNotEmpty()) repo.upsertDevices(audited, markMissingOffline = false, expectedEpoch = epoch)
                    repo.updateForensicsReport(report, expectedEpoch = epoch)
                    recomputeCorrelationOffMain(epoch)
                    postToast("Deep Forensics xong: ${report.bottleneckOrigin.labelVi} • ${report.hiddenFaults.size} lỗi ẩn")
                }
            } finally {
                if (forensicsJob === currentCoroutineContext()[Job]) _forensicsBusy.value = false
            }
        }
        forensicsJob?.cancel(); forensicsJob = newJob; newJob.start()
    }

    fun runStandaloneMeshAudit() {
        if (_meshBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]; _meshBusy.value = true
            try {
                val snap = withContext(Dispatchers.IO) { networkSnapshotProvider() }
                profileCoordinator.runLocalProfileMutation {
                    if (repo.updateLocalNetwork(snap)) profileCoordinator.handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                }
                val epoch = repo.currentProfileEpoch()
                val wifi = scanWifi(snap.wifiBssid)
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateWifiScan(wifi, expectedEpoch = epoch)
                val mesh = withContext(Dispatchers.Default) { MeshNetworkAnalyzer.analyzeMeshTopology(snap, wifi, repo.devices.value, repo.roamingHistory.value) }
                if (epoch != repo.currentProfileEpoch()) return@launch
                repo.updateMeshReport(mesh, expectedEpoch = epoch)
                postToast(if (mesh.isMeshDetected) "Mesh '${mesh.ssid}': ${mesh.nodeCount} Node (${mesh.meshHealthScore}/100)" else "Wi-Fi '${mesh.ssid.ifBlank { "N/A" }}': ${mesh.nodeCount} AP")
            } finally {
                if (meshJob === currentCoroutineContext()[Job]) _meshBusy.value = false
            }
        }
        meshJob?.cancel(); meshJob = newJob; newJob.start()
    }

    suspend fun runHostServiceDiagnosticInternal(ip: String, dev: NetworkDevice?): Triple<List<PortFinding>, List<ExploitFinding>, String> = withContext(Dispatchers.IO) {
        val basePorts = (PortVulnerabilityScanner.ScanProfile.ENTERPRISE_TOP.ports + dev?.openPorts?.map { it.port }.orEmpty()).distinct()
        val openPorts = hostPortScanner(ip, basePorts); val openSet = openPorts.map { it.port }.toSet()
        val displayName = dev?.displayName ?: ip; val findings = mutableListOf<ExploitFinding>()
        val httpPort = listOf(80, 8080, 8000, 5000).firstOrNull { it in openSet }
        val httpId = httpPort?.let { DeviceFingerprintEngine.probeHttpIdentity(ip, it) }
        val tvId = DeviceFingerprintEngine.probeSmartTvIdentity(ip, openSet + setOf(8001, 8008, 8060, 7000))
        val gwSig = if (dev?.isGateway == true || ip == repo.localNetwork.value.gatewayIp) gatewayHostAuditor(ip) else null
        if (httpId?.usesCleartextBasicAuth == true) {
            findings += ExploitFinding("diag-http-basic-$ip-$httpPort", ip, displayName, httpPort ?: 80, "HTTP", "Trang quản trị HTTP:${httpPort ?: 80} dùng Basic Auth", RiskLevel.HIGH, 7.4, "Defensive Config Posture", "Basic realm='${httpId.authRealm}'", "Chuyển sang HTTPS.")
        }
        if (gwSig?.tr069Exposed == true) {
            findings += ExploitFinding("diag-tr069-$ip", ip, displayName, 7547, "TCP", "Gateway mở TR-069 (7547)", RiskLevel.MEDIUM, 5.8, "Gateway Exposure Posture", "TCP 7547 mở trên $ip", "Chặn port 7547 trên firewall WAN.")
        }
        openPorts.filter { it.risk.weight >= RiskLevel.MEDIUM.weight }.forEach { pf ->
            val cvss = when (pf.risk) { RiskLevel.CRITICAL -> 9.0; RiskLevel.HIGH -> 7.5; RiskLevel.MEDIUM -> 5.3; else -> 3.1 }
            findings += ExploitFinding("diag-port-$ip-${pf.port}", ip, displayName, pf.port, pf.protocol, "Cổng ${pf.port}/${pf.service} đang mở", pf.risk, cvss, "Service Port Posture", pf.banner.ifBlank { "TCP/${pf.port} mở" }, pf.note)
        }
        val summary = "Chẩn đoán $ip ($displayName): ${openPorts.size} cổng mở" + (tvId?.let { " | TV=${it.friendlyName}" } ?: "") + (if (findings.isEmpty()) " | Sạch" else " | ${findings.size} lưu ý")
        Triple(openPorts, findings, summary)
    }

    /**
     * Important #9: Wires SNMP router ARP/route harvest and Upstream GPON ONT probe into [DeepSystemAuditReport].
     */
    suspend fun runDefensivePostureAuditInternal(
        localNet: LocalNetworkSnapshot,
        devices: List<NetworkDevice>,
        onStatus: (String) -> Unit
    ): DeepSystemAuditReport = withContext(Dispatchers.IO) {
        val t0 = System.currentTimeMillis(); val isCellular = localNet.transportType.equals("CELLULAR", ignoreCase = true)
        val gwIp = if (!isCellular) localNet.gatewayIp.trim() else ""
        val natPath = repo.lastForensicsReport.value?.natPathSummary.orEmpty()
        onStatus("Tầng 1/3 • Kiểm tra Kernel/OS, UPnP NAT, SNMP ARP & Modem Upstream...")
        val (kernelReport, upnpReport, gwSig) = coroutineScope {
            Triple(async { kernelProbe() }.await(), async { if (gwIp.isNotBlank()) upnpAuditor(gwIp) else null }.await(), async { if (gwIp.isNotBlank()) gatewayHostAuditor(gwIp) else null }.await())
        }
        val (snmpHarvest, upstreamModems) = coroutineScope {
            val sJob = async { if (gwIp.isNotBlank()) snmpHarvester(gwIp) else ActiveServiceExploitAuditor.SnmpHarvestResult("") }
            val uJob = async { if (!isCellular) upstreamModemProber(localNet, natPath) else emptyList() }
            sJob.await() to uJob.await()
        }
        val findings = mutableListOf<ExploitFinding>()
        if (upnpReport != null) findings += UpnpIgdAuditor.evaluateRiskyPortMappings(upnpReport)
        findings += snmpHarvest.findings
        if (kernelReport.systemHttpProxy.isNotBlank()) {
            findings += ExploitFinding("kernel-sys-proxy", localNet.localIp.ifBlank { "127.0.0.1" }, "Android OS", kernelReport.systemHttpProxy.substringAfter(":", "0").toIntOrNull() ?: 0, "HTTP-PROXY", "Phát hiện System HTTP Proxy: ${kernelReport.systemHttpProxy}", RiskLevel.HIGH, 7.4, "OS Network Posture", "httpProxy=${kernelReport.systemHttpProxy}", "Tắt Proxy lạ trong Wi-Fi.")
        }
        gwSig?.let { s ->
            if (23 in s.openMgmtPorts) findings += ExploitFinding("gw-telnet-$gwIp", gwIp, s.friendlyRouterLabel.ifBlank { gwIp }, 23, "TCP", "Gateway $gwIp mở Telnet (23)", RiskLevel.CRITICAL, 8.8, "Gateway Exposure Posture", "TCP 23 open", "Tắt Telnet.")
            if (s.httpCleartextBasicAuth) findings += ExploitFinding("gw-http-basic-$gwIp", gwIp, s.friendlyRouterLabel.ifBlank { gwIp }, 80, "HTTP", "Gateway $gwIp dùng HTTP Basic Auth", RiskLevel.HIGH, 7.4, "Gateway Exposure Posture", "HTTP Basic Auth", "Chuyển HTTPS.")
        }
        upstreamModems.forEach { um ->
            if (23 in um.signature.openMgmtPorts) findings += ExploitFinding("upstream-telnet-${um.ip}", um.ip, "Modem ONT (${um.ip})", 23, "TCP", "Modem ẩn (${um.ip}) mở Telnet 23!", RiskLevel.CRITICAL, 8.8, "Upstream Modem Exposure", "Hop ${um.hopNumber}", "Tắt Telnet.")
            if (um.signature.tr069Exposed) findings += ExploitFinding("upstream-tr069-${um.ip}", um.ip, "Modem ONT (${um.ip})", 7547, "TCP", "Modem ẩn (${um.ip}) mở TR-069 (7547)", RiskLevel.MEDIUM, 5.8, "ISP Remote Management", "TCP 7547 open", "Cách ly WAN.")
        }
        var auditedCount = 0
        if (!isCellular) {
            val targets = devices.filter { it.isOnline && it.ip != localNet.localIp && NetworkContextManager.isValidIpv4(it.ip) }
                .sortedByDescending { (if (it.isGateway) 1000 else 0) + it.riskLevel.weight * 100 + if (!it.isTrusted) 50 else 0 }.take(12).toMutableList()
            if (gwIp.isNotBlank() && targets.none { it.ip == gwIp }) targets.add(0, NetworkDevice(ip = gwIp, hostname = "Gateway", isGateway = true, isOnline = true))
            auditedCount = targets.size
            if (targets.isNotEmpty()) {
                onStatus("Tầng 2/3 • Kiểm tra ${targets.size} thiết bị LAN...")
                val sem = Semaphore(6)
                findings += coroutineScope { targets.map { dev -> async { sem.withPermit { runHostServiceDiagnosticInternal(dev.ip, dev).second } } }.awaitAll().flatten() }
            }
        }
        onStatus("Tầng 3/3 • Tổng hợp báo cáo phòng thủ...")
        val deduped = findings.distinctBy { "${it.targetIp}:${it.port}:${it.category}:${it.title}" }.sortedWith(compareByDescending<ExploitFinding> { it.severity.weight }.thenByDescending { it.cvssScore })
        val dur = System.currentTimeMillis() - t0
        val summary = "Kiểm toán $auditedCount máy (${dur}ms): ${deduped.count { it.severity == RiskLevel.CRITICAL }} Nghiêm trọng, ${deduped.size} tổng phát hiện" +
            (if (snmpHarvest.arpMacs.isNotEmpty()) " • ${snmpHarvest.arpMacs.size} MAC SNMP" else "") +
            (if (upstreamModems.isNotEmpty()) " • ${upstreamModems.size} Modem ONT" else "")
        DeepSystemAuditReport(
            auditedAtMs = System.currentTimeMillis(), targetsAuditedCount = auditedCount, exploitFindings = deduped,
            upnpIgdReport = upnpReport, snmpHarvestedMacs = snmpHarvest.arpMacs,
            snmpRouterSystemInfo = listOf(snmpHarvest.sysName, snmpHarvest.sysDescr).filter { it.isNotBlank() }.joinToString(" — "),
            snmpRoutes = snmpHarvest.routes, upstreamModems = upstreamModems, kernelReport = kernelReport, auditDurationMs = dur, summaryLine = summary
        )
    }

    fun runFullSystemDeepAudit() {
        if (_deepAuditBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            val myJob = currentCoroutineContext()[Job]; _deepAuditBusy.value = true
            _deepAuditStatus.value = "Khởi chạy Kiểm Toán Tư Thế Phòng Thủ (Kernel • UPnP • SNMP • ONT)..."
            try {
                val snap = withContext(Dispatchers.IO) { networkSnapshotProvider() }
                profileCoordinator.runLocalProfileMutation {
                    if (repo.updateLocalNetwork(snap)) profileCoordinator.handleProfileTransition(snap, cancelLanScan = true, cancelFullSweep = false, callerJob = myJob)
                }
                val epoch = repo.currentProfileEpoch()
                val report = runDefensivePostureAuditInternal(snap, repo.devices.value) { _deepAuditStatus.value = it }
                if (epoch == repo.currentProfileEpoch()) {
                    report.exploitFindings.filter { it.severity == RiskLevel.CRITICAL }.take(6).forEach { f ->
                        repo.addAlert(AlertSeverity.CRITICAL, AlertCategory.VULNERABILITY, f.title, "${f.targetIp}:${f.port} — ${f.wireProof}", sourceIp = f.targetIp, expectedEpoch = epoch)
                    }
                    repo.updateDeepAuditReport(report, expectedEpoch = epoch)
                    recomputeCorrelationOffMain(epoch)
                    _deepAuditStatus.value = report.summaryLine; postToast(report.summaryLine)
                }
            } finally {
                if (deepAuditJob === currentCoroutineContext()[Job]) _deepAuditBusy.value = false
            }
        }
        deepAuditJob?.cancel(); deepAuditJob = newJob; newJob.start()
    }

    fun auditSingleHostDeep(ip: String) {
        if (_hostAuditBusy.value || !NetworkContextManager.isValidIpv4(ip)) return
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _hostAuditBusy.value = true
            try {
                val (ports, findings, _) = runHostServiceDiagnosticInternal(ip, repo.devices.value.firstOrNull { it.ip == ip })
                if (epoch == repo.currentProfileEpoch()) {
                    putHostAuditFindings(ip, findings)
                    if (ports.isNotEmpty() || findings.isNotEmpty()) {
                        val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(ports)
                        repo.updateSingleDevice(ip, expectedEpoch = epoch) { d ->
                            val mergedPorts = (d.openPorts + ports).distinctBy { it.port }.sortedBy { it.port }
                            val worst = listOfNotNull(d.riskLevel, risk, findings.maxByOrNull { it.severity.weight }?.severity).maxByOrNull { it.weight } ?: d.riskLevel
                            d.copy(openPorts = mergedPorts, riskLevel = worst, riskReasons = (d.riskReasons + reasons).distinct(), detectedFaults = (d.detectedFaults + findings.map { it.title }).distinct())
                        }
                        postToast("Chẩn đoán $ip: ${ports.size} cổng mở, ${findings.size} lưu ý phòng thủ!")
                    } else postToast("Chẩn đoán $ip: sạch cổng dịch vụ rủi ro!")
                }
            } finally {
                if (hostAuditJob === currentCoroutineContext()[Job]) _hostAuditBusy.value = false
            }
        }
        hostAuditJob?.cancel(); hostAuditJob = newJob; newJob.start()
    }

    suspend fun toggleShieldPack(packId: ShieldPackId, enabled: Boolean? = null) {
        val epoch = repo.currentProfileEpoch()
        val next = enabled ?: (packId !in repo.activeShieldPacks.value)
        repo.setShieldPackEnabled(packId, next, expectedEpoch = epoch)
        shieldPackManager.rebuildIndexAsync(repo.rules.value, repo.activeShieldPacks.value)
        onNotifyVpnRulesChanged()
        postToast("${if (next) "Đã bật" else "Đã tắt"} Shield Pack: ${packId.labelVi}")
    }
}
