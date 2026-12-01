package com.lanwan.sentinel.data

import android.content.Context
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.soc.ThreatCorrelationEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

/**
 * Non-sensitive persistent app state stored in JSON.
 * ALL sensitive secrets (AI API key, Router passwords, SSH/SNMP/ONVIF credentials)
 * are stored exclusively in CredentialVault (Android Keystore AES-256-GCM inside noBackupFilesDir).
 */
@Serializable
private data class PersistedState(
    val devices: List<NetworkDevice> = emptyList(),
    val rules: List<FirewallRule> = emptyList(),
    val alerts: List<SecurityAlert> = emptyList(),
    val sites: List<CompanySiteProfile> = emptyList(),
    val activeSiteId: String = "",
    val configBackups: List<ConfigBackupRecord> = emptyList(),
    val aiHistory: List<AiMessage> = emptyList(),
    val roamingHistory: List<RoamingEvent> = emptyList(),
    val knownGatewayMac: String = "",
    val dlpThresholdMb: Int = 25,
    val darkTheme: Boolean = false,
    val flagSecureEnabled: Boolean = true,
    val biometricLockEnabled: Boolean = false,
    val aiAutoObserver: AiAutoObserverConfig = AiAutoObserverConfig(),
    val aiAdvancedSettings: AiAdvancedSettings = AiAdvancedSettings(),
    val aiExecutiveVerdict: AiExecutiveVerdict? = null,
    val lastFinalUserReport: AiFinalUserReport? = null,
    val routerExecLogs: List<RouterExecutionLog> = emptyList(),
    val customBookmarks: List<String> = emptyList(),
    val currentNetworkKey: String = "",
    val currentNetworkLabel: String = "",
    val networkContexts: Map<String, NetworkWorkspaceSnapshot> = emptyMap()
)

class SentinelRepository(private val context: Context) {

    val vault = CredentialVault(context)

    private val json = Json {
        prettyPrint = false
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val stateFile: File
        get() = File(context.filesDir, "sentinel_state_v2.json")

    private val packetIdSeq = AtomicLong(1L)

    private val _devices = MutableStateFlow<List<NetworkDevice>>(emptyList())
    val devices: StateFlow<List<NetworkDevice>> = _devices.asStateFlow()

    private val _packets = MutableStateFlow<List<PacketRecord>>(emptyList())
    val packets: StateFlow<List<PacketRecord>> = _packets.asStateFlow()

    private val _rules = MutableStateFlow<List<FirewallRule>>(defaultRules())
    val rules: StateFlow<List<FirewallRule>> = _rules.asStateFlow()

    private val _alerts = MutableStateFlow<List<SecurityAlert>>(emptyList())
    val alerts: StateFlow<List<SecurityAlert>> = _alerts.asStateFlow()

    private val _dlpStats = MutableStateFlow<List<DlpDestinationStat>>(emptyList())
    val dlpStats: StateFlow<List<DlpDestinationStat>> = _dlpStats.asStateFlow()

    private val _credentials = MutableStateFlow<Map<String, DeviceCredentials>>(emptyMap())
    val credentials: StateFlow<Map<String, DeviceCredentials>> = _credentials.asStateFlow()

    private val _routers = MutableStateFlow<List<RouterProfile>>(emptyList())
    val routers: StateFlow<List<RouterProfile>> = _routers.asStateFlow()

    private val _aiConfig = MutableStateFlow(AiProviderConfig())
    val aiConfig: StateFlow<AiProviderConfig> = _aiConfig.asStateFlow()

    private val _aiMessages = MutableStateFlow<List<AiMessage>>(emptyList())
    val aiMessages: StateFlow<List<AiMessage>> = _aiMessages.asStateFlow()

    private val _wifiScan = MutableStateFlow(WifiScanSnapshot())
    val wifiScan: StateFlow<WifiScanSnapshot> = _wifiScan.asStateFlow()

    private val _sites = MutableStateFlow<List<CompanySiteProfile>>(emptyList())
    val sites: StateFlow<List<CompanySiteProfile>> = _sites.asStateFlow()

    private val _activeSiteId = MutableStateFlow("")
    val activeSiteId: StateFlow<String> = _activeSiteId.asStateFlow()

    private val _configBackups = MutableStateFlow<List<ConfigBackupRecord>>(emptyList())
    val configBackups: StateFlow<List<ConfigBackupRecord>> = _configBackups.asStateFlow()

    private val _vpsConfig = MutableStateFlow(VpsSyncConfig())
    val vpsConfig: StateFlow<VpsSyncConfig> = _vpsConfig.asStateFlow()

    private val _roamingHistory = MutableStateFlow<List<RoamingEvent>>(emptyList())
    val roamingHistory: StateFlow<List<RoamingEvent>> = _roamingHistory.asStateFlow()

    private val _correlationReport = MutableStateFlow(CorrelationReport())
    val correlationReport: StateFlow<CorrelationReport> = _correlationReport.asStateFlow()

    private val _watchdogRunning = MutableStateFlow(false)
    val watchdogRunning: StateFlow<Boolean> = _watchdogRunning.asStateFlow()

    private val _aiAutoObserver = MutableStateFlow(AiAutoObserverConfig())
    val aiAutoObserver: StateFlow<AiAutoObserverConfig> = _aiAutoObserver.asStateFlow()

    private val _aiAdvancedSettings = MutableStateFlow(AiAdvancedSettings())
    val aiAdvancedSettings: StateFlow<AiAdvancedSettings> = _aiAdvancedSettings.asStateFlow()

    private val _customBookmarks = MutableStateFlow<List<String>>(emptyList())
    val customBookmarks: StateFlow<List<String>> = _customBookmarks.asStateFlow()

    private val _aiExecutiveVerdict = MutableStateFlow<AiExecutiveVerdict?>(null)
    val aiExecutiveVerdict: StateFlow<AiExecutiveVerdict?> = _aiExecutiveVerdict.asStateFlow()

    private val _lastFinalUserReport = MutableStateFlow<AiFinalUserReport?>(null)
    val lastFinalUserReport: StateFlow<AiFinalUserReport?> = _lastFinalUserReport.asStateFlow()

    private val _sensorCoverage = MutableStateFlow<List<SensorCoverageItem>>(emptyList())
    val sensorCoverage: StateFlow<List<SensorCoverageItem>> = _sensorCoverage.asStateFlow()

    private val _routerExecLogs = MutableStateFlow<List<RouterExecutionLog>>(emptyList())
    val routerExecLogs: StateFlow<List<RouterExecutionLog>> = _routerExecLogs.asStateFlow()

    private val _currentNetworkKey = MutableStateFlow("")
    val currentNetworkKey: StateFlow<String> = _currentNetworkKey.asStateFlow()

    private val _currentNetworkLabel = MutableStateFlow("Chưa kết nối mạng")
    val currentNetworkLabel: StateFlow<String> = _currentNetworkLabel.asStateFlow()

    private val _lastNetworkSwitch = MutableStateFlow<NetworkSwitchNotice?>(null)
    val lastNetworkSwitch: StateFlow<NetworkSwitchNotice?> = _lastNetworkSwitch.asStateFlow()

    private val networkContexts = LinkedHashMap<String, NetworkWorkspaceSnapshot>()

    @Volatile
    private var lastObservedBssid: String = ""

    @Volatile
    private var lastObservedSsid: String = ""

    @Volatile
    private var lastFusedFromRouterCount: Int = 0

    @Volatile
    private var hasRouterSnapshot: Boolean = false

    @Volatile
    private var lastMikroTikRestSnapshot: MikroTikRestSnapshot? = null

    private val _localNetwork = MutableStateFlow(LocalNetworkSnapshot())
    val localNetwork: StateFlow<LocalNetworkSnapshot> = _localNetwork.asStateFlow()

    private val _wanTelemetry = MutableStateFlow(WanTelemetry())
    val wanTelemetry: StateFlow<WanTelemetry> = _wanTelemetry.asStateFlow()

    private val _pingTargets = MutableStateFlow<List<PingTargetStats>>(emptyList())
    val pingTargets: StateFlow<List<PingTargetStats>> = _pingTargets.asStateFlow()

    private val _trafficHistory = MutableStateFlow<List<TrafficSample>>(emptyList())
    val trafficHistory: StateFlow<List<TrafficSample>> = _trafficHistory.asStateFlow()

    private val _vpnRunning = MutableStateFlow(false)
    val vpnRunning: StateFlow<Boolean> = _vpnRunning.asStateFlow()

    private val _vpnMode = MutableStateFlow(VpnInspectionMode.FULL_DPI)
    val vpnMode: StateFlow<VpnInspectionMode> = _vpnMode.asStateFlow()

    private val _pcapRecording = MutableStateFlow(false)
    val pcapRecording: StateFlow<Boolean> = _pcapRecording.asStateFlow()

    private val _lastPcapPath = MutableStateFlow<String?>(null)
    val lastPcapPath: StateFlow<String?> = _lastPcapPath.asStateFlow()

    private val _collectorRunning = MutableStateFlow(false)
    val collectorRunning: StateFlow<Boolean> = _collectorRunning.asStateFlow()

    private val _collectorStats = MutableStateFlow("Syslog UDP:5140 • NetFlow UDP:2055")
    val collectorStats: StateFlow<String> = _collectorStats.asStateFlow()

    private val _dlpThresholdMb = MutableStateFlow(25)
    val dlpThresholdMb: StateFlow<Int> = _dlpThresholdMb.asStateFlow()

    private val _darkTheme = MutableStateFlow(false)
    val darkTheme: StateFlow<Boolean> = _darkTheme.asStateFlow()

    private val _flagSecureEnabled = MutableStateFlow(true)
    val flagSecureEnabled: StateFlow<Boolean> = _flagSecureEnabled.asStateFlow()

    private val _biometricLockEnabled = MutableStateFlow(false)
    val biometricLockEnabled: StateFlow<Boolean> = _biometricLockEnabled.asStateFlow()

    private val _totalPacketsInspected = MutableStateFlow(0L)
    val totalPacketsInspected: StateFlow<Long> = _totalPacketsInspected.asStateFlow()

    private val _totalPacketsBlocked = MutableStateFlow(0L)
    val totalPacketsBlocked: StateFlow<Long> = _totalPacketsBlocked.asStateFlow()

    private val _totalBytesOut = MutableStateFlow(0L)
    val totalBytesOut: StateFlow<Long> = _totalBytesOut.asStateFlow()

    private val _totalBytesIn = MutableStateFlow(0L)
    val totalBytesIn: StateFlow<Long> = _totalBytesIn.asStateFlow()

    @Volatile
    var knownGatewayMac: String = ""
        private set

    init {
        loadPersistedState()
        refreshSensorCoverage()
    }

    private fun defaultRules(): List<FirewallRule> = listOf(
        FirewallRule(
            id = "rule-telnet-23",
            type = RuleType.BLOCK_PORT,
            value = "23",
            enabled = true,
            description = "Chặn Telnet không mã hóa (Port 23)"
        ),
        FirewallRule(
            id = "rule-irc-c2",
            type = RuleType.BLOCK_PORT,
            value = "6667",
            enabled = true,
            description = "Chặn IRC Botnet/C2 mặc định (Port 6667)"
        ),
        FirewallRule(
            id = "rule-smb-wan",
            type = RuleType.BLOCK_PORT,
            value = "445",
            enabled = false,
            description = "Chặn SMBv1-3 ra ngoài (bật để chặn mã độc lan truyền)"
        ),
        FirewallRule(
            id = "rule-tor-port",
            type = RuleType.BLOCK_PORT,
            value = "9050",
            enabled = true,
            description = "Chặn kết nối Tor SOCKS trái phép (Port 9050)"
        ),
        FirewallRule(
            id = "rule-telemetry-exfil",
            type = RuleType.BLOCK_DOMAIN,
            value = "*.pastebin.com",
            enabled = false,
            description = "Chặn đẩy dữ liệu ra Pastebin (DLP mẫu)"
        )
    )

    @Synchronized
    private fun loadPersistedState() {
        // Load encrypted credentials from Android Keystore AES-256-GCM vault
        _aiConfig.value = vault.loadAiProvider()
        _routers.value = vault.loadRouters()
        _credentials.value = vault.loadDeviceCredentials()
        _vpsConfig.value = vault.loadVpsConfig()

        try {
            if (!stateFile.exists()) return
            val text = stateFile.readText()
            if (text.isBlank()) return
            val state = json.decodeFromString<PersistedState>(text)
            _devices.value = state.devices.map { it.copy(isOnline = false) }
            if (state.rules.isNotEmpty()) _rules.value = state.rules
            _alerts.value = state.alerts.take(500)
            _sites.value = state.sites
            _activeSiteId.value = state.activeSiteId
            _configBackups.value = state.configBackups.take(80)
            _aiMessages.value = state.aiHistory.takeLast(40)
            _roamingHistory.value = state.roamingHistory.take(60)
            knownGatewayMac = state.knownGatewayMac
            _dlpThresholdMb.value = state.dlpThresholdMb.coerceIn(1, 2048)
            _darkTheme.value = state.darkTheme
            _flagSecureEnabled.value = state.flagSecureEnabled
            _biometricLockEnabled.value = state.biometricLockEnabled
            _aiAutoObserver.value = state.aiAutoObserver
            _aiAdvancedSettings.value = state.aiAdvancedSettings
            _aiExecutiveVerdict.value = state.aiExecutiveVerdict
            _lastFinalUserReport.value = state.lastFinalUserReport
            _routerExecLogs.value = state.routerExecLogs.take(50)
            _customBookmarks.value = state.customBookmarks.take(30)
            _currentNetworkKey.value = state.currentNetworkKey
            _currentNetworkLabel.value = state.currentNetworkLabel.ifBlank { "Chưa kết nối mạng" }
            networkContexts.clear()
            networkContexts.putAll(state.networkContexts)
        } catch (_: Exception) {
        }
    }

    @Synchronized
    fun savePersistedState() {
        try {
            val trimmedContexts = networkContexts.entries
                .sortedByDescending { it.value.savedAtMs }
                .take(MAX_NETWORK_CONTEXTS)
                .associate { it.key to it.value }
            val state = PersistedState(
                devices = _devices.value.take(512),
                rules = _rules.value.take(256),
                alerts = _alerts.value.take(300),
                sites = _sites.value.take(64),
                activeSiteId = _activeSiteId.value,
                configBackups = _configBackups.value.take(80),
                aiHistory = _aiMessages.value.takeLast(40),
                roamingHistory = _roamingHistory.value.take(60),
                knownGatewayMac = knownGatewayMac,
                dlpThresholdMb = _dlpThresholdMb.value,
                darkTheme = _darkTheme.value,
                flagSecureEnabled = _flagSecureEnabled.value,
                biometricLockEnabled = _biometricLockEnabled.value,
                aiAutoObserver = _aiAutoObserver.value,
                aiAdvancedSettings = _aiAdvancedSettings.value,
                aiExecutiveVerdict = _aiExecutiveVerdict.value,
                lastFinalUserReport = _lastFinalUserReport.value,
                routerExecLogs = _routerExecLogs.value.take(50),
                customBookmarks = _customBookmarks.value.take(30),
                currentNetworkKey = _currentNetworkKey.value,
                currentNetworkLabel = _currentNetworkLabel.value,
                networkContexts = trimmedContexts
            )
            val tmp = File(context.filesDir, "sentinel_state_v2.tmp")
            tmp.writeText(json.encodeToString(state))
            if (!tmp.renameTo(stateFile)) {
                stateFile.delete()
                if (!tmp.renameTo(stateFile)) {
                    tmp.copyTo(stateFile, overwrite = true)
                    tmp.delete()
                }
            }
        } catch (_: Exception) {
        }
    }

    fun nextPacketId(): Long = packetIdSeq.getAndIncrement()

    fun toggleDarkTheme() {
        _darkTheme.update { !it }
        savePersistedState()
    }

    fun setFlagSecure(enabled: Boolean) {
        _flagSecureEnabled.value = enabled
        savePersistedState()
    }

    fun setBiometricLock(enabled: Boolean) {
        _biometricLockEnabled.value = enabled
        savePersistedState()
    }

    // --- AI Provider & History ---
    fun updateAiConfig(config: AiProviderConfig) {
        _aiConfig.value = config
        vault.saveAiProvider(config)
    }

    fun appendAiMessage(
        role: String,
        content: String,
        modeLabel: String = "",
        modelUsed: String = "",
        suggestedRules: List<AiSuggestedRule> = emptyList(),
        suggestedRouterActions: List<AiRouterAction> = emptyList()
    ) {
        val msg = AiMessage(
            id = "ai-${UUID.randomUUID().toString().take(8)}",
            role = role,
            modeLabel = modeLabel,
            modelUsed = modelUsed,
            content = content,
            suggestedRules = suggestedRules,
            suggestedRouterActions = suggestedRouterActions
        )
        _aiMessages.update { (it + msg).takeLast(40) }
        savePersistedState()
    }

    fun addRouterExecutionLog(
        routerName: String,
        commandSummary: String,
        success: Boolean,
        output: String,
        rollbackHint: String = ""
    ) {
        val entry = RouterExecutionLog(
            id = "exec-${UUID.randomUUID().toString().take(8)}",
            routerName = routerName,
            commandSummary = commandSummary,
            success = success,
            output = output.take(400),
            rollbackHint = rollbackHint
        )
        _routerExecLogs.update { (listOf(entry) + it).take(50) }
        savePersistedState()
    }

    fun updateMikroTikRestSnapshot(snap: MikroTikRestSnapshot?) {
        lastMikroTikRestSnapshot = snap
        if (snap != null && snap.error == null) hasRouterSnapshot = true
        recomputeCorrelation()
    }

    fun updateVpsConfig(config: VpsSyncConfig) {
        _vpsConfig.value = config
        vault.saveVpsConfig(config)
    }

    fun setWatchdogRunning(running: Boolean) {
        _watchdogRunning.value = running
    }

    fun updateAiAutoObserver(config: AiAutoObserverConfig) {
        _aiAutoObserver.value = config
        savePersistedState()
    }

    fun updateAiAdvancedSettings(settings: AiAdvancedSettings) {
        _aiAdvancedSettings.value = settings
        savePersistedState()
    }

    fun addCustomBookmark(url: String) {
        val clean = url.trim()
        if (clean.isBlank()) return
        _customBookmarks.update { (listOf(clean) + it.filterNot { x -> x.equals(clean, ignoreCase = true) }).take(30) }
        savePersistedState()
    }

    fun removeCustomBookmark(url: String) {
        _customBookmarks.update { it.filterNot { x -> x.equals(url, ignoreCase = true) } }
        savePersistedState()
    }

    fun updateAiExecutiveVerdict(verdict: AiExecutiveVerdict?) {
        _aiExecutiveVerdict.value = verdict
        savePersistedState()
    }

    fun updateFinalUserReport(report: AiFinalUserReport?) {
        _lastFinalUserReport.value = report
        savePersistedState()
    }

    fun markRouterDataAvailable(available: Boolean = true) {
        hasRouterSnapshot = available
        refreshSensorCoverage()
    }

    fun refreshSensorCoverage() {
        _sensorCoverage.value = AiAutoSentinelEngine.computeSensorCoverage(
            localNet = _localNetwork.value,
            devices = _devices.value,
            wifiScan = _wifiScan.value,
            vpnRunning = _vpnRunning.value,
            collectorRunning = _collectorRunning.value,
            wan = _wanTelemetry.value,
            hasRouterData = hasRouterSnapshot || lastFusedFromRouterCount > 0
        )
    }

    fun fuseRouterLeases(leases: List<DhcpLeaseEntry>): Int {
        if (leases.isEmpty()) return 0
        val (merged, count) = ThreatCorrelationEngine.fuseRouterLeasesIntoDevices(
            existingDevices = _devices.value,
            leases = leases,
            gatewayIp = _localNetwork.value.gatewayIp
        )
        lastFusedFromRouterCount = count
        hasRouterSnapshot = true
        if (count > 0) {
            upsertDevices(merged, markMissingOffline = false)
        }
        recomputeCorrelation()
        return count
    }

    fun recomputeCorrelation(): CorrelationReport {
        val report = ThreatCorrelationEngine.correlate(
            localNet = _localNetwork.value,
            wan = _wanTelemetry.value,
            wifiScan = _wifiScan.value,
            devices = _devices.value,
            alerts = _alerts.value,
            packets = _packets.value,
            dlpStats = _dlpStats.value,
            pingTargets = _pingTargets.value,
            activeSite = activeSite(),
            fusedFromRouterCount = lastFusedFromRouterCount,
            mikrotikRest = lastMikroTikRestSnapshot
        )
        _correlationReport.value = report
        refreshSensorCoverage()
        return report
    }

    fun clearAiMessages() {
        _aiMessages.value = emptyList()
        savePersistedState()
    }

    // --- Encrypted Router Profiles (with MAC deduplication) ---
    fun saveRouterProfile(profile: RouterProfile) {
        val normMac = if (profile.mac.isNotBlank()) OuiDatabase.normalizeMac(profile.mac) else ""
        val cleaned = profile.copy(
            id = profile.id.ifBlank { "rtr-${UUID.randomUUID().toString().take(8)}" },
            mac = normMac
        )
        _routers.update { list ->
            val filtered = list.filterNot { existing ->
                existing.id == cleaned.id ||
                    (normMac.isNotBlank() && existing.mac.equals(normMac, ignoreCase = true))
            }
            listOf(cleaned) + filtered
        }
        vault.saveRouters(_routers.value)
    }

    fun deleteRouterProfile(id: String) {
        _routers.update { it.filterNot { r -> r.id == id } }
        vault.saveRouters(_routers.value)
    }

    fun wipeAllVaultCredentials() {
        vault.wipeAllSecrets()
        _aiConfig.value = AiProviderConfig()
        _routers.value = emptyList()
        _credentials.value = emptyMap()
        _vpsConfig.value = VpsSyncConfig()
    }

    // --- Wi-Fi Spectrum ---
    fun updateWifiScan(scan: WifiScanSnapshot) {
        _wifiScan.value = scan
        recomputeCorrelation()
    }

    // --- Multi-Company Site Profiles ---
    fun saveCompanySite(site: CompanySiteProfile) {
        val cleaned = site.copy(id = site.id.ifBlank { "site-${UUID.randomUUID().toString().take(8)}" })
        _sites.update { list ->
            listOf(cleaned) + list.filterNot { it.id == cleaned.id }
        }
        _activeSiteId.value = cleaned.id
        savePersistedState()
    }

    fun selectCompanySite(siteId: String) {
        _activeSiteId.value = siteId
        savePersistedState()
    }

    fun deleteCompanySite(siteId: String) {
        _sites.update { it.filterNot { s -> s.id == siteId } }
        if (_activeSiteId.value == siteId) _activeSiteId.value = ""
        savePersistedState()
    }

    fun activeSite(): CompanySiteProfile? = _sites.value.firstOrNull { it.id == _activeSiteId.value }

    private fun autoMatchCompanySite(snapshot: LocalNetworkSnapshot) {
        if (!snapshot.isConnected || _sites.value.isEmpty()) {
            if (_activeSiteId.value.isNotEmpty() && !snapshot.isConnected) return
            return
        }
        val matched = _sites.value.firstOrNull { s ->
            (s.expectedBssid.isNotBlank() && s.expectedBssid.equals(snapshot.wifiBssid, ignoreCase = true)) ||
                (s.expectedSsid.isNotBlank() && s.expectedSsid.equals(snapshot.wifiSsid, ignoreCase = true)) ||
                (s.expectedGatewayIp.isNotBlank() && s.expectedGatewayIp == snapshot.gatewayIp &&
                    (s.expectedSubnetCidr.isBlank() || s.expectedSubnetCidr == snapshot.subnetCidr))
        }
        val nextId = matched?.id.orEmpty()
        if (nextId != _activeSiteId.value) {
            _activeSiteId.value = nextId
            savePersistedState()
        }
    }

    fun dismissNetworkSwitchNotice() {
        _lastNetworkSwitch.value = null
    }

    fun findMatchingRouterForCurrentNetwork(): RouterProfile? =
        NetworkContextManager.matchRouterForNetwork(_routers.value, _localNetwork.value)

    /**
     * Manually clears ALL operational data belonging ONLY to the current network
     * (keeps AI Key, Router Vault, Company Sites, Firewall Rules, and App Settings intact).
     * Useful when two distinct locations share identical SSID and 192.168.1.0/24 subnet.
     */
    @Synchronized
    fun resetCurrentNetworkData() {
        val curKey = _currentNetworkKey.value
        if (curKey.isNotBlank()) {
            networkContexts.remove(curKey)
        }
        _devices.value = emptyList()
        _alerts.value = emptyList()
        _roamingHistory.value = emptyList()
        _wifiScan.value = WifiScanSnapshot()
        _wanTelemetry.value = WanTelemetry()
        _packets.value = emptyList()
        _dlpStats.value = emptyList()
        _trafficHistory.value = emptyList()
        _aiExecutiveVerdict.value = null
        _lastFinalUserReport.value = null
        knownGatewayMac = ""
        lastObservedBssid = ""
        lastObservedSsid = ""
        lastMikroTikRestSnapshot = null
        hasRouterSnapshot = false
        lastFusedFromRouterCount = 0
        _aiAutoObserver.update { it.copy(lastObservedFingerprint = "") }
        _lastNetworkSwitch.value = null
        recomputeCorrelation()
        savePersistedState()
    }

    @Synchronized
    private fun archiveCurrentNetworkWorkspace(key: String, label: String) {
        if (key.isBlank()) return
        networkContexts[key] = NetworkWorkspaceSnapshot(
            networkKey = key,
            networkLabel = label,
            savedAtMs = System.currentTimeMillis(),
            devices = _devices.value.take(256).map { it.copy(isOnline = false) },
            alerts = _alerts.value.take(120),
            knownGatewayMac = knownGatewayMac,
            roamingHistory = _roamingHistory.value.take(30),
            aiExecutiveVerdict = _aiExecutiveVerdict.value,
            lastFinalUserReport = _lastFinalUserReport.value
        )
    }

    // --- Config Backups & Diff ---
    fun addConfigBackup(deviceIp: String, deviceName: String, source: String, content: String) {
        val rec = ConfigBackupRecord(
            id = "cfg-${UUID.randomUUID().toString().take(8)}",
            deviceIp = deviceIp,
            deviceName = deviceName,
            source = source,
            content = content
        )
        _configBackups.update { (listOf(rec) + it).take(80) }
        savePersistedState()
    }

    fun deleteConfigBackup(id: String) {
        _configBackups.update { it.filterNot { c -> c.id == id } }
        savePersistedState()
    }

    fun setVpnMode(mode: VpnInspectionMode) {
        _vpnMode.value = mode
    }

    fun setVpnRunning(running: Boolean) {
        _vpnRunning.value = running
        refreshSensorCoverage()
    }

    fun setPcapRecording(recording: Boolean, filePath: String? = _lastPcapPath.value) {
        _pcapRecording.value = recording
        if (filePath != null) _lastPcapPath.value = filePath
    }

    fun setCollectorRunning(running: Boolean, stats: String? = null) {
        _collectorRunning.value = running
        if (stats != null) _collectorStats.value = stats
        refreshSensorCoverage()
    }

    fun setDlpThresholdMb(mb: Int) {
        _dlpThresholdMb.value = mb.coerceIn(1, 2048)
        savePersistedState()
    }

    /**
     * Updates active local network telemetry.
     * Automatically detects switching to a different network (different Wi-Fi SSID, subnet/gateway,
     * Ethernet LAN, or Wi-Fi <-> 4G/5G): archives the previous network's workspace and isolates
     * the new network cleanly so stale devices, alerts, gateway MAC, router data and AI reports
     * NEVER leak across networks.
     *
     * @return true if the device switched to a DIFFERENT network context.
     */
    @Synchronized
    fun updateLocalNetwork(snapshot: LocalNetworkSnapshot): Boolean {
        _localNetwork.value = snapshot

        val prevKey = _currentNetworkKey.value
        val prevLabel = _currentNetworkLabel.value
        val newKey = NetworkContextManager.computeNetworkKey(snapshot)
        val newLabel = NetworkContextManager.describeNetworkLabel(snapshot)
        var networkChanged = false

        if (newKey.isNotBlank()) {
            if (NetworkContextManager.isNetworkSwitch(prevKey, newKey)) {
                networkChanged = true
                // 1. Archive outgoing network state cleanly under its own networkKey
                archiveCurrentNetworkWorkspace(prevKey, prevLabel)

                // 2. Restore cached baseline for incoming network (if visited before) or start fresh
                val restored = networkContexts[newKey]
                if (restored != null) {
                    _devices.value = restored.devices.map { it.copy(isOnline = false) }
                    _alerts.value = restored.alerts.take(200)
                    knownGatewayMac = restored.knownGatewayMac
                    _roamingHistory.value = restored.roamingHistory.take(60)
                    _aiExecutiveVerdict.value = restored.aiExecutiveVerdict
                    _lastFinalUserReport.value = restored.lastFinalUserReport
                } else {
                    _devices.value = emptyList()
                    _alerts.value = emptyList()
                    knownGatewayMac = ""
                    _roamingHistory.value = emptyList()
                    _aiExecutiveVerdict.value = null
                    _lastFinalUserReport.value = null
                }

                // 3. Immediately purge ALL live transient sensors from the old network
                _wifiScan.value = WifiScanSnapshot()
                _wanTelemetry.value = WanTelemetry()
                _packets.value = emptyList()
                _dlpStats.value = emptyList()
                _trafficHistory.value = emptyList()
                lastMikroTikRestSnapshot = null
                hasRouterSnapshot = false
                lastFusedFromRouterCount = 0
                lastObservedBssid = ""
                lastObservedSsid = ""
                _aiAutoObserver.update { it.copy(lastObservedFingerprint = "") }

                _lastNetworkSwitch.value = NetworkSwitchNotice(
                    previousLabel = prevLabel,
                    currentLabel = newLabel,
                    currentKey = newKey,
                    restoredFromCache = restored != null,
                    restoredDeviceCount = restored?.devices?.size ?: 0
                )
            }
            _currentNetworkKey.value = newKey
            _currentNetworkLabel.value = newLabel
        } else if (!snapshot.isConnected) {
            _currentNetworkLabel.value = "Chưa kết nối mạng"
        }

        autoMatchCompanySite(snapshot)

        // Track true Wi-Fi Roaming ONLY within the SAME SSID (never across different networks)
        val curBssid = snapshot.wifiBssid.uppercase()
        val curSsid = snapshot.wifiSsid.trim()
        if (snapshot.transportType.equals("WI-FI", ignoreCase = true) && curBssid.isNotBlank()) {
            val sameSsid = curSsid.isNotBlank() && lastObservedSsid.isNotBlank() &&
                curSsid.equals(lastObservedSsid, ignoreCase = true)
            if (sameSsid && lastObservedBssid.isNotBlank() && lastObservedBssid != curBssid) {
                val ev = RoamingEvent(
                    ssid = curSsid,
                    fromBssid = lastObservedBssid,
                    toBssid = curBssid,
                    rssiDbm = snapshot.rssiDbm,
                    frequencyMhz = snapshot.frequencyMhz,
                    linkSpeedMbps = snapshot.linkSpeedMbps
                )
                _roamingHistory.update { (listOf(ev) + it).take(60) }
                savePersistedState()
            }
            lastObservedBssid = curBssid
            if (curSsid.isNotBlank()) lastObservedSsid = curSsid
        }

        // ARP Spoof check strictly scoped to the current network's gateway MAC baseline
        if (snapshot.isConnected && !snapshot.transportType.equals("CELLULAR", ignoreCase = true) &&
            snapshot.gatewayMac.isNotBlank() && snapshot.gatewayMac != "00:00:00:00:00:00"
        ) {
            if (knownGatewayMac.isNotBlank() && !knownGatewayMac.equals(snapshot.gatewayMac, ignoreCase = true)) {
                addAlert(
                    severity = AlertSeverity.CRITICAL,
                    category = AlertCategory.ARP_SPOOF,
                    title = "Phát hiện thay đổi MAC Gateway (Nghi ARP Spoofing!)",
                    detail = "Gateway ${snapshot.gatewayIp} đổi MAC từ $knownGatewayMac sang ${snapshot.gatewayMac} trong cùng mạng $newLabel. Kiểm tra ngay nguy cơ MITM!",
                    sourceIp = snapshot.gatewayIp,
                    targetIp = snapshot.localIp
                )
            }
            knownGatewayMac = snapshot.gatewayMac
        }

        if (networkChanged || snapshot.gatewayMac.isNotBlank()) {
            savePersistedState()
        }
        recomputeCorrelation()
        return networkChanged
    }

    fun updateWanTelemetry(telemetry: WanTelemetry) {
        _wanTelemetry.value = telemetry
        refreshSensorCoverage()
    }

    fun updatePingTargets(targets: List<PingTargetStats>) {
        _pingTargets.value = targets
    }

    fun upsertDevices(discovered: List<NetworkDevice>, markMissingOffline: Boolean = false) {
        val now = System.currentTimeMillis()
        val newlyDetectedRogues = mutableListOf<NetworkDevice>()
        val existingByKey = _devices.value.associateBy { it.uniqueKey }
        val existingByIp = _devices.value.associateBy { it.ip }
        val hadBaseline = _devices.value.isNotEmpty()

        val mergedMap = LinkedHashMap<String, NetworkDevice>()
        for (old in _devices.value) {
            mergedMap[old.uniqueKey] = if (markMissingOffline) old.copy(isOnline = false) else old
        }

        for (item in discovered) {
            val prev = existingByKey[item.uniqueKey] ?: existingByIp[item.ip]
            if (prev != null) {
                if (prev.uniqueKey != item.uniqueKey) {
                    mergedMap.remove(prev.uniqueKey)
                }
                val mergedPorts = if (item.openPorts.isNotEmpty()) item.openPorts else prev.openPorts
                val mergedServices = (prev.discoveredServices + item.discoveredServices).distinct()
                val mergedCategory = if (item.category != DeviceCategory.UNKNOWN) item.category else prev.category
                val mergedVendor = if (!item.vendor.startsWith("Không xác định")) item.vendor else prev.vendor
                val mergedMac = item.mac.ifBlank { prev.mac }
                val mergedHost = item.hostname.ifBlank { prev.hostname }
                val updated = item.copy(
                    mac = mergedMac,
                    hostname = mergedHost,
                    customLabel = prev.customLabel,
                    vendor = mergedVendor,
                    category = mergedCategory,
                    isTrusted = prev.isTrusted || item.isGateway || item.isLocalDevice,
                    openPorts = mergedPorts,
                    discoveredServices = mergedServices,
                    modelName = item.modelName.ifBlank { prev.modelName },
                    osHint = item.osHint.ifBlank { prev.osHint },
                    fingerprintSource = item.fingerprintSource.ifBlank { prev.fingerprintSource },
                    detectedFaults = if (item.detectedFaults.isNotEmpty()) item.detectedFaults else prev.detectedFaults,
                    riskLevel = if (item.openPorts.isNotEmpty() || item.detectedFaults.isNotEmpty()) item.riskLevel else prev.riskLevel,
                    riskReasons = if (item.riskReasons.isNotEmpty()) item.riskReasons else prev.riskReasons,
                    firstSeenEpochMs = prev.firstSeenEpochMs,
                    lastSeenEpochMs = now,
                    rtspUrl = item.rtspUrl.ifBlank { prev.rtspUrl },
                    onvifEndpoint = item.onvifEndpoint.ifBlank { prev.onvifEndpoint }
                )
                mergedMap[updated.uniqueKey] = updated
            } else {
                val trusted = item.isGateway || item.isLocalDevice || !hadBaseline
                val created = item.copy(
                    isTrusted = trusted,
                    firstSeenEpochMs = now,
                    lastSeenEpochMs = now
                )
                mergedMap[created.uniqueKey] = created
                if (hadBaseline && !trusted) {
                    newlyDetectedRogues += created
                }
            }
        }

        _devices.value = mergedMap.values.sortedWith(
            compareByDescending<NetworkDevice> { it.isGateway }
                .thenByDescending { it.isOnline }
                .thenByDescending { !it.isTrusted }
                .thenByDescending { it.riskLevel.weight }
                .thenBy { ipToLong(it.ip) }
        )

        for (rogue in newlyDetectedRogues) {
            addAlert(
                severity = AlertSeverity.HIGH,
                category = AlertCategory.ROGUE_DEVICE,
                title = "Thiết bị mới / chưa cấp phép vào mạng LAN",
                detail = "IP ${rogue.ip} • MAC ${rogue.mac.ifBlank { "chưa xác định từ Android" }} • Hãng: ${rogue.vendor} • Loại: ${rogue.category.labelVi}",
                sourceIp = rogue.ip
            )
        }
        savePersistedState()
        refreshSensorCoverage()
    }

    fun updateSingleDevice(ip: String, transform: (NetworkDevice) -> NetworkDevice) {
        _devices.update { list ->
            list.map { if (it.ip == ip) transform(it) else it }
        }
        savePersistedState()
    }

    fun setDeviceTrusted(ip: String, trusted: Boolean) {
        updateSingleDevice(ip) { it.copy(isTrusted = trusted) }
    }

    fun setDeviceLabel(ip: String, label: String, category: DeviceCategory) {
        updateSingleDevice(ip) { it.copy(customLabel = label.trim(), category = category) }
    }

    fun saveDeviceCredentials(creds: DeviceCredentials) {
        _credentials.update { it + (creds.ip to creds) }
        vault.saveDeviceCredentials(_credentials.value)
    }

    fun getDeviceCredentials(ip: String): DeviceCredentials =
        _credentials.value[ip] ?: DeviceCredentials(ip = ip, webAdminUrl = "http://$ip")

    fun recordPacket(record: PacketRecord) {
        _totalPacketsInspected.update { it + 1 }
        if (record.action == PacketAction.BLOCKED) {
            _totalPacketsBlocked.update { it + 1 }
        }
        if (record.direction == TrafficDirection.OUTBOUND) {
            _totalBytesOut.update { it + record.sizeBytes }
        } else if (record.direction == TrafficDirection.INBOUND) {
            _totalBytesIn.update { it + record.sizeBytes }
        }
        _packets.update { current ->
            val next = ArrayList<PacketRecord>(minOf(current.size + 1, MAX_PACKETS))
            next.add(record)
            val takeCount = minOf(current.size, MAX_PACKETS - 1)
            for (i in 0 until takeCount) next.add(current[i])
            next
        }
    }

    fun clearPackets() {
        _packets.value = emptyList()
    }

    fun updateDlpStats(stats: List<DlpDestinationStat>) {
        _dlpStats.value = stats.sortedByDescending { it.bytesOut }.take(100)
    }

    fun appendTrafficSample(sample: TrafficSample) {
        _trafficHistory.update { list -> (list + sample).takeLast(45) }
    }

    fun addFirewallRule(type: RuleType, value: String, description: String) {
        val clean = value.trim()
        if (clean.isEmpty()) return
        val existing = _rules.value.any { it.type == type && it.value.equals(clean, ignoreCase = true) }
        if (existing) return
        val rule = FirewallRule(
            id = "rule-${UUID.randomUUID().toString().take(8)}",
            type = type,
            value = clean,
            enabled = true,
            description = description.ifBlank { "${type.labelVi}: $clean" }
        )
        _rules.update { listOf(rule) + it }
        savePersistedState()
    }

    fun toggleFirewallRule(id: String) {
        _rules.update { list -> list.map { if (it.id == id) it.copy(enabled = !it.enabled) else it } }
        savePersistedState()
    }

    fun deleteFirewallRule(id: String) {
        _rules.update { list -> list.filterNot { it.id == id } }
        savePersistedState()
    }

    fun incrementRuleHit(id: String) {
        _rules.update { list -> list.map { if (it.id == id) it.copy(hitCount = it.hitCount + 1) else it } }
    }

    fun addAlert(
        severity: AlertSeverity,
        category: AlertCategory,
        title: String,
        detail: String,
        sourceIp: String = "",
        targetIp: String = ""
    ) {
        val now = System.currentTimeMillis()
        val duplicate = _alerts.value.take(15).any {
            it.category == category && it.title == title && it.sourceIp == sourceIp && (now - it.timestampMs) < 15_000L
        }
        if (duplicate) return

        val alert = SecurityAlert(
            id = "alert-${UUID.randomUUID().toString().take(8)}",
            timestampMs = now,
            severity = severity,
            category = category,
            title = title,
            detail = detail,
            sourceIp = sourceIp,
            targetIp = targetIp
        )
        _alerts.update { listOf(alert) + it.take(299) }
        savePersistedState()
    }

    fun acknowledgeAllAlerts() {
        _alerts.update { list -> list.map { it.copy(acknowledged = true) } }
        savePersistedState()
    }

    fun clearAlerts() {
        _alerts.value = emptyList()
        savePersistedState()
    }

    fun computeSecurityScore(): Int {
        var score = 100
        val unackedCritical = _alerts.value.count { !it.acknowledged && it.severity == AlertSeverity.CRITICAL }
        val unackedHigh = _alerts.value.count { !it.acknowledged && it.severity == AlertSeverity.HIGH }
        val rogueCount = _devices.value.count { it.isOnline && !it.isTrusted }
        val vulnDevices = _devices.value.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
        val insecureWifi = _wifiScan.value.accessPoints.count { it.isCurrentAp && it.isInsecure }
        score -= unackedCritical * 18
        score -= unackedHigh * 8
        score -= rogueCount * 10
        score -= vulnDevices * 7
        score -= insecureWifi * 10
        if (!_vpnRunning.value) score -= 5
        return score.coerceIn(10, 100)
    }

    companion object {
        private const val MAX_PACKETS = 1500
        private const val MAX_NETWORK_CONTEXTS = 12

        fun ipToLong(ip: String): Long {
            val parts = ip.split(".")
            if (parts.size != 4) return Long.MAX_VALUE
            var res = 0L
            for (p in parts) {
                val v = p.toLongOrNull() ?: return Long.MAX_VALUE
                res = (res shl 8) or (v and 0xFF)
            }
            return res
        }
    }
}
