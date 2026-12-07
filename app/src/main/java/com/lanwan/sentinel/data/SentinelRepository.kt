package com.lanwan.sentinel.data

import android.content.Context
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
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
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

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
    val networkContexts: Map<String, NetworkWorkspaceSnapshot> = emptyMap(),
    // v2.0 First-class Network Profiles + v2.1 Consumer/IT Dual Experience Mode
    val networkProfiles: List<NetworkProfile> = emptyList(),
    val activeProfileId: String = "",
    val autoProfileSwitchEnabled: Boolean = true,
    val appMode: AppExperienceMode = AppExperienceMode.SIMPLE,
    val vpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI,
    val aiCommandAuditLogs: List<AiCommandAuditEntry> = emptyList(),
    val pendingHighRiskCommands: List<AiAppCommand> = emptyList()
)

class SentinelRepository internal constructor(
    private val stateDir: File,
    val vault: CredentialVault,
    private val onCancelAlertNotifications: () -> Unit = {}
) {

    constructor(context: Context) : this(
        stateDir = context.filesDir,
        vault = CredentialVault(context),
        onCancelAlertNotifications = {
            try {
                BackgroundWatchdogService.cancelAllAlertNotifications(context)
            } catch (_: Throwable) {
            }
        }
    )

    private val json = Json {
        prettyPrint = false
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    // Single-threaded background persistence queue with latest-state coalescing (0ms Main-thread UI jank!)
    private val persistExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "NetSentinel-PersistIO").apply { isDaemon = true }
    }
    private val packetFlushExecutor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "NetSentinel-PktFlush").apply { isDaemon = true }
    }
    private val pendingPersistState = AtomicReference<PersistedState?>(null)

    // Ring buffer & UI throttle state for high-throughput VPN packet recording (guarded by `this` lock)
    private val packetRing = ArrayDeque<PacketRecord>(MAX_PACKETS)
    private var lastPacketEmitNs: Long = 0L
    private var packetEmitPending: Boolean = false

    private val stateFile: File
        get() = File(stateDir, "sentinel_state_v2.json")

    val sessionId: String = UUID.randomUUID().toString()

    private val packetIdSeq = AtomicLong(1L)
    private val profileEpochSeq = AtomicLong(1L)

    // Global baseline firewall rules (portable across networks); per-profile LAN IP rules live inside NetworkProfile.
    @Volatile
    private var globalRules: List<FirewallRule> = defaultRules()

    @Volatile
    private var profileLocalRules: List<FirewallRule> = emptyList()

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

    private val _lastForensicsReport = MutableStateFlow<DeepForensicsReport?>(null)
    val lastForensicsReport: StateFlow<DeepForensicsReport?> = _lastForensicsReport.asStateFlow()

    private val _lastMeshReport = MutableStateFlow<MeshTopologyReport?>(null)
    val lastMeshReport: StateFlow<MeshTopologyReport?> = _lastMeshReport.asStateFlow()

    private val _lastDeepAuditReport = MutableStateFlow<DeepSystemAuditReport?>(null)
    val lastDeepAuditReport: StateFlow<DeepSystemAuditReport?> = _lastDeepAuditReport.asStateFlow()

    private val _appMode = MutableStateFlow(AppExperienceMode.SIMPLE)
    val appMode: StateFlow<AppExperienceMode> = _appMode.asStateFlow()

    private val _sensorCoverage = MutableStateFlow<List<SensorCoverageItem>>(emptyList())
    val sensorCoverage: StateFlow<List<SensorCoverageItem>> = _sensorCoverage.asStateFlow()

    private val _routerExecLogs = MutableStateFlow<List<RouterExecutionLog>>(emptyList())
    val routerExecLogs: StateFlow<List<RouterExecutionLog>> = _routerExecLogs.asStateFlow()

    private val _aiCommandAuditLogs = MutableStateFlow<List<AiCommandAuditEntry>>(emptyList())
    val aiCommandAuditLogs: StateFlow<List<AiCommandAuditEntry>> = _aiCommandAuditLogs.asStateFlow()

    private val _pendingHighRiskCommands = MutableStateFlow<List<AiAppCommand>>(emptyList())
    val pendingHighRiskCommands: StateFlow<List<AiAppCommand>> = _pendingHighRiskCommands.asStateFlow()

    // --- v2.0 First-Class Network Profiles ---
    private val _networkProfiles = MutableStateFlow<List<NetworkProfile>>(emptyList())
    val networkProfiles: StateFlow<List<NetworkProfile>> = _networkProfiles.asStateFlow()

    private val _activeProfileId = MutableStateFlow("")
    val activeProfileId: StateFlow<String> = _activeProfileId.asStateFlow()

    private val _autoProfileSwitchEnabled = MutableStateFlow(true)
    val autoProfileSwitchEnabled: StateFlow<Boolean> = _autoProfileSwitchEnabled.asStateFlow()

    private val _currentNetworkKey = MutableStateFlow("")
    val currentNetworkKey: StateFlow<String> = _currentNetworkKey.asStateFlow()

    private val _currentNetworkLabel = MutableStateFlow("Chưa kết nối mạng")
    val currentNetworkLabel: StateFlow<String> = _currentNetworkLabel.asStateFlow()

    private val _lastNetworkSwitch = MutableStateFlow<NetworkSwitchNotice?>(null)
    val lastNetworkSwitch: StateFlow<NetworkSwitchNotice?> = _lastNetworkSwitch.asStateFlow()

    @Volatile
    private var lastObservedPhysicalKey: String = ""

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

    fun currentProfileEpoch(): Long = profileEpochSeq.get()

    fun activeProfile(): NetworkProfile? =
        _networkProfiles.value.firstOrNull { it.id == _activeProfileId.value }

    private fun refreshCombinedRulesLocked() {
        _rules.value = (profileLocalRules + globalRules)
            .distinctBy { it.id }
            .take(MAX_FIREWALL_RULES)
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

            // Global app preferences
            _sites.value = state.sites
            _activeSiteId.value = state.activeSiteId
            _dlpThresholdMb.value = state.dlpThresholdMb.coerceIn(1, 2048)
            _darkTheme.value = state.darkTheme
            _flagSecureEnabled.value = state.flagSecureEnabled
            _biometricLockEnabled.value = state.biometricLockEnabled
            _aiAutoObserver.value = state.aiAutoObserver
            _aiAdvancedSettings.value = state.aiAdvancedSettings
            _autoProfileSwitchEnabled.value = state.autoProfileSwitchEnabled
            _appMode.value = state.appMode
            _vpnMode.value = state.vpnMode

            val loadedGlobal = state.rules.filter { it.profileId.isBlank() }
            globalRules = loadedGlobal.ifEmpty { defaultRules() }

            if (state.networkProfiles.isNotEmpty()) {
                // Native v2.0 Network Profiles state: strip persisted pendingHighRiskCommands on cold start
                // so commands from a previous process NEVER collide with profileEpochSeq == 1L after restart.
                _networkProfiles.value = state.networkProfiles
                    .take(MAX_NETWORK_PROFILES)
                    .map { it.copy(pendingHighRiskCommands = emptyList()) }
                val active = _networkProfiles.value.firstOrNull { it.id == state.activeProfileId }
                if (active != null) {
                    applyProfileToLiveStateLocked(active, bumpEpoch = false)
                } else {
                    _pendingHighRiskCommands.value = emptyList()
                    refreshCombinedRulesLocked()
                }
            } else {
                // Seamless one-time migration from v1.8 / v1.9 state into isolated NetworkProfile objects
                val migrated = mutableListOf<NetworkProfile>()
                val seenKeys = HashSet<String>()

                for ((key, ws) in state.networkContexts) {
                    if (key.isBlank()) continue
                    seenKeys.add(key)
                    migrated += NetworkProfile(
                        id = "prof-${UUID.randomUUID().toString().take(8)}",
                        name = ws.networkLabel.ifBlank { key },
                        transportType = inferTransportFromKey(key),
                        networkKey = key,
                        lastActiveAtMs = ws.savedAtMs,
                        createdAtMs = ws.savedAtMs,
                        devices = ws.devices.map { it.copy(isOnline = false) },
                        alerts = ws.alerts.take(200),
                        knownGatewayMac = ws.knownGatewayMac,
                        roamingHistory = ws.roamingHistory.take(60),
                        aiExecutiveVerdict = ws.aiExecutiveVerdict,
                        lastFinalUserReport = ws.lastFinalUserReport
                    )
                }

                val hasTopLevelData = state.devices.isNotEmpty() || state.alerts.isNotEmpty() ||
                    state.aiHistory.isNotEmpty() || state.routerExecLogs.isNotEmpty() ||
                    state.configBackups.isNotEmpty() || state.lastFinalUserReport != null ||
                    state.aiCommandAuditLogs.isNotEmpty() || state.pendingHighRiskCommands.isNotEmpty()

                if (state.currentNetworkKey.isNotBlank()) {
                    val activeKey = state.currentNetworkKey
                    migrated.removeAll { it.networkKey == activeKey }
                    val activeMigrated = NetworkProfile(
                        id = "prof-${UUID.randomUUID().toString().take(8)}",
                        name = state.currentNetworkLabel.ifBlank { activeKey },
                        transportType = inferTransportFromKey(activeKey),
                        networkKey = activeKey,
                        devices = state.devices.map { it.copy(isOnline = false) },
                        alerts = state.alerts.take(200),
                        knownGatewayMac = state.knownGatewayMac,
                        roamingHistory = state.roamingHistory.take(60),
                        aiMessages = state.aiHistory.takeLast(40),
                        aiExecutiveVerdict = state.aiExecutiveVerdict,
                        lastFinalUserReport = state.lastFinalUserReport,
                        routerExecLogs = state.routerExecLogs.take(50),
                        configBackups = state.configBackups.take(80),
                        customBookmarks = state.customBookmarks.take(30),
                        localFirewallRules = state.rules.filter { it.profileId.isNotBlank() },
                        aiCommandAuditLogs = state.aiCommandAuditLogs.take(80),
                        pendingHighRiskCommands = emptyList()
                    )
                    migrated.add(0, activeMigrated)
                    _networkProfiles.value = migrated.take(MAX_NETWORK_PROFILES)
                    applyProfileToLiveStateLocked(activeMigrated, bumpEpoch = false)
                } else if (hasTopLevelData) {
                    // Pre-v1.9 unkeyed legacy data: archive safely under a manual-only legacy profile so it NEVER leaks into the first network!
                    val legacy = NetworkProfile(
                        id = "prof-legacy",
                        name = "Hồ sơ cũ (trước v2.0)",
                        transportType = "CUSTOM",
                        networkKey = "",
                        autoMatched = false,
                        devices = state.devices.map { it.copy(isOnline = false) },
                        alerts = state.alerts.take(200),
                        knownGatewayMac = state.knownGatewayMac,
                        roamingHistory = state.roamingHistory.take(60),
                        aiMessages = state.aiHistory.takeLast(40),
                        aiExecutiveVerdict = state.aiExecutiveVerdict,
                        lastFinalUserReport = state.lastFinalUserReport,
                        routerExecLogs = state.routerExecLogs.take(50),
                        configBackups = state.configBackups.take(80),
                        customBookmarks = state.customBookmarks.take(30),
                        aiCommandAuditLogs = state.aiCommandAuditLogs.take(80),
                        pendingHighRiskCommands = emptyList()
                    )
                    migrated.add(legacy)
                    _networkProfiles.value = migrated.take(MAX_NETWORK_PROFILES)
                    clearLivePerProfileStateLocked(bumpEpoch = false)
                    refreshCombinedRulesLocked()
                } else {
                    _networkProfiles.value = migrated.take(MAX_NETWORK_PROFILES)
                    refreshCombinedRulesLocked()
                }
            }
            _pendingHighRiskCommands.value = emptyList()
        } catch (_: Exception) {
            _pendingHighRiskCommands.value = emptyList()
            // Preserve corrupt state file before falling back so user history isn't silently lost
            runCatching {
                if (stateFile.exists()) {
                    val backup = File(stateDir, "sentinel_state_v2.corrupt.json")
                    stateFile.copyTo(backup, overwrite = true)
                }
            }
            refreshCombinedRulesLocked()
        }
    }

    private fun inferTransportFromKey(key: String): String = when {
        key.startsWith("cellular") -> "CELLULAR"
        key.startsWith("eth|") -> "ETHERNET"
        key.startsWith("wifi") -> "WI-FI"
        else -> "CUSTOM"
    }

    @Synchronized
    private fun syncLiveStateIntoActiveProfileLocked() {
        val activeId = _activeProfileId.value
        if (activeId.isBlank()) return
        val now = System.currentTimeMillis()
        _networkProfiles.update { list ->
            list.map { p ->
                if (p.id == activeId) {
                    p.copy(
                        lastActiveAtMs = now,
                        devices = _devices.value.take(256).map { it.copy(isOnline = false) },
                        alerts = _alerts.value.take(200),
                        knownGatewayMac = knownGatewayMac,
                        roamingHistory = _roamingHistory.value.take(60),
                        aiMessages = _aiMessages.value.takeLast(40),
                        aiExecutiveVerdict = _aiExecutiveVerdict.value,
                        lastFinalUserReport = _lastFinalUserReport.value,
                        lastForensicsReport = _lastForensicsReport.value,
                        lastMeshReport = _lastMeshReport.value,
                        lastDeepAuditReport = _lastDeepAuditReport.value,
                        routerExecLogs = _routerExecLogs.value.take(50),
                        configBackups = _configBackups.value.take(80),
                        customBookmarks = _customBookmarks.value.take(30),
                        localFirewallRules = profileLocalRules.take(128),
                        customSlaTargets = _pingTargets.value.filterNot { isDefaultSlaLabel(it.label) }.take(16),
                        aiCommandAuditLogs = _aiCommandAuditLogs.value.take(80),
                        pendingHighRiskCommands = _pendingHighRiskCommands.value.take(20)
                    )
                } else p
            }
        }
    }

    private fun isDefaultSlaLabel(label: String): Boolean =
        label == "LAN Gateway" || label == "Company/ISP DNS" || label == "Cloudflare WAN" || label == "Google WAN"

    @Synchronized
    private fun clearTransientSensorsLocked() {
        _wifiScan.value = WifiScanSnapshot()
        _wanTelemetry.value = WanTelemetry()
        packetRing.clear()
        lastPacketEmitNs = 0L
        packetEmitPending = false
        _packets.value = emptyList()
        _dlpStats.value = emptyList()
        _trafficHistory.value = emptyList()
        _totalPacketsInspected.value = 0L
        _totalPacketsBlocked.value = 0L
        _totalBytesOut.value = 0L
        _totalBytesIn.value = 0L
        lastMikroTikRestSnapshot = null
        hasRouterSnapshot = false
        lastFusedFromRouterCount = 0
        lastObservedBssid = ""
        lastObservedSsid = ""
        _aiAutoObserver.update { it.copy(lastObservedFingerprint = "", lastRunEpochMs = 0L) }
    }

    @Synchronized
    private fun clearLivePerProfileStateLocked(bumpEpoch: Boolean) {
        if (bumpEpoch) {
            profileEpochSeq.incrementAndGet()
            onCancelAlertNotifications()
        }
        _devices.value = emptyList()
        _alerts.value = emptyList()
        knownGatewayMac = ""
        _activeSiteId.value = ""
        _roamingHistory.value = emptyList()
        _aiMessages.value = emptyList()
        _aiExecutiveVerdict.value = null
        _lastFinalUserReport.value = null
        _lastForensicsReport.value = null
        _lastMeshReport.value = null
        _lastDeepAuditReport.value = null
        _routerExecLogs.value = emptyList()
        _aiCommandAuditLogs.value = emptyList()
        _pendingHighRiskCommands.value = emptyList()
        _configBackups.value = emptyList()
        _customBookmarks.value = emptyList()
        _pingTargets.value = emptyList()
        profileLocalRules = emptyList()
        globalRules = globalRules.map { it.copy(hitCount = 0L) }
        refreshCombinedRulesLocked()
        clearTransientSensorsLocked()
    }

    @Synchronized
    private fun applyProfileToLiveStateLocked(profile: NetworkProfile, bumpEpoch: Boolean) {
        if (bumpEpoch) {
            profileEpochSeq.incrementAndGet()
            onCancelAlertNotifications()
        }
        _activeProfileId.value = profile.id
        _currentNetworkKey.value = profile.networkKey
        _currentNetworkLabel.value = profile.name
        _devices.value = profile.devices.map { it.copy(isOnline = false) }
        _alerts.value = filterAlertsForProfile(profile.alerts, profile.id).take(200)
        knownGatewayMac = profile.knownGatewayMac
        _activeSiteId.value = ""
        _roamingHistory.value = profile.roamingHistory.take(60)
        _aiMessages.value = profile.aiMessages.takeLast(40)
        _aiExecutiveVerdict.value = profile.aiExecutiveVerdict
        _lastFinalUserReport.value = profile.lastFinalUserReport
        _lastForensicsReport.value = profile.lastForensicsReport
        _lastMeshReport.value = profile.lastMeshReport
        _lastDeepAuditReport.value = profile.lastDeepAuditReport
        _routerExecLogs.value = profile.routerExecLogs.take(50)
        _aiCommandAuditLogs.value = profile.aiCommandAuditLogs.filter { it.profileId.isBlank() || it.profileId == profile.id }.take(80)
        _pendingHighRiskCommands.value = if (bumpEpoch) {
            emptyList()
        } else {
            profile.pendingHighRiskCommands.filter {
                it.sessionId == sessionId &&
                    it.profileId == profile.id &&
                    it.profileEpoch > 0L &&
                    it.profileEpoch == profileEpochSeq.get()
            }.take(20)
        }
        _configBackups.value = profile.configBackups.take(80)
        _customBookmarks.value = profile.customBookmarks.take(30)
        _pingTargets.value = profile.customSlaTargets.take(16)
        profileLocalRules = profile.localFirewallRules.take(128)
        globalRules = globalRules.map { it.copy(hitCount = 0L) }
        refreshCombinedRulesLocked()
        clearTransientSensorsLocked()
    }

    private fun buildFreshProfileForSnapshot(
        snapshot: LocalNetworkSnapshot,
        wan: WanTelemetry = WanTelemetry(),
        customName: String = "",
        autoMatched: Boolean = true,
        gatewaySig: GatewayHardwareSignature? = null
    ): NetworkProfile {
        val validWan = if (NetworkContextManager.isValidPublicWanIp(wan.publicIp)) wan.publicIp.trim() else ""
        val normAsn = NetworkContextManager.normalizeAsn(wan.asn)
        val key = NetworkContextManager.computeNetworkKey(snapshot, validWan, gatewaySig, normAsn)
        val name = customName.trim().ifBlank { NetworkContextManager.suggestProfileName(snapshot, wan, gatewaySig) }
        return NetworkProfile(
            id = "prof-${UUID.randomUUID().toString().take(8)}",
            name = name,
            transportType = snapshot.transportType.ifBlank { "CUSTOM" }.uppercase(),
            networkKey = key,
            ssid = snapshot.wifiSsid.trim(),
            bssid = snapshot.wifiBssid.trim().uppercase(),
            subnetCidr = snapshot.subnetCidr.trim(),
            gatewayIp = snapshot.gatewayIp.trim(),
            gatewayMac = snapshot.gatewayMac.trim().uppercase(),
            dnsSignature = NetworkContextManager.buildDnsSignature(snapshot.dnsServers),
            lastPublicIp = validWan,
            wanIpPrefix = NetworkContextManager.extractWanIpPrefix16(validWan),
            ispName = wan.isp.takeIf { it.isNotBlank() && it != "—" && !it.equals("Offline", true) }.orEmpty(),
            ispAsn = normAsn,
            gatewayVendor = gatewaySig?.vendor.orEmpty(),
            gatewayModel = gatewaySig?.modelHint.orEmpty(),
            gatewayHardwareSig = gatewaySig?.compositeHardwareId.orEmpty(),
            gatewayCertThumbprint = gatewaySig?.tlsCertThumbprint.orEmpty(),
            autoMatched = autoMatched
        )
    }

    @Synchronized
    fun savePersistedState() {
        try {
            syncLiveStateIntoActiveProfileLocked()
            val orderedProfiles = _networkProfiles.value
                .sortedWith(
                    compareByDescending<NetworkProfile> { it.id == _activeProfileId.value }
                        .thenByDescending { it.lastActiveAtMs }
                )
                .take(MAX_NETWORK_PROFILES)
            _networkProfiles.value = orderedProfiles

            // Avoid duplicating active-profile lists twice when native v2.0+ networkProfiles exist
            // (legacy top-level lists remain readable on load when networkProfiles is empty).
            val hasProfiles = orderedProfiles.isNotEmpty()
            val persistedProfiles = orderedProfiles.map { it.copy(pendingHighRiskCommands = emptyList()) }
            val state = PersistedState(
                devices = if (hasProfiles) emptyList() else _devices.value.take(MAX_DEVICES),
                rules = globalRules.take(MAX_FIREWALL_RULES),
                alerts = if (hasProfiles) emptyList() else _alerts.value.take(200),
                sites = _sites.value.take(64),
                activeSiteId = _activeSiteId.value,
                configBackups = if (hasProfiles) emptyList() else _configBackups.value.take(80),
                aiHistory = if (hasProfiles) emptyList() else _aiMessages.value.takeLast(40),
                roamingHistory = if (hasProfiles) emptyList() else _roamingHistory.value.take(60),
                knownGatewayMac = if (hasProfiles) "" else knownGatewayMac,
                dlpThresholdMb = _dlpThresholdMb.value,
                darkTheme = _darkTheme.value,
                flagSecureEnabled = _flagSecureEnabled.value,
                biometricLockEnabled = _biometricLockEnabled.value,
                aiAutoObserver = _aiAutoObserver.value,
                aiAdvancedSettings = _aiAdvancedSettings.value,
                aiExecutiveVerdict = if (hasProfiles) null else _aiExecutiveVerdict.value,
                lastFinalUserReport = if (hasProfiles) null else _lastFinalUserReport.value,
                routerExecLogs = if (hasProfiles) emptyList() else _routerExecLogs.value.take(50),
                customBookmarks = if (hasProfiles) emptyList() else _customBookmarks.value.take(30),
                currentNetworkKey = _currentNetworkKey.value,
                currentNetworkLabel = _currentNetworkLabel.value,
                networkContexts = emptyMap(),
                networkProfiles = persistedProfiles,
                activeProfileId = _activeProfileId.value,
                autoProfileSwitchEnabled = _autoProfileSwitchEnabled.value,
                appMode = _appMode.value,
                vpnMode = _vpnMode.value,
                aiCommandAuditLogs = if (hasProfiles) emptyList() else _aiCommandAuditLogs.value.take(80),
                pendingHighRiskCommands = emptyList()
            )
            // Coalesce rapid state updates and serialize/fsync off the UI thread
            val wasIdle = pendingPersistState.getAndSet(state) == null
            if (wasIdle) {
                persistExecutor.execute { flushPersistedStateQueue() }
            }
        } catch (_: Exception) {
        }
    }

    internal fun flushPersistenceSync() {
        runCatching { persistExecutor.submit { flushPersistedStateQueue() }.get() }
    }

    private fun flushPersistedStateQueue() {
        while (true) {
            val next = pendingPersistState.getAndSet(null) ?: break
            stateDir.mkdirs()
            val tmp = File(stateDir, "sentinel_state_v2.${UUID.randomUUID().toString().take(8)}.tmp")
            try {
                val encoded = json.encodeToString(next)
                FileOutputStream(tmp).use { fos ->
                    fos.write(encoded.toByteArray(Charsets.UTF_8))
                    fos.flush()
                    runCatching { fos.fd.sync() }
                }
                if (!tmp.renameTo(stateFile)) {
                    try {
                        Files.move(
                            tmp.toPath(),
                            stateFile.toPath(),
                            StandardCopyOption.REPLACE_EXISTING,
                            StandardCopyOption.ATOMIC_MOVE
                        )
                    } catch (_: Exception) {
                        Files.move(
                            tmp.toPath(),
                            stateFile.toPath(),
                            StandardCopyOption.REPLACE_EXISTING
                        )
                    }
                }
            } catch (_: Exception) {
                runCatching { if (tmp.exists()) tmp.delete() }
            }
        }
    }

    fun nextPacketId(): Long = packetIdSeq.getAndIncrement()

    fun toggleDarkTheme() {
        _darkTheme.update { !it }
        savePersistedState()
    }

    fun setDarkTheme(enabled: Boolean) {
        if (_darkTheme.value == enabled) return
        _darkTheme.value = enabled
        savePersistedState()
    }

    fun setFlagSecure(enabled: Boolean) {
        _flagSecureEnabled.value = enabled
        savePersistedState()
    }

    fun setFlagSecureEnabled(enabled: Boolean) = setFlagSecure(enabled)

    fun setBiometricLock(enabled: Boolean) {
        _biometricLockEnabled.value = enabled
        savePersistedState()
    }

    fun setBiometricLockEnabled(enabled: Boolean) = setBiometricLock(enabled)

    fun setAutoProfileSwitch(enabled: Boolean) {
        _autoProfileSwitchEnabled.value = enabled
        savePersistedState()
    }

    fun setAppMode(mode: AppExperienceMode) {
        _appMode.value = mode
        savePersistedState()
    }

    @Synchronized
    fun updateForensicsReport(report: DeepForensicsReport?, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _lastForensicsReport.value = report
        savePersistedState()
        refreshSensorCoverage()
    }

    @Synchronized
    fun updateMeshReport(report: MeshTopologyReport?, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _lastMeshReport.value = report
        savePersistedState()
        refreshSensorCoverage()
    }

    @Synchronized
    fun updateDeepAuditReport(report: DeepSystemAuditReport?, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _lastDeepAuditReport.value = report
        savePersistedState()
        refreshSensorCoverage()
    }

    // --- AI Provider & Per-Profile History ---
    @Synchronized
    fun updateAiConfig(config: AiProviderConfig): Boolean {
        val saved = vault.saveAiProvider(config)
        if (saved) {
            _aiConfig.value = config
        }
        return saved
    }

    @Synchronized
    fun appendAiMessage(
        role: String,
        content: String,
        modeLabel: String = "",
        modelUsed: String = "",
        suggestedRules: List<AiSuggestedRule> = emptyList(),
        suggestedRouterActions: List<AiRouterAction> = emptyList(),
        suggestedAppCommands: List<AiAppCommand> = emptyList(),
        expectedEpoch: Long? = null
    ) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        val msg = AiMessage(
            id = "ai-${UUID.randomUUID().toString().take(8)}",
            role = role,
            modeLabel = modeLabel,
            modelUsed = modelUsed,
            content = content,
            suggestedRules = suggestedRules,
            suggestedRouterActions = suggestedRouterActions,
            suggestedAppCommands = suggestedAppCommands
        )
        _aiMessages.update { (it + msg).takeLast(40) }
        savePersistedState()
    }

    @Synchronized
    fun addAiCommandAuditEntry(entry: AiCommandAuditEntry, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        val stamped = entry.copy(profileId = entry.profileId.ifBlank { _activeProfileId.value })
        _aiCommandAuditLogs.update { (listOf(stamped) + it).take(80) }
        savePersistedState()
    }

    @Synchronized
    fun markAiCommandAuditUndone(entryId: String, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _aiCommandAuditLogs.update { list ->
            list.map { if (it.id == entryId) it.copy(undone = true) else it }
        }
        savePersistedState()
    }

    @Synchronized
    fun enqueuePendingHighRiskCommand(cmd: AiAppCommand, expectedEpoch: Long? = null) {
        val currentEpoch = profileEpochSeq.get()
        if (expectedEpoch != null && expectedEpoch != currentEpoch) return
        // Require explicit non-blank sessionId and positive matching profileEpoch (fail closed)
        if (cmd.sessionId.isBlank() || cmd.sessionId != sessionId) return
        if (cmd.profileEpoch <= 0L || cmd.profileEpoch != currentEpoch) return
        val activeProfId = _activeProfileId.value
        if (activeProfId.isNotBlank() && cmd.profileId != activeProfId) return
        if (activeProfId.isBlank() && cmd.profileId.isNotBlank()) return

        val sig = "${cmd.target.name}:${cmd.action.uppercase()}:${cmd.payload.lowercase()}:${cmd.targetRouterId.trim()}"
        _pendingHighRiskCommands.update { current ->
            val filtered = current.filterNot {
                it.id == cmd.id ||
                    "${it.target.name}:${it.action.uppercase()}:${it.payload.lowercase()}:${it.targetRouterId.trim()}" == sig
            }
            (listOf(cmd) + filtered).take(20)
        }
        savePersistedState()
    }

    @Synchronized
    fun removePendingHighRiskCommand(cmdId: String, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _pendingHighRiskCommands.update { it.filterNot { cmd -> cmd.id == cmdId } }
        savePersistedState()
    }

    @Synchronized
    fun clearPendingHighRiskCommands(expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _pendingHighRiskCommands.value = emptyList()
        savePersistedState()
    }

    @Synchronized
    fun addRouterExecutionLog(
        routerName: String,
        commandSummary: String,
        success: Boolean,
        output: String,
        rollbackHint: String = "",
        expectedEpoch: Long? = null
    ) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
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

    @Synchronized
    fun updateMikroTikRestSnapshot(snap: MikroTikRestSnapshot?, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        lastMikroTikRestSnapshot = snap
        if (snap != null && snap.error == null) hasRouterSnapshot = true
        recomputeCorrelation()
    }

    @Synchronized
    fun updateVpsConfig(config: VpsSyncConfig): Boolean {
        val saved = vault.saveVpsConfig(config)
        if (saved) {
            _vpsConfig.value = config
        }
        return saved
    }

    fun setWatchdogRunning(running: Boolean) {
        _watchdogRunning.value = running
    }

    @Synchronized
    fun updateAiAutoObserver(config: AiAutoObserverConfig, expectedEpoch: Long = -1L) {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
        _aiAutoObserver.value = config
        savePersistedState()
    }

    fun updateAiAdvancedSettings(settings: AiAdvancedSettings) {
        _aiAdvancedSettings.value = settings
        savePersistedState()
    }

    @Synchronized
    fun addCustomBookmark(url: String) {
        val clean = url.trim()
        if (clean.isBlank()) return
        _customBookmarks.update { (listOf(clean) + it.filterNot { x -> x.equals(clean, ignoreCase = true) }).take(30) }
        savePersistedState()
    }

    @Synchronized
    fun removeCustomBookmark(url: String) {
        _customBookmarks.update { it.filterNot { x -> x.equals(url, ignoreCase = true) } }
        savePersistedState()
    }

    @Synchronized
    fun updateAiExecutiveVerdict(
        verdict: AiExecutiveVerdict?,
        expectedEpoch: Long? = null,
        suggestedAppCommands: List<AiAppCommand> = emptyList()
    ) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _aiExecutiveVerdict.value = if (verdict != null && suggestedAppCommands.isNotEmpty() && verdict.suggestedAppCommands.isEmpty()) {
            verdict.copy(suggestedAppCommands = suggestedAppCommands)
        } else {
            verdict
        }
        savePersistedState()
    }

    @Synchronized
    fun updateFinalUserReport(report: AiFinalUserReport?, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _lastFinalUserReport.value = report
        savePersistedState()
    }

    @Synchronized
    fun markRouterDataAvailable(available: Boolean = true, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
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
            hasRouterData = hasRouterSnapshot || lastFusedFromRouterCount > 0,
            forensics = _lastForensicsReport.value,
            activeProfileName = activeProfile()?.name.orEmpty(),
            meshReport = _lastMeshReport.value,
            deepAudit = _lastDeepAuditReport.value
        )
    }

    @Synchronized
    fun fuseRouterLeases(leases: List<DhcpLeaseEntry>, expectedEpoch: Long? = null): Int {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return 0
        if (leases.isEmpty()) return 0
        val (merged, count) = ThreatCorrelationEngine.fuseRouterLeasesIntoDevices(
            existingDevices = _devices.value,
            leases = leases,
            gatewayIp = _localNetwork.value.gatewayIp
        )
        lastFusedFromRouterCount = count
        hasRouterSnapshot = true
        if (count > 0) {
            upsertDevices(merged, markMissingOffline = false, expectedEpoch = expectedEpoch)
        }
        recomputeCorrelation()
        return count
    }

    @Synchronized
    fun recomputeCorrelation(expectedEpoch: Long = -1L): CorrelationReport {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) {
            return _correlationReport.value
        }
        val report = ThreatCorrelationEngine.correlate(
            localNet = _localNetwork.value,
            wan = _wanTelemetry.value,
            wifiScan = _wifiScan.value,
            devices = _devices.value,
            alerts = _alerts.value,
            packets = ArrayList(packetRing),
            dlpStats = _dlpStats.value,
            pingTargets = _pingTargets.value,
            activeSite = activeSite(),
            fusedFromRouterCount = lastFusedFromRouterCount,
            mikrotikRest = lastMikroTikRestSnapshot,
            activeProfileId = _activeProfileId.value
        )
        _correlationReport.value = report
        refreshSensorCoverage()
        return report
    }

    @Synchronized
    fun clearAiMessages() {
        _aiMessages.value = emptyList()
        savePersistedState()
    }

    // --- Encrypted Router Profiles (scoped to active NetworkProfile when created) ---
    @Synchronized
    fun saveRouterProfile(profile: RouterProfile, expectedEpoch: Long = -1L): Boolean {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
        val normMac = if (profile.mac.isNotBlank()) OuiDatabase.normalizeMac(profile.mac) else ""
        val boundProfileId = profile.networkProfileId.ifBlank { _activeProfileId.value }
        val cleaned = profile.copy(
            id = profile.id.ifBlank { "rtr-${UUID.randomUUID().toString().take(8)}" },
            mac = normMac,
            networkProfileId = boundProfileId
        )
        val nextList = run {
            val filtered = _routers.value.filterNot { existing ->
                existing.id == cleaned.id ||
                    (normMac.isNotBlank() && existing.mac.equals(normMac, ignoreCase = true))
            }
            listOf(cleaned) + filtered
        }
        val saved = vault.saveRouters(nextList)
        if (saved) {
            _routers.value = nextList
        }
        return saved
    }

    @Synchronized
    fun deleteRouterProfile(id: String) {
        val nextList = _routers.value.filterNot { r -> r.id == id }
        if (vault.saveRouters(nextList)) {
            _routers.value = nextList
        }
    }

    @Synchronized
    fun wipeAllVaultCredentials() {
        vault.wipeAllSecrets()
        _aiConfig.value = AiProviderConfig()
        _routers.value = emptyList()
        _credentials.value = emptyMap()
        _vpsConfig.value = VpsSyncConfig()
    }

    // --- Wi-Fi Spectrum & Live Mesh Correlation ---
    @Synchronized
    fun updateWifiScan(scan: WifiScanSnapshot, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _wifiScan.value = scan
        if (scan.accessPoints.isNotEmpty()) {
            val mesh = com.lanwan.sentinel.engine.lan.MeshNetworkAnalyzer.analyzeMeshTopology(
                localNet = _localNetwork.value,
                wifiScan = scan,
                devices = _devices.value,
                roamingHistory = _roamingHistory.value
            )
            _lastMeshReport.value = mesh
        }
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

    fun toggleCompanySiteActive(siteId: String) {
        _activeSiteId.value = if (_activeSiteId.value == siteId) "" else siteId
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
            if (_activeSiteId.value.isNotBlank()) {
                _activeSiteId.value = ""
                savePersistedState()
            }
            return
        }
        val matched = _sites.value.firstOrNull { s -> matchesCompanySiteStrict(s, snapshot) }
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
        NetworkContextManager.matchRouterForNetwork(_routers.value, _localNetwork.value, _activeProfileId.value)

    // ==================== v2.0 NETWORK PROFILE MANAGEMENT API ====================

    /**
     * Switches cleanly to an existing [NetworkProfile], archiving current profile state first
     * and zeroing all live transient sensors & counters.
     */
    @Synchronized
    fun switchToProfile(profileId: String): NetworkProfile? {
        val target = _networkProfiles.value.firstOrNull { it.id == profileId } ?: return null
        if (target.id == _activeProfileId.value) return target

        val prevLabel = activeProfile()?.name ?: _currentNetworkLabel.value
        syncLiveStateIntoActiveProfileLocked()
        val refreshedTarget = _networkProfiles.value.firstOrNull { it.id == profileId } ?: target
        applyProfileToLiveStateLocked(refreshedTarget, bumpEpoch = true)

        val liveKey = NetworkContextManager.computeNetworkKey(_localNetwork.value)
        if (liveKey.isNotBlank()) lastObservedPhysicalKey = liveKey

        _lastNetworkSwitch.value = NetworkSwitchNotice(
            previousLabel = prevLabel,
            currentLabel = refreshedTarget.name,
            currentKey = refreshedTarget.networkKey,
            restoredFromCache = true,
            restoredDeviceCount = refreshedTarget.devices.size,
            profileId = refreshedTarget.id,
            profileName = refreshedTarget.name,
            isManualSwitch = true
        )
        recomputeCorrelation()
        savePersistedState()
        return refreshedTarget
    }

    /**
     * Creates a brand-new 100% EMPTY [NetworkProfile] and immediately activates it so the user
     * gets a completely clean slate for the current network (or a custom standalone profile).
     */
    @Synchronized
    fun createNewProfile(
        name: String,
        bindCurrentNetwork: Boolean = true,
        liveSnapshot: LocalNetworkSnapshot? = null
    ): NetworkProfile {
        val prevLabel = activeProfile()?.name ?: _currentNetworkLabel.value
        syncLiveStateIntoActiveProfileLocked()

        if (liveSnapshot != null) {
            _localNetwork.value = liveSnapshot
        }
        val snap = _localNetwork.value
        // NEVER carry the outgoing profile's WAN IP / ISP / DNS integrity error into a brand-new profile!
        val freshWan = WanTelemetry()
        val fresh = if (bindCurrentNetwork && snap.isConnected) {
            buildFreshProfileForSnapshot(snap, freshWan, customName = name, autoMatched = true)
        } else {
            NetworkProfile(
                id = "prof-${UUID.randomUUID().toString().take(8)}",
                name = name.trim().ifBlank { "Profile Mạng mới" },
                transportType = "CUSTOM",
                networkKey = "",
                autoMatched = false
            )
        }

        // If binding to the current network, detach autoMatched from ANY older profile matching this live network
        // so returning to or staying on this network stays locked cleanly on the NEW profile (never snapping back!).
        val updatedList = _networkProfiles.value.map { existing ->
            val conflictsWithNew = bindCurrentNetwork && snap.isConnected && (
                (fresh.networkKey.isNotBlank() && existing.networkKey == fresh.networkKey) ||
                    NetworkContextManager.scoreProfileMatch(existing, snap) >= 50
                )
            if (conflictsWithNew) existing.copy(autoMatched = false) else existing
        }
        _networkProfiles.value = (listOf(fresh) + updatedList).take(MAX_NETWORK_PROFILES)
        applyProfileToLiveStateLocked(fresh, bumpEpoch = true)

        if (snap.isConnected) {
            val liveKey = NetworkContextManager.computeNetworkKey(snap)
            if (liveKey.isNotBlank()) lastObservedPhysicalKey = liveKey
            if (bindCurrentNetwork) {
                autoMatchCompanySite(snap)
            }
        }

        _lastNetworkSwitch.value = NetworkSwitchNotice(
            previousLabel = prevLabel,
            currentLabel = fresh.name,
            currentKey = fresh.networkKey,
            restoredFromCache = false,
            restoredDeviceCount = 0,
            profileId = fresh.id,
            profileName = fresh.name,
            isManualSwitch = true
        )
        recomputeCorrelation()
        savePersistedState()
        return fresh
    }

    @Synchronized
    fun renameProfile(profileId: String, newName: String): Boolean {
        val clean = newName.trim()
        if (clean.isBlank()) return false
        var changed = false
        _networkProfiles.update { list ->
            list.map { p ->
                if (p.id == profileId) {
                    changed = true
                    p.copy(name = clean)
                } else p
            }
        }
        if (changed && _activeProfileId.value == profileId) {
            _currentNetworkLabel.value = clean
        }
        if (changed) savePersistedState()
        return changed
    }

    @Synchronized
    fun bindCurrentNetworkToProfile(profileId: String): NetworkProfile? {
        val snap = _localNetwork.value
        if (!snap.isConnected) return null
        val target = _networkProfiles.value.firstOrNull { it.id == profileId } ?: return null
        syncLiveStateIntoActiveProfileLocked()

        val switchingProfile = _activeProfileId.value != profileId
        val wan = if (switchingProfile) WanTelemetry() else _wanTelemetry.value
        val validWan = if (NetworkContextManager.isValidPublicWanIp(wan.publicIp)) wan.publicIp.trim() else ""
        val key = NetworkContextManager.computeNetworkKey(snap, validWan)
        val updatedTarget = target.copy(
            transportType = snap.transportType.uppercase(),
            networkKey = key,
            ssid = snap.wifiSsid.trim(),
            bssid = snap.wifiBssid.trim().uppercase(),
            subnetCidr = snap.subnetCidr.trim(),
            gatewayIp = snap.gatewayIp.trim(),
            gatewayMac = snap.gatewayMac.trim().uppercase(),
            dnsSignature = NetworkContextManager.buildDnsSignature(snap.dnsServers),
            lastPublicIp = validWan.ifBlank { target.lastPublicIp },
            ispName = wan.isp.takeIf { it.isNotBlank() && it != "—" }.orEmpty().ifBlank { target.ispName },
            autoMatched = true,
            lastActiveAtMs = System.currentTimeMillis()
        )
        _networkProfiles.update { list ->
            list.map { p ->
                val conflicts = (p.networkKey == key && key.isNotBlank()) ||
                    NetworkContextManager.scoreProfileMatch(p, snap) >= 50
                when {
                    p.id == profileId -> updatedTarget
                    conflicts -> p.copy(autoMatched = false)
                    else -> p
                }
            }
        }
        if (switchingProfile) {
            applyProfileToLiveStateLocked(updatedTarget, bumpEpoch = true)
            autoMatchCompanySite(snap)
        } else {
            _currentNetworkKey.value = key
            _currentNetworkLabel.value = updatedTarget.name
        }
        lastObservedPhysicalKey = NetworkContextManager.computeNetworkKey(snap)
        recomputeCorrelation()
        savePersistedState()
        return updatedTarget
    }

    @Synchronized
    fun deleteProfile(profileId: String): Boolean {
        val exists = _networkProfiles.value.any { it.id == profileId }
        if (!exists) return false

        val deletingActive = _activeProfileId.value == profileId
        _networkProfiles.update { it.filterNot { p -> p.id == profileId } }

        // Unbind routers that pointed to the deleted profile (never destroy encrypted credentials silently)
        val updatedRouters = _routers.value.map { r ->
            if (r.networkProfileId == profileId) r.copy(networkProfileId = "") else r
        }
        if (updatedRouters != _routers.value) {
            _routers.value = updatedRouters
            vault.saveRouters(updatedRouters)
        }

        if (deletingActive) {
            val snap = _localNetwork.value
            val fallback = NetworkContextManager.findBestProfileForNetwork(_networkProfiles.value, snap)
                ?: _networkProfiles.value.firstOrNull()
            if (fallback != null) {
                applyProfileToLiveStateLocked(fallback, bumpEpoch = true)
            } else if (snap.isConnected) {
                val fresh = buildFreshProfileForSnapshot(snap)
                _networkProfiles.value = listOf(fresh)
                applyProfileToLiveStateLocked(fresh, bumpEpoch = true)
            } else {
                _activeProfileId.value = ""
                _currentNetworkKey.value = ""
                _currentNetworkLabel.value = "Chưa kết nối mạng"
                clearLivePerProfileStateLocked(bumpEpoch = true)
            }
        }
        recomputeCorrelation()
        savePersistedState()
        return true
    }

    /**
     * Clears ALL operational data belonging ONLY to the active Network Profile
     * (keeps Profile slot, AI Key, Router Vault, Global Rules, Company Sites, and App Settings intact).
     */
    @Synchronized
    fun resetCurrentNetworkData() {
        clearLivePerProfileStateLocked(bumpEpoch = true)
        _lastNetworkSwitch.value = null
        syncLiveStateIntoActiveProfileLocked()
        recomputeCorrelation()
        savePersistedState()
    }

    // --- Config Backups & Diff (Per-Profile) ---
    @Synchronized
    fun addConfigBackup(
        deviceIp: String,
        deviceName: String,
        source: String,
        content: String,
        expectedEpoch: Long? = null
    ) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        val boundedContent = truncateToMaxUtf8Bytes(content, MAX_CONFIG_BACKUP_BYTES)
        val rec = ConfigBackupRecord(
            id = "cfg-${UUID.randomUUID().toString().take(8)}",
            deviceIp = deviceIp,
            deviceName = deviceName,
            source = source,
            content = boundedContent
        )
        _configBackups.update { (listOf(rec) + it).take(80) }
        savePersistedState()
    }

    @Synchronized
    fun deleteConfigBackup(id: String) {
        _configBackups.update { it.filterNot { c -> c.id == id } }
        savePersistedState()
    }

    fun setVpnMode(mode: VpnInspectionMode) {
        _vpnMode.value = mode
        savePersistedState()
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
     * Updates active local network telemetry and reconciles the active [NetworkProfile].
     * - Automatically switches to the matching NetworkProfile (or creates a brand-new clean profile)
     *   whenever the phone moves to a different Wi-Fi SSID, BSSID/Gateway, Subnet, Ethernet, or 4G/5G.
     * - Archives ALL 12 per-profile datasets of the outgoing network and zeroes every live counter/buffer
     *   so stale data from an old network NEVER leaks into the new network.
     *
     * @return true if the active NetworkProfile changed (caller must cancel in-flight scans & reset transient UI/VPN).
     */
    @Synchronized
    fun updateLocalNetwork(snapshot: LocalNetworkSnapshot): Boolean {
        _localNetwork.value = snapshot

        val newKey = NetworkContextManager.computeNetworkKey(snapshot)
        var profileChanged = false

        if (newKey.isNotBlank()) {
            val currentProf = activeProfile()
            val prevLabel = currentProf?.name ?: _currentNetworkLabel.value
            val physicalChanged = lastObservedPhysicalKey.isNotBlank() && lastObservedPhysicalKey != newKey

            if (currentProf == null) {
                // First connection on fresh install or after migrating unkeyed pre-v2.0 legacy state
                val matched = NetworkContextManager.findBestProfileForNetwork(_networkProfiles.value, snapshot)
                val chosen = if (matched != null) {
                    updateProfileFingerprintLocked(matched.id, snapshot)
                    _networkProfiles.value.first { it.id == matched.id }
                } else {
                    val fresh = buildFreshProfileForSnapshot(snapshot)
                    _networkProfiles.value = (listOf(fresh) + _networkProfiles.value).take(MAX_NETWORK_PROFILES)
                    fresh
                }
                applyProfileToLiveStateLocked(chosen, bumpEpoch = true)
                profileChanged = true
            } else if (_autoProfileSwitchEnabled.value) {
                val matched = NetworkContextManager.findBestProfileForNetwork(_networkProfiles.value, snapshot)
                // Cold-start anonymous Wi-Fi guard: when Android hides SSID/BSSID/MAC on cold launch
                // and the active profile is already a Wi-Fi profile on the exact same subnet+gateway,
                // keep the active profile until reconcileActiveProfileWithHardwareAndWan confirms hardware/WAN!
                val deferAnonymousColdStart = lastObservedPhysicalKey.isBlank() &&
                    matched == null &&
                    NetworkContextManager.isAnonymousWifiSnapshot(snapshot) &&
                    currentProf.transportType.equals("WI-FI", ignoreCase = true) &&
                    currentProf.subnetCidr == snapshot.subnetCidr.trim() &&
                    currentProf.gatewayIp == snapshot.gatewayIp.trim()
                val shouldReconcile = !deferAnonymousColdStart && (
                    physicalChanged ||
                        (lastObservedPhysicalKey.isBlank() && (matched == null || matched.id != currentProf.id))
                    )

                if (shouldReconcile) {
                    if (matched != null && matched.id != currentProf.id) {
                        syncLiveStateIntoActiveProfileLocked()
                        updateProfileFingerprintLocked(matched.id, snapshot)
                        val refreshed = _networkProfiles.value.first { it.id == matched.id }
                        applyProfileToLiveStateLocked(refreshed, bumpEpoch = true)
                        _lastNetworkSwitch.value = NetworkSwitchNotice(
                            previousLabel = prevLabel,
                            currentLabel = refreshed.name,
                            currentKey = refreshed.networkKey,
                            restoredFromCache = true,
                            restoredDeviceCount = refreshed.devices.size,
                            profileId = refreshed.id,
                            profileName = refreshed.name
                        )
                        profileChanged = true
                    } else if (matched == null && (currentProf.networkKey != newKey ||
                            NetworkContextManager.scoreProfileMatch(currentProf, snapshot) == Int.MIN_VALUE)
                    ) {
                        syncLiveStateIntoActiveProfileLocked()
                        val fresh = buildFreshProfileForSnapshot(snapshot)
                        _networkProfiles.value = (listOf(fresh) + _networkProfiles.value).take(MAX_NETWORK_PROFILES)
                        applyProfileToLiveStateLocked(fresh, bumpEpoch = true)
                        _lastNetworkSwitch.value = NetworkSwitchNotice(
                            previousLabel = prevLabel,
                            currentLabel = fresh.name,
                            currentKey = fresh.networkKey,
                            restoredFromCache = false,
                            restoredDeviceCount = 0,
                            profileId = fresh.id,
                            profileName = fresh.name
                        )
                        profileChanged = true
                    } else if (matched != null && matched.id == currentProf.id) {
                        updateProfileFingerprintLocked(currentProf.id, snapshot)
                    }
                } else if (currentProf.autoMatched && currentProf.networkKey == newKey) {
                    updateProfileFingerprintLocked(currentProf.id, snapshot)
                }
            }
            lastObservedPhysicalKey = newKey
        } else if (!snapshot.isConnected) {
            if (_activeProfileId.value.isBlank()) {
                _currentNetworkLabel.value = "Chưa kết nối mạng"
            }
        }

        autoMatchCompanySite(snapshot)

        // Track true Wi-Fi Roaming ONLY within the SAME SSID inside the active profile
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

        // ARP Spoof check strictly scoped to the active profile's gateway MAC baseline (never fire on a fresh profile switch tick)
        var gatewayMacChanged = false
        if (snapshot.isConnected && !snapshot.transportType.equals("CELLULAR", ignoreCase = true) &&
            snapshot.gatewayMac.isNotBlank() && snapshot.gatewayMac != "00:00:00:00:00:00"
        ) {
            val normalizedGwMac = snapshot.gatewayMac.trim().uppercase()
            if (!profileChanged && knownGatewayMac.isNotBlank() && !knownGatewayMac.equals(normalizedGwMac, ignoreCase = true)) {
                addAlert(
                    severity = AlertSeverity.CRITICAL,
                    category = AlertCategory.ARP_SPOOF,
                    title = "Phát hiện thay đổi MAC Gateway (Nghi ARP Spoofing!)",
                    detail = "Gateway ${snapshot.gatewayIp} đổi MAC từ $knownGatewayMac sang $normalizedGwMac trong profile '${_currentNetworkLabel.value}'. Kiểm tra ngay nguy cơ MITM!",
                    sourceIp = snapshot.gatewayIp,
                    targetIp = snapshot.localIp,
                    expectedEpoch = profileEpochSeq.get()
                )
            }
            if (!knownGatewayMac.equals(normalizedGwMac, ignoreCase = true)) {
                gatewayMacChanged = true
                knownGatewayMac = normalizedGwMac
            }
        }

        if (profileChanged || gatewayMacChanged) {
            savePersistedState()
        }
        recomputeCorrelation()
        return profileChanged
    }

    @Synchronized
    private fun updateProfileFingerprintLocked(profileId: String, snapshot: LocalNetworkSnapshot) {
        val dnsSig = NetworkContextManager.buildDnsSignature(snapshot.dnsServers)
        _networkProfiles.update { list ->
            list.map { p ->
                if (p.id == profileId) {
                    val existingHwSig = if (p.gatewayCertThumbprint.isNotBlank() || p.gatewayHardwareSig.isNotBlank() || p.gatewayModel.isNotBlank()) {
                        GatewayHardwareSignature(
                            gatewayIp = p.gatewayIp,
                            vendor = p.gatewayVendor,
                            modelHint = p.gatewayModel,
                            httpTitle = if (p.gatewayVendor.isBlank() && p.gatewayModel.isBlank()) p.gatewayHardwareSig else "",
                            tlsCertThumbprint = p.gatewayCertThumbprint
                        )
                    } else null
                    val upgradedKey = NetworkContextManager.computeNetworkKey(
                        snapshot = snapshot,
                        publicIp = p.lastPublicIp,
                        gatewaySig = existingHwSig,
                        ispAsn = p.ispAsn
                    )
                    val upgradedName = if (p.ssid.isBlank() && snapshot.wifiSsid.isNotBlank() && p.name.startsWith("Wi-Fi (")) {
                        "Wi-Fi ${snapshot.wifiSsid.trim()}"
                    } else p.name
                    p.copy(
                        name = upgradedName,
                        transportType = snapshot.transportType.uppercase(),
                        networkKey = upgradedKey.ifBlank { p.networkKey },
                        ssid = snapshot.wifiSsid.trim().ifBlank { p.ssid },
                        bssid = snapshot.wifiBssid.trim().uppercase().ifBlank { p.bssid },
                        subnetCidr = snapshot.subnetCidr.trim().ifBlank { p.subnetCidr },
                        gatewayIp = snapshot.gatewayIp.trim().ifBlank { p.gatewayIp },
                        gatewayMac = snapshot.gatewayMac.trim().uppercase().ifBlank { p.gatewayMac },
                        dnsSignature = dnsSig.ifBlank { p.dnsSignature },
                        lastActiveAtMs = System.currentTimeMillis()
                    )
                } else p
            }
        }
        val active = activeProfile()
        if (active != null && active.id == profileId) {
            _currentNetworkKey.value = active.networkKey
            _currentNetworkLabel.value = active.name
        }
    }

    /**
     * Multi-signal Auto-Profile reconciliation using physical Modem/Router hardware signature
     * (HTTP Title/Server, TLS Cert SHA-256, SSH Banner, SNMP Model) + ISP ASN + WAN Public IP.
     *
     * Automatically detects hidden physical network switches even when Android hides SSID/BSSID/MAC
     * on identical 192.168.1.0/24 subnets AND recalls previously visited profiles even when ISP rotates dynamic WAN IP!
     */
    @Synchronized
    fun reconcileActiveProfileWithHardwareAndWan(
        gatewaySig: GatewayHardwareSignature? = null,
        wan: WanTelemetry? = null,
        snapshot: LocalNetworkSnapshot = _localNetwork.value,
        expectedEpoch: Long? = null
    ): Boolean {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return false
        if (wan != null) _wanTelemetry.value = wan

        val effectiveWan = wan ?: _wanTelemetry.value
        val cleanWanIp = if (NetworkContextManager.isValidPublicWanIp(effectiveWan.publicIp)) effectiveWan.publicIp.trim() else ""
        val cleanIsp = effectiveWan.isp.takeIf { it.isNotBlank() && it != "—" && !it.equals("Offline", true) }.orEmpty()
        val cleanAsn = NetworkContextManager.normalizeAsn(effectiveWan.asn)
        val hasHwInfo = gatewaySig != null && (gatewaySig.tlsCertThumbprint.isNotBlank() || gatewaySig.compositeHardwareId.isNotBlank())

        if (cleanWanIp.isBlank() && cleanAsn.isBlank() && !hasHwInfo) {
            refreshSensorCoverage()
            return false
        }

        val currentProf = activeProfile() ?: run {
            refreshSensorCoverage()
            return false
        }

        // Evaluate whether the active profile has a HARD CONFLICT with live router hardware / ISP ASN / WAN IP!
        val currentScore = NetworkContextManager.scoreProfileMatch(
            profile = currentProf,
            snapshot = snapshot,
            wanPublicIp = cleanWanIp,
            ispAsn = cleanAsn,
            gatewaySig = gatewaySig
        )
        if (_autoProfileSwitchEnabled.value && currentProf.autoMatched && currentScore == Int.MIN_VALUE) {
            val prevLabel = currentProf.name
            syncLiveStateIntoActiveProfileLocked()

            val candidates = _networkProfiles.value.filterNot { it.id == currentProf.id }
            val matched = NetworkContextManager.findBestProfileForNetwork(
                profiles = candidates,
                snapshot = snapshot,
                wanPublicIp = cleanWanIp,
                ispAsn = cleanAsn,
                gatewaySig = gatewaySig
            )
            val chosen = if (matched != null) {
                enrichProfileWithHardwareAndWanLocked(matched.id, snapshot, effectiveWan, gatewaySig)
                _networkProfiles.value.first { it.id == matched.id }
            } else {
                val fresh = buildFreshProfileForSnapshot(snapshot, effectiveWan, gatewaySig = gatewaySig)
                _networkProfiles.value = (listOf(fresh) + _networkProfiles.value).take(MAX_NETWORK_PROFILES)
                fresh
            }
            val cleanSwitchedWan = WanTelemetry(
                publicIp = effectiveWan.publicIp,
                isp = effectiveWan.isp,
                asn = effectiveWan.asn,
                country = effectiveWan.country,
                city = effectiveWan.city,
                lastUpdatedMs = effectiveWan.lastUpdatedMs
            )
            applyProfileToLiveStateLocked(chosen, bumpEpoch = true)
            _wanTelemetry.value = cleanSwitchedWan
            autoMatchCompanySite(snapshot)

            _lastNetworkSwitch.value = NetworkSwitchNotice(
                previousLabel = prevLabel,
                currentLabel = chosen.name,
                currentKey = chosen.networkKey,
                restoredFromCache = matched != null,
                restoredDeviceCount = matched?.devices?.size ?: 0,
                profileId = chosen.id,
                profileName = chosen.name,
                disambiguatedByWanIp = true
            )
            savePersistedState()
            recomputeCorrelation()
            return true
        }

        // Otherwise enrich active profile with newly discovered modem/router hardware + ISP ASN + WAN IP
        enrichProfileWithHardwareAndWanLocked(currentProf.id, snapshot, effectiveWan, gatewaySig)
        savePersistedState()
        refreshSensorCoverage()
        return false
    }

    @Synchronized
    private fun enrichProfileWithHardwareAndWanLocked(
        profileId: String,
        snapshot: LocalNetworkSnapshot,
        wan: WanTelemetry,
        gatewaySig: GatewayHardwareSignature?
    ) {
        val cleanWanIp = if (NetworkContextManager.isValidPublicWanIp(wan.publicIp)) wan.publicIp.trim() else ""
        val cleanIsp = wan.isp.takeIf { it.isNotBlank() && it != "—" && !it.equals("Offline", true) }.orEmpty()
        val cleanAsn = NetworkContextManager.normalizeAsn(wan.asn)
        val wanPrefix = NetworkContextManager.extractWanIpPrefix16(cleanWanIp)

        _networkProfiles.update { list ->
            list.map { p ->
                if (p.id == profileId) {
                    val mergedVendor = gatewaySig?.vendor?.takeIf { it.isNotBlank() } ?: p.gatewayVendor
                    val mergedModel = gatewaySig?.modelHint?.takeIf { it.isNotBlank() } ?: p.gatewayModel
                    val mergedHwSig = gatewaySig?.compositeHardwareId?.takeIf { it.isNotBlank() } ?: p.gatewayHardwareSig
                    val mergedCert = gatewaySig?.tlsCertThumbprint?.takeIf { it.isNotBlank() } ?: p.gatewayCertThumbprint
                    val mergedAsn = cleanAsn.ifBlank { p.ispAsn }
                    val mergedIsp = cleanIsp.ifBlank { p.ispName }
                    val mergedWan = cleanWanIp.ifBlank { p.lastPublicIp }
                    val mergedPrefix = wanPrefix.ifBlank { p.wanIpPrefix }
                    val mergedHwSigObj = gatewaySig ?: if (mergedCert.isNotBlank() || mergedHwSig.isNotBlank() || mergedModel.isNotBlank()) {
                        GatewayHardwareSignature(
                            gatewayIp = snapshot.gatewayIp.ifBlank { p.gatewayIp },
                            vendor = mergedVendor,
                            modelHint = mergedModel,
                            httpTitle = if (mergedVendor.isBlank() && mergedModel.isBlank()) mergedHwSig else "",
                            tlsCertThumbprint = mergedCert
                        )
                    } else null
                    val updatedKey = NetworkContextManager.computeNetworkKey(snapshot, mergedWan, mergedHwSigObj, mergedAsn)

                    // Only upgrade generic auto-generated placeholder names (never overwrite user's custom name!)
                    val isGenericName = p.name.startsWith("Wi-Fi (") || p.name == "Wi-Fi mới" || p.name == "Hồ sơ Mạng mới"
                    val upgradedName = if (isGenericName && (mergedModel.isNotBlank() || mergedIsp.isNotBlank())) {
                        NetworkContextManager.suggestProfileName(snapshot, wan, gatewaySig)
                    } else p.name

                    p.copy(
                        name = upgradedName,
                        networkKey = updatedKey.ifBlank { p.networkKey },
                        lastPublicIp = mergedWan,
                        wanIpPrefix = mergedPrefix,
                        ispName = mergedIsp,
                        ispAsn = mergedAsn,
                        gatewayVendor = mergedVendor,
                        gatewayModel = mergedModel,
                        gatewayHardwareSig = mergedHwSig,
                        gatewayCertThumbprint = mergedCert,
                        lastActiveAtMs = System.currentTimeMillis()
                    )
                } else p
            }
        }
        activeProfile()?.let {
            _currentNetworkKey.value = it.networkKey
            _currentNetworkLabel.value = it.name
        }
    }

    @Synchronized
    fun reconcileActiveProfileWithWan(
        wan: WanTelemetry,
        snapshot: LocalNetworkSnapshot = _localNetwork.value,
        expectedEpoch: Long? = null
    ): Boolean = reconcileActiveProfileWithHardwareAndWan(
        gatewaySig = null,
        wan = wan,
        snapshot = snapshot,
        expectedEpoch = expectedEpoch
    )

    @Synchronized
    fun updateWanTelemetry(telemetry: WanTelemetry, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _wanTelemetry.value = telemetry
        refreshSensorCoverage()
    }

    @Synchronized
    fun updateWanTelemetryTransform(
        expectedEpoch: Long = -1L,
        transform: (WanTelemetry) -> WanTelemetry
    ): Boolean {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
        _wanTelemetry.value = transform(_wanTelemetry.value)
        refreshSensorCoverage()
        return true
    }

    @Synchronized
    fun updatePingTargets(targets: List<PingTargetStats>, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _pingTargets.value = targets
    }

    private fun normalizedValidMac(mac: String): String {
        val norm = mac.trim().uppercase().replace('-', ':')
        return if (norm.isNotBlank() &&
            norm != "00:00:00:00:00:00" &&
            norm != "02:00:00:00:00:00" &&
            norm != "FF:FF:FF:FF:FF:FF"
        ) norm else ""
    }

    @Synchronized
    fun upsertDevices(
        discovered: List<NetworkDevice>,
        markMissingOffline: Boolean = false,
        expectedEpoch: Long? = null
    ) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        val now = System.currentTimeMillis()
        val newlyDetectedRogues = mutableListOf<NetworkDevice>()
        val existingByKey = _devices.value.associateBy { it.uniqueKey }
        // Prefer online/most-recently-seen record when indexing by IP
        val existingByIp = LinkedHashMap<String, NetworkDevice>()
        for (dev in _devices.value.sortedWith(compareByDescending<NetworkDevice> { it.isOnline }.thenByDescending { it.lastSeenEpochMs })) {
            existingByIp.putIfAbsent(dev.ip, dev)
        }
        val hadBaseline = _devices.value.isNotEmpty()

        val mergedMap = LinkedHashMap<String, NetworkDevice>()
        for (old in _devices.value) {
            mergedMap[old.uniqueKey] = if (markMissingOffline) old.copy(isOnline = false) else old
        }

        for (item in discovered) {
            val byKey = existingByKey[item.uniqueKey]
            val itemMacNorm = normalizedValidMac(item.mac)
            val prev: NetworkDevice? = if (byKey != null) {
                byKey
            } else {
                val ipCandidate = existingByIp[item.ip]
                if (ipCandidate == null) {
                    null
                } else {
                    val prevMacNorm = normalizedValidMac(ipCandidate.mac)
                    if (itemMacNorm.isBlank() || prevMacNorm.isBlank() || itemMacNorm == prevMacNorm) {
                        ipCandidate
                    } else {
                        // D4: Both MACs are non-blank and DIFFERENT on same IP -> distinct device (DHCP reuse / spoof).
                        // Keep previous device marked offline and NEVER inherit its trusted flag!
                        mergedMap[ipCandidate.uniqueKey] = ipCandidate.copy(isOnline = false)
                        null
                    }
                }
            }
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
                val mergedGateway = prev.isGateway || item.isGateway
                val mergedLocal = prev.isLocalDevice || item.isLocalDevice
                val updated = item.copy(
                    mac = mergedMac,
                    hostname = mergedHost,
                    customLabel = prev.customLabel,
                    vendor = mergedVendor,
                    category = mergedCategory,
                    isGateway = mergedGateway,
                    isLocalDevice = mergedLocal,
                    rttMs = if (item.rttMs >= 0) item.rttMs else prev.rttMs,
                    webAdminPort = item.webAdminPort ?: prev.webAdminPort,
                    isTrusted = prev.isTrusted || mergedGateway || mergedLocal,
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
        ).take(MAX_DEVICES)

        for (rogue in newlyDetectedRogues) {
            addAlert(
                severity = AlertSeverity.HIGH,
                category = AlertCategory.ROGUE_DEVICE,
                title = "Thiết bị mới / chưa cấp phép vào mạng LAN",
                detail = "IP ${rogue.ip} • MAC ${rogue.mac.ifBlank { "chưa xác định từ Android" }} • Hãng: ${rogue.vendor} • Loại: ${rogue.category.labelVi}",
                sourceIp = rogue.ip,
                expectedEpoch = expectedEpoch ?: profileEpochSeq.get()
            )
        }
        savePersistedState()
        refreshSensorCoverage()
    }

    @Synchronized
    fun updateSingleDevice(ip: String, expectedEpoch: Long? = null, transform: (NetworkDevice) -> NetworkDevice) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
        _devices.update { list ->
            list.map { if (it.ip == ip) transform(it) else it }
        }
        savePersistedState()
    }

    @Synchronized
    fun setDeviceTrusted(ip: String, trusted: Boolean) {
        updateSingleDevice(ip) { it.copy(isTrusted = trusted) }
    }

    @Synchronized
    fun setDeviceLabel(ip: String, label: String, category: DeviceCategory) {
        updateSingleDevice(ip) { it.copy(customLabel = label.trim(), category = category) }
    }

    @Synchronized
    fun saveDeviceCredentials(creds: DeviceCredentials, expectedEpoch: Long = -1L): Boolean {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
        val profId = creds.networkProfileId.ifBlank { _activeProfileId.value }
        val scoped = creds.copy(networkProfileId = profId)
        val key = if (profId.isBlank()) scoped.ip else "$profId|${scoped.ip}"
        val nextMap = _credentials.value + (key to scoped)
        val saved = vault.saveDeviceCredentials(nextMap)
        if (saved) {
            _credentials.value = nextMap
        }
        return saved
    }

    fun getDeviceCredentials(ip: String): DeviceCredentials {
        val profId = _activeProfileId.value
        val map = _credentials.value
        if (profId.isNotBlank()) {
            map["$profId|$ip"]?.let { return it }
        }
        return map[ip] ?: DeviceCredentials(ip = ip, webAdminUrl = "http://$ip", networkProfileId = profId)
    }

    @Synchronized
    fun recordPacket(record: PacketRecord, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
        _totalPacketsInspected.update { it + 1 }
        if (record.action == PacketAction.BLOCKED) {
            _totalPacketsBlocked.update { it + 1 }
        }
        if (record.direction == TrafficDirection.OUTBOUND) {
            _totalBytesOut.update { it + record.sizeBytes }
        } else if (record.direction == TrafficDirection.INBOUND) {
            _totalBytesIn.update { it + record.sizeBytes }
        }
        if (packetRing.size >= MAX_PACKETS) {
            packetRing.removeLast()
        }
        packetRing.addFirst(record)

        val nowNs = System.nanoTime()
        val isUrgent = record.action == PacketAction.BLOCKED ||
            record.action == PacketAction.FLAGGED ||
            record.risk.weight >= RiskLevel.HIGH.weight
        if (isUrgent || lastPacketEmitNs == 0L || (nowNs - lastPacketEmitNs) >= PACKET_EMIT_INTERVAL_NS) {
            _packets.value = ArrayList(packetRing)
            lastPacketEmitNs = nowNs
            packetEmitPending = false
        } else if (!packetEmitPending) {
            packetEmitPending = true
            runCatching {
                packetFlushExecutor.schedule({ flushPendingPackets() }, PACKET_EMIT_INTERVAL_MS, TimeUnit.MILLISECONDS)
            }
        }
    }

    @Synchronized
    internal fun flushPendingPackets() {
        if (!packetEmitPending) return
        _packets.value = ArrayList(packetRing)
        lastPacketEmitNs = System.nanoTime()
        packetEmitPending = false
    }

    @Synchronized
    fun clearPackets() {
        packetRing.clear()
        lastPacketEmitNs = 0L
        packetEmitPending = false
        _packets.value = emptyList()
    }

    @Synchronized
    fun updateDlpStats(stats: List<DlpDestinationStat>, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
        _dlpStats.value = stats.sortedByDescending { it.bytesOut }.take(100)
    }

    @Synchronized
    fun appendTrafficSample(sample: TrafficSample, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
        _trafficHistory.update { list -> (list + sample).takeLast(45) }
    }

    @Synchronized
    fun addFirewallRule(
        type: RuleType,
        value: String,
        description: String,
        scopeToCurrentProfile: Boolean? = null,
        expectedEpoch: Long = -1L
    ): Boolean {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
        val clean = value.trim()
        if (!isValidFirewallRuleValue(type, clean)) return false
        if (_rules.value.size >= MAX_FIREWALL_RULES) return false
        val existing = _rules.value.any { it.type == type && it.value.equals(clean, ignoreCase = true) }
        if (existing) return false

        val isLanIpRule = type == RuleType.BLOCK_IP &&
            PacketCodec.isPrivateOrLanIp(clean.substringBefore("/"))
        val useProfileScope = (scopeToCurrentProfile ?: isLanIpRule) && _activeProfileId.value.isNotBlank()
        val rule = FirewallRule(
            id = "rule-${UUID.randomUUID().toString().take(8)}",
            type = type,
            value = clean,
            enabled = true,
            description = description.ifBlank { "${type.labelVi}: $clean" },
            profileId = if (useProfileScope) _activeProfileId.value else ""
        )
        if (useProfileScope) {
            profileLocalRules = (listOf(rule) + profileLocalRules).take(128)
        } else {
            globalRules = (listOf(rule) + globalRules).take(MAX_FIREWALL_RULES)
        }
        refreshCombinedRulesLocked()
        savePersistedState()
        return true
    }

    fun isValidFirewallRuleValue(type: RuleType, rawValue: String): Boolean =
        Companion.isValidFirewallRuleValue(type, rawValue)

    @Synchronized
    fun setFirewallRuleEnabled(id: String, enabled: Boolean, expectedEpoch: Long = -1L): Boolean {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
        var found = false
        var changed = false
        profileLocalRules = profileLocalRules.map {
            if (it.id == id) {
                found = true
                if (it.enabled != enabled) {
                    changed = true
                    it.copy(enabled = enabled)
                } else it
            } else it
        }
        globalRules = globalRules.map {
            if (it.id == id) {
                found = true
                if (it.enabled != enabled) {
                    changed = true
                    it.copy(enabled = enabled)
                } else it
            } else it
        }
        if (changed) {
            refreshCombinedRulesLocked()
            savePersistedState()
        }
        return found
    }

    @Synchronized
    fun toggleFirewallRule(id: String) {
        profileLocalRules = profileLocalRules.map { if (it.id == id) it.copy(enabled = !it.enabled) else it }
        globalRules = globalRules.map { if (it.id == id) it.copy(enabled = !it.enabled) else it }
        refreshCombinedRulesLocked()
        savePersistedState()
    }

    @Synchronized
    fun deleteFirewallRule(id: String) {
        profileLocalRules = profileLocalRules.filterNot { it.id == id }
        globalRules = globalRules.filterNot { it.id == id }
        refreshCombinedRulesLocked()
        savePersistedState()
    }

    @Synchronized
    fun incrementRuleHit(id: String, expectedEpoch: Long = -1L) {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
        profileLocalRules = profileLocalRules.map { if (it.id == id) it.copy(hitCount = it.hitCount + 1) else it }
        globalRules = globalRules.map { if (it.id == id) it.copy(hitCount = it.hitCount + 1) else it }
        refreshCombinedRulesLocked()
    }

    @Synchronized
    fun addAlert(
        severity: AlertSeverity,
        category: AlertCategory,
        title: String,
        detail: String,
        sourceIp: String = "",
        targetIp: String = "",
        expectedEpoch: Long? = null
    ) {
        if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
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
            targetIp = targetIp,
            profileId = _activeProfileId.value
        )
        _alerts.update { listOf(alert) + it.take(299) }
        savePersistedState()
    }

    @Synchronized
    fun acknowledgeAllAlerts() {
        _alerts.update { list -> list.map { it.copy(acknowledged = true) } }
        savePersistedState()
    }

    @Synchronized
    fun clearAlerts() {
        _alerts.value = emptyList()
        onCancelAlertNotifications()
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
        private const val MAX_DEVICES = 256
        private const val MAX_FIREWALL_RULES = 256
        private const val MAX_NETWORK_PROFILES = 24
        private const val MAX_CONFIG_BACKUP_BYTES = 64 * 1024
        private const val PACKET_EMIT_INTERVAL_MS = 200L
        private const val PACKET_EMIT_INTERVAL_NS = PACKET_EMIT_INTERVAL_MS * 1_000_000L

        private val PORT_TOKEN_REGEX = Regex("^\\d{1,5}(-\\d{1,5})?$")
        private val STRICT_RFC_DOMAIN_REGEX = Regex(
            "^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{1,59})$"
        )

        /**
         * D6: Unified firewall rule validator aligned across Android DPI (`FirewallDlpEngine`),
         * UI (`PacketDpiScreen`), and VPS Hub (`vps-server/server.py`).
         */
        fun isValidFirewallRuleValue(type: RuleType, rawValue: String): Boolean {
            val clean = rawValue.trim()
            if (clean.isEmpty() || clean.length > 253 || clean.any { it.code < 0x20 || it.code == 0x7F }) {
                return false
            }
            return when (type) {
                RuleType.BLOCK_PORT -> {
                    val tokens = clean.split(',', ';')
                    if (tokens.isEmpty() || tokens.size > 32) return false
                    tokens.all { rawTok ->
                        val tok = rawTok.trim()
                        if (tok.isEmpty() || !PORT_TOKEN_REGEX.matches(tok)) return false
                        if (tok.contains('-')) {
                            val lo = tok.substringBefore('-').toIntOrNull() ?: return false
                            val hi = tok.substringAfter('-').toIntOrNull() ?: return false
                            lo in 1..65535 && hi in 1..65535 && lo <= hi
                        } else {
                            val p = tok.toIntOrNull() ?: return false
                            p in 1..65535
                        }
                    }
                }
                RuleType.BLOCK_IP -> {
                    if (clean.any { it.isWhitespace() }) return false
                    val parts = clean.split("/")
                    if (parts.size > 2) return false
                    val ipBytes = PacketCodec.parseIpv4Bytes(parts[0]) ?: return false
                    if ((ipBytes[0].toInt() and 0xFF) == 0) return false
                    if (parts.size == 2) {
                        val prefix = parts[1].toIntOrNull() ?: return false
                        prefix in 8..32
                    } else {
                        true
                    }
                }
                RuleType.BLOCK_DOMAIN -> {
                    if (clean.any { it.isWhitespace() } || clean.contains("://")) return false
                    val domainCore = if (clean.startsWith("*.")) clean.substring(2) else clean
                    if (domainCore.isEmpty() || domainCore.contains('*')) return false
                    STRICT_RFC_DOMAIN_REGEX.matches(domainCore)
                }
            }
        }

        internal fun truncateToMaxUtf8Bytes(raw: String, maxBytes: Int): String {
            val bytes = raw.toByteArray(Charsets.UTF_8)
            if (bytes.size <= maxBytes) return raw
            var len = maxBytes
            // Walk back to UTF-8 character boundary so we never split a multi-byte sequence
            while (len > 0 && (bytes[len].toInt() and 0xC0) == 0x80) {
                len--
            }
            return String(bytes, 0, len, Charsets.UTF_8)
        }

        /**
         * Pure helper: retains ONLY alerts belonging to [profileId] (or legacy un-stamped alerts with blank profileId).
         */
        fun filterAlertsForProfile(alerts: List<SecurityAlert>, profileId: String): List<SecurityAlert> {
            if (profileId.isBlank()) return alerts.filter { it.profileId.isBlank() }
            return alerts.filter { it.profileId.isBlank() || it.profileId == profileId }
        }

        /**
         * Pure helper: strict CompanySiteProfile matcher that vetoes SSID/BSSID conflicts
         * even when two networks share an identical gateway IP (e.g. 192.168.1.1).
         */
        fun matchesCompanySiteStrict(site: CompanySiteProfile, snapshot: LocalNetworkSnapshot): Boolean {
            if (!snapshot.isConnected || snapshot.transportType.equals("CELLULAR", ignoreCase = true)) return false
            val liveSsid = snapshot.wifiSsid.trim().takeUnless { it.equals("<unknown ssid>", ignoreCase = true) }.orEmpty()
            val liveBssid = snapshot.wifiBssid.trim()

            val ssidConflict = site.expectedSsid.isNotBlank() && liveSsid.isNotBlank() &&
                !site.expectedSsid.equals(liveSsid, ignoreCase = true)
            val bssidConflict = site.expectedBssid.isNotBlank() && liveBssid.isNotBlank() &&
                !site.expectedBssid.equals(liveBssid, ignoreCase = true)
            if (ssidConflict || bssidConflict) return false

            return (site.expectedBssid.isNotBlank() && site.expectedBssid.equals(liveBssid, ignoreCase = true)) ||
                (site.expectedSsid.isNotBlank() && site.expectedSsid.equals(liveSsid, ignoreCase = true)) ||
                (site.expectedGatewayIp.isNotBlank() && site.expectedGatewayIp == snapshot.gatewayIp &&
                    (site.expectedSubnetCidr.isBlank() || site.expectedSubnetCidr == snapshot.subnetCidr) &&
                    (site.expectedSsid.isBlank() || liveSsid.isBlank()))
        }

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
