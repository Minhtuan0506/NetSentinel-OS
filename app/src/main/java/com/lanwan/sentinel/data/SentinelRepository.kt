package com.lanwan.sentinel.data

import android.content.Context
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
import com.lanwan.sentinel.engine.soc.ThreatCorrelationEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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
    val pendingHighRiskCommands: List<AiAppCommand> = emptyList(),
    val watchdogDesiredEnabled: Boolean = true,
    val autonomyV31Bootstrapped: Boolean = false
)

class SentinelRepository internal constructor(
    private val stateDir: File,
    val vault: CredentialVault,
    private val onCancelAlertNotifications: () -> Unit = {},
    private val stateStore: SentinelStateStore? = null,
    fastPrefs: SentinelFastPrefs? = null
) {

    constructor(context: Context) : this(
        stateDir = context.filesDir,
        vault = CredentialVault(context),
        onCancelAlertNotifications = {
            try {
                BackgroundWatchdogService.cancelAllAlertNotifications(context)
            } catch (_: Throwable) {
            }
        },
        stateStore = SentinelSqliteStore(context),
        fastPrefs = AndroidFastPrefs(context)
    ) {
        com.lanwan.sentinel.engine.mgmt.SshClientManager.configurePinStore(vault)
        com.lanwan.sentinel.engine.mgmt.LanTlsPinning.configurePinStore(vault)
    }

    private val effectiveFastPrefs: SentinelFastPrefs =
        fastPrefs ?: FileFastPrefs(File(stateDir, "sentinel_fast_prefs.properties"))
    private val hadFastPrefsAtInit: Boolean = effectiveFastPrefs.hasSavedValues()
    private val fastPrefLock = Any()

    private val json = Json {
        prettyPrint = false
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    private val repoIoScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val hydrationReady = CompletableDeferred<Unit>()
    private val hydrationStateLoaded = AtomicBoolean(stateStore == null)

    // Single-threaded background persistence queue with latest-state coalescing (0ms Main-thread UI jank!)
    private val persistExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "NetSentinel-PersistIO").apply { isDaemon = true }
    }
    private val packetFlushExecutor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "NetSentinel-PktFlush").apply { isDaemon = true }
    }
    private val pendingPersistState = AtomicReference<PersistedState?>(null)
    private val pendingPersistSnapshot = AtomicReference<SentinelStateSnapshot?>(null)
    private val pendingDomainStatsPersist = AtomicReference<Pair<String, List<DomainTrafficStat>>?>(null)
    private val pendingAiActionsByProfile = ConcurrentHashMap<String, List<AiAutoActionRecord>>()
    private val pendingAiProposalsByProfile = ConcurrentHashMap<String, List<AiRepairProposal>>()
    private val pendingBaselinesByProfile = ConcurrentHashMap<String, ProfileBaseline>()
    private val pendingPlaybooksByProfile = ConcurrentHashMap<String, List<AutomationPlaybook>>()
    private val pendingPlaybookRunsByProfile = ConcurrentHashMap<String, List<PlaybookRunRecord>>()
    private val pendingShieldPacksByProfile = ConcurrentHashMap<String, Set<ShieldPackId>>()
    private val vaultIoLock = Any()
    @Volatile
    private var lastDomainStatsPersistMs: Long = 0L
    @Volatile
    private var legacyJsonAutonomyBootstrapped: Boolean = false

    // Dedicated packet-only ring buffer & lock-free rule-hit accumulator (never contend with repo lock!)
    private val packetRingLock = Any()
    private val packetRing = ArrayDeque<PacketRecord>(MAX_PACKETS)
    private var lastPacketEmitNs: Long = 0L
    private var packetEmitPending: Boolean = false
    private var packetClearSeq: Long = 0L
    private val pendingRuleHits = ConcurrentHashMap<String, AtomicLong>()
    private val ruleHitFlushScheduled = AtomicBoolean(false)

    private val fastPrefDirtyFlagSecure = AtomicBoolean(false)
    private val fastPrefDirtyDarkTheme = AtomicBoolean(false)
    private val fastPrefDirtyAppMode = AtomicBoolean(false)
    private val fastPrefDirtyVpnMode = AtomicBoolean(false)
    private val fastPrefDirtyAutoBlockIoc = AtomicBoolean(false)

    private val stateFile: File
        get() = File(stateDir, "sentinel_state_v2.json")

    val sessionId: String = UUID.randomUUID().toString()

    private val packetIdSeq = AtomicLong(1L)
    private val profileEpochSeq = AtomicLong(1L)
    val rulesPolicyVersion = AtomicLong(1L)

    // Global baseline firewall rules (portable across networks); per-profile LAN IP rules live inside NetworkProfile.
    @Volatile
    private var globalRules: List<FirewallRule> = defaultRules()

    @Volatile
    private var profileLocalRules: List<FirewallRule> = emptyList()

    private val activeShieldPacksByProfile = LinkedHashMap<String, Set<ShieldPackId>>()
    private val baselinesByProfile = LinkedHashMap<String, ProfileBaseline>()
    private val playbooksByProfile = LinkedHashMap<String, List<AutomationPlaybook>>()
    private val playbookRunsByProfile = LinkedHashMap<String, List<PlaybookRunRecord>>()
    private val domainStatsByProfile = LinkedHashMap<String, List<DomainTrafficStat>>()
    private val aiAutoActionsByProfile = LinkedHashMap<String, List<AiAutoActionRecord>>()
    private val aiProposalsByProfile = LinkedHashMap<String, List<AiRepairProposal>>()
    private var activeProfileAllProposals: List<AiRepairProposal> = emptyList()
    private var activeLastAutonomousCycleMs: Long = 0L
    private var activeLastAutonomousMode: String = ""
    private var activeLastAutonomousSummaryVi: String = ""
    private var activeLastObservedFingerprint: String = ""
    private val vpsSyncRevision = AtomicLong(0L)
    private val kvMetaCache = LinkedHashMap<String, String>()

    private val _isHydrated = MutableStateFlow(false)
    val isHydrated: StateFlow<Boolean> = _isHydrated.asStateFlow()

    private val _legacyMigrationWarning = MutableStateFlow<String?>(null)
    val legacyMigrationWarning: StateFlow<String?> = _legacyMigrationWarning.asStateFlow()

    private val _vaultHealthWarning = MutableStateFlow("")
    val vaultHealthWarning: StateFlow<String> = _vaultHealthWarning.asStateFlow()

    private val _aiHubConfig = MutableStateFlow(AiHubMigrationHelper.migrateFromLegacy(null))
    val aiHubConfig: StateFlow<AiHubConfig> = _aiHubConfig.asStateFlow()

    private val _activeShieldPacks = MutableStateFlow<Set<ShieldPackId>>(emptySet())
    val activeShieldPacks: StateFlow<Set<ShieldPackId>> = _activeShieldPacks.asStateFlow()

    private val _domainStats = MutableStateFlow<List<DomainTrafficStat>>(emptyList())
    val domainStats: StateFlow<List<DomainTrafficStat>> = _domainStats.asStateFlow()

    private val _playbooks = MutableStateFlow<List<AutomationPlaybook>>(emptyList())
    val playbooks: StateFlow<List<AutomationPlaybook>> = _playbooks.asStateFlow()

    private val _playbookRuns = MutableStateFlow<List<PlaybookRunRecord>>(emptyList())
    val playbookRuns: StateFlow<List<PlaybookRunRecord>> = _playbookRuns.asStateFlow()

    private val _profileBaseline = MutableStateFlow<ProfileBaseline?>(null)
    val profileBaseline: StateFlow<ProfileBaseline?> = _profileBaseline.asStateFlow()

    private val _fleetIocs = MutableStateFlow<List<FleetIocNotice>>(emptyList())
    val fleetIocs: StateFlow<List<FleetIocNotice>> = _fleetIocs.asStateFlow()

    private val _autoBlockFleetIocs = MutableStateFlow(false)
    val autoBlockFleetIocs: StateFlow<Boolean> = _autoBlockFleetIocs.asStateFlow()

    private val _lastActiveVpnMode = MutableStateFlow(VpnInspectionMode.FULL_DPI)
    val lastActiveVpnMode: StateFlow<VpnInspectionMode> = _lastActiveVpnMode.asStateFlow()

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

    private val _watchdogDesiredEnabled = MutableStateFlow(true)
    val watchdogDesiredEnabled: StateFlow<Boolean> = _watchdogDesiredEnabled.asStateFlow()

    private val _aiAutoActions = MutableStateFlow<List<AiAutoActionRecord>>(emptyList())
    val aiAutoActions: StateFlow<List<AiAutoActionRecord>> = _aiAutoActions.asStateFlow()

    private val _aiProposals = MutableStateFlow<List<AiRepairProposal>>(emptyList())
    val aiProposals: StateFlow<List<AiRepairProposal>> = _aiProposals.asStateFlow()

    private val _autonomyRuntimeStatus = MutableStateFlow(AiAutonomyRuntimeStatus())
    val autonomyRuntimeStatus: StateFlow<AiAutonomyRuntimeStatus> = _autonomyRuntimeStatus.asStateFlow()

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
        val initialFast = effectiveFastPrefs.read()
        _flagSecureEnabled.value = initialFast.flagSecureEnabled
        _darkTheme.value = initialFast.darkTheme
        _appMode.value = initialFast.appExperienceMode
        _vpnMode.value = initialFast.lastActiveVpnMode
        _lastActiveVpnMode.value = initialFast.lastActiveVpnMode
        _autoBlockFleetIocs.value = initialFast.autoBlockFleetIocs

        if (stateStore != null) {
            repoIoScope.launch {
                try {
                    hydrateFromStateStore(stateStore)
                } finally {
                    hydrationStateLoaded.set(true)
                    _isHydrated.value = true
                    hydrationReady.complete(Unit)
                    refreshSensorCoverage()
                }
            }
        } else {
            loadPersistedState()
            hydrationStateLoaded.set(true)
            _isHydrated.value = true
            hydrationReady.complete(Unit)
            refreshSensorCoverage()
        }
    }

    suspend fun awaitHydrated() {
        hydrationReady.await()
    }

    internal fun awaitHydratedSync() {
        if (!hydrationReady.isCompleted) {
            runBlocking { hydrationReady.await() }
        }
    }

    private fun writeFastPrefsFromLiveState() {
        effectiveFastPrefs.write(
            FastPrefsSnapshot(
                flagSecureEnabled = _flagSecureEnabled.value,
                darkTheme = _darkTheme.value,
                appExperienceMode = _appMode.value,
                lastActiveVpnMode = _lastActiveVpnMode.value,
                autoBlockFleetIocs = _autoBlockFleetIocs.value
            )
        )
    }

    private fun refreshVaultHealthWarning() {
        val parts = listOfNotNull(
            vault.degradedWarningSummary().takeIf { it.isNotBlank() },
            (stateStore as? SentinelSqliteStore)?.lastCorruptionRecoveryNote?.takeIf { it.isNotBlank() }
        )
        _vaultHealthWarning.value = parts.joinToString(" | ")
    }

    fun resetCorruptedVaultFile(fileName: String): Boolean {
        val ok = synchronized(vaultIoLock) {
            vault.resetCorruptedFile(fileName)
        }
        refreshVaultHealthWarning()
        return ok
    }

    private fun hydrateFromStateStore(store: SentinelStateStore) {
        val loadedHub: AiHubConfig
        val loadedAiLegacy: AiProviderConfig
        val loadedRouters: List<RouterProfile>
        val loadedCreds: Map<String, DeviceCredentials>
        val loadedVps: VpsSyncConfig
        synchronized(vaultIoLock) {
            loadedHub = vault.loadAiHubConfig()
            loadedAiLegacy = vault.loadAiProvider()
            loadedRouters = vault.loadRouters()
            loadedCreds = vault.loadDeviceCredentials()
            loadedVps = vault.loadVpsConfig()
        }

        val migrationResult = runCatching {
            LegacyJsonMigrator.migrateIfNeeded(stateFile, store)
        }.getOrElse { e ->
            LegacyJsonMigrator.MigrationResult.CorruptOrFailed(
                reason = e.message ?: "Legacy JSON migration error",
                cause = e
            )
        }
        val corruptReason = when (migrationResult) {
            is LegacyJsonMigrator.MigrationResult.CorruptOrFailed -> migrationResult.reason
            is LegacyJsonMigrator.MigrationResult.VerificationFailed ->
                "Migration count mismatch: expected=${migrationResult.expected}, actual=${migrationResult.actual}"
            else -> null
        }
        val snapshot = runCatching { store.loadSnapshot() }.getOrElse { SentinelStateSnapshot() }

        synchronized(this) {
            val reconciledHub = if (!loadedHub.isConfigured && loadedAiLegacy.isConfigured) {
                AiHubMigrationHelper.migrateFromLegacy(loadedAiLegacy)
            } else {
                loadedHub
            }
            val reconciledLegacy = if (reconciledHub.isConfigured && !loadedAiLegacy.isConfigured) {
                AiHubMigrationHelper.toLegacyConfig(reconciledHub, loadedAiLegacy)
            } else {
                loadedAiLegacy
            }
            _aiHubConfig.value = reconciledHub
            _aiConfig.value = reconciledLegacy
            _routers.value = loadedRouters
            _credentials.value = loadedCreds
            _vpsConfig.value = loadedVps

            val hasPriorPersistedState = store.hasAnyProfiles() || store.hasPersistedGlobalPrefs()
            val prefs = snapshot.globalPrefs
            _sites.value = prefs.sites
            _activeSiteId.value = prefs.activeSiteId
            _dlpThresholdMb.value = prefs.dlpThresholdMb.coerceIn(1, 2048)
            _biometricLockEnabled.value = prefs.biometricLockEnabled
            _aiAdvancedSettings.value = prefs.aiAdvancedSettings
            _autoProfileSwitchEnabled.value = prefs.autoProfileSwitchEnabled
            _currentNetworkKey.value = prefs.currentNetworkKey
            _currentNetworkLabel.value = prefs.currentNetworkLabel
            _fleetIocs.value = prefs.fleetIocs
            vpsSyncRevision.set(prefs.vpsSyncRevision)
            kvMetaCache.clear()
            kvMetaCache.putAll(snapshot.kvMeta)

            var bootstrapApplied = false
            if (kvMetaCache[KEY_AUTONOMY_V31_BOOTSTRAPPED] != "1") {
                if (hasPriorPersistedState) {
                    val optedOut = prefs.aiAdvancedSettings.authorityLevel == AiAuthorityLevel.ADVISORY_ONLY ||
                        !prefs.aiAutoObserver.aiAutoFixSafeEnabled
                    if (optedOut) {
                        _aiAutoObserver.value = prefs.aiAutoObserver.copy(enabled = false)
                        _watchdogDesiredEnabled.value = false
                    } else {
                        _aiAutoObserver.value = prefs.aiAutoObserver.copy(
                            enabled = true,
                            aiAutoFixSafeEnabled = true,
                            autonomousStartupSweepEnabled = true
                        )
                        _watchdogDesiredEnabled.value = true
                    }
                } else {
                    _aiAutoObserver.value = AiAutoObserverConfig(
                        enabled = true,
                        aiAutoFixSafeEnabled = true,
                        autonomousStartupSweepEnabled = true
                    )
                    _watchdogDesiredEnabled.value = true
                }
                kvMetaCache[KEY_AUTONOMY_V31_BOOTSTRAPPED] = "1"
                bootstrapApplied = true
            } else {
                _aiAutoObserver.value = prefs.aiAutoObserver
                _watchdogDesiredEnabled.value = prefs.watchdogDesiredEnabled
            }

            when {
                corruptReason != null -> {
                    val bounded = corruptReason.take(500)
                    kvMetaCache[META_LEGACY_V2_CORRUPT_WARNING] = bounded
                    _legacyMigrationWarning.value = bounded
                }
                migrationResult is LegacyJsonMigrator.MigrationResult.Migrated -> {
                    kvMetaCache.remove(META_LEGACY_V2_CORRUPT_WARNING)
                    _legacyMigrationWarning.value = null
                }
                else -> {
                    _legacyMigrationWarning.value = kvMetaCache[META_LEGACY_V2_CORRUPT_WARNING]
                }
            }

            val anyFastPrefDirty = synchronized(fastPrefLock) {
                val dirtyAny = fastPrefDirtyFlagSecure.get() ||
                    fastPrefDirtyDarkTheme.get() ||
                    fastPrefDirtyAppMode.get() ||
                    fastPrefDirtyVpnMode.get() ||
                    fastPrefDirtyAutoBlockIoc.get()
                if (!hadFastPrefsAtInit || dirtyAny) {
                    if (!hadFastPrefsAtInit) {
                        if (!fastPrefDirtyFlagSecure.get()) _flagSecureEnabled.value = prefs.flagSecureEnabled
                        if (!fastPrefDirtyDarkTheme.get()) _darkTheme.value = prefs.darkTheme
                        if (!fastPrefDirtyAppMode.get()) _appMode.value = prefs.appMode
                        if (!fastPrefDirtyVpnMode.get()) {
                            _vpnMode.value = prefs.vpnMode
                            _lastActiveVpnMode.value = prefs.lastActiveVpnMode
                        }
                        if (!fastPrefDirtyAutoBlockIoc.get()) _autoBlockFleetIocs.value = prefs.autoBlockFleetIocs
                    }
                    writeFastPrefsFromLiveState()
                }
                hydrationStateLoaded.set(true)
                dirtyAny
            }

            globalRules = snapshot.globalRules.ifEmpty { defaultRules() }

            activeShieldPacksByProfile.clear()
            activeShieldPacksByProfile.putAll(snapshot.activeShieldPacksByProfile)
            baselinesByProfile.clear()
            baselinesByProfile.putAll(snapshot.baselinesByProfile)
            playbooksByProfile.clear()
            playbooksByProfile.putAll(snapshot.playbooksByProfile)
            playbookRunsByProfile.clear()
            playbookRunsByProfile.putAll(snapshot.playbookRunsByProfile)
            domainStatsByProfile.clear()
            domainStatsByProfile.putAll(snapshot.domainStatsByProfile)
            aiAutoActionsByProfile.clear()
            snapshot.aiAutoActionsByProfile.forEach { (pid, list) ->
                aiAutoActionsByProfile[pid] = sanitizeAutoActionsForStorage(pid, list)
            }
            aiProposalsByProfile.clear()
            snapshot.aiProposalsByProfile.forEach { (pid, list) ->
                val clean = sanitizeProposalsForStorage(pid, list)
                if (clean.isNotEmpty()) aiProposalsByProfile[pid] = clean
            }

            var seededFallbackProfile = false
            if (snapshot.profiles.isNotEmpty()) {
                val cleanProfiles = snapshot.profiles
                    .take(MAX_NETWORK_PROFILES)
                    .map { prof ->
                        val mergedActions = aiAutoActionsByProfile[prof.id]
                            ?: sanitizeAutoActionsForStorage(prof.id, prof.aiAutoActions)
                        val mergedProposals = aiProposalsByProfile[prof.id]
                            ?: sanitizeProposalsForStorage(prof.id, prof.aiProposals)
                        if (mergedActions.isNotEmpty()) aiAutoActionsByProfile[prof.id] = mergedActions
                        if (mergedProposals.isNotEmpty()) aiProposalsByProfile[prof.id] = mergedProposals
                        prof.copy(
                            pendingHighRiskCommands = emptyList(),
                            aiAutoActions = mergedActions,
                            aiProposals = mergedProposals
                        )
                    }
                cleanProfiles.forEach { p ->
                    if (playbooksByProfile[p.id].isNullOrEmpty()) {
                        playbooksByProfile[p.id] = defaultPlaybooksForProfile(p.id)
                    }
                }
                val evictedOnHydrate = setBoundedNetworkProfilesLocked(cleanProfiles)
                schedulePinCleanupForProfiles(evictedOnHydrate)
                val active = cleanProfiles.firstOrNull { it.id == prefs.activeProfileId }
                if (active != null) {
                    applyProfileToLiveStateLocked(active, bumpEpoch = false)
                } else {
                    _pendingHighRiskCommands.value = emptyList()
                    _aiAutoActions.value = emptyList()
                    activeProfileAllProposals = emptyList()
                    _aiProposals.value = emptyList()
                    activeLastAutonomousCycleMs = 0L
                    activeLastAutonomousMode = ""
                    activeLastAutonomousSummaryVi = ""
                    activeLastObservedFingerprint = ""
                    rulesPolicyVersion.incrementAndGet()
                    refreshAutonomyRuntimeCountsLocked()
                    refreshCombinedRulesLocked()
                }
            } else if (corruptReason != null) {
                val recoveryAlert = SecurityAlert(
                    id = "alert-legacy-corrupt-recovery",
                    timestampMs = System.currentTimeMillis(),
                    severity = AlertSeverity.WARNING,
                    category = AlertCategory.SYSLOG_SECURITY,
                    title = "Phục hồi hồ sơ mặc định do dữ liệu v2 bị hỏng",
                    detail = "Không thể đọc sentinel_state_v2.json (${corruptReason.take(200)}). Đã giữ nguyên file gốc và tạo hồ sơ mặc định an toàn.",
                    profileId = DEFAULT_RECOVERY_PROFILE_ID
                )
                val fallbackProfile = NetworkProfile(
                    id = DEFAULT_RECOVERY_PROFILE_ID,
                    name = "Mạng mặc định",
                    transportType = "CUSTOM",
                    networkKey = "",
                    autoMatched = false,
                    alerts = listOf(recoveryAlert)
                )
                playbooksByProfile[fallbackProfile.id] = defaultPlaybooksForProfile(fallbackProfile.id)
                _networkProfiles.value = listOf(fallbackProfile)
                applyProfileToLiveStateLocked(fallbackProfile, bumpEpoch = false)
                seededFallbackProfile = true
            } else {
                _pendingHighRiskCommands.value = emptyList()
                _aiAutoActions.value = emptyList()
                activeProfileAllProposals = emptyList()
                _aiProposals.value = emptyList()
                activeLastAutonomousCycleMs = 0L
                activeLastAutonomousMode = ""
                activeLastAutonomousSummaryVi = ""
                activeLastObservedFingerprint = ""
                rulesPolicyVersion.incrementAndGet()
                refreshAutonomyRuntimeCountsLocked()
                refreshCombinedRulesLocked()
            }

            if (bootstrapApplied || anyFastPrefDirty || corruptReason != null || seededFallbackProfile) {
                // Commit synchronously inside hydration IO thread so bootstrap flag & migrated prefs are durable before awaitHydrated() completes.
                runCatching { store.saveSnapshot(buildCurrentSnapshotLocked()) }
            }
        }
        refreshVaultHealthWarning()
    }

    fun currentProfileEpoch(): Long = profileEpochSeq.get()

    fun currentRulesPolicyVersion(): Long = rulesPolicyVersion.get()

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
        val loadedHub: AiHubConfig
        val loadedLegacy: AiProviderConfig
        val loadedRouters: List<RouterProfile>
        val loadedCreds: Map<String, DeviceCredentials>
        val loadedVps: VpsSyncConfig
        synchronized(vaultIoLock) {
            loadedHub = vault.loadAiHubConfig()
            loadedLegacy = vault.loadAiProvider()
            loadedRouters = vault.loadRouters()
            loadedCreds = vault.loadDeviceCredentials()
            loadedVps = vault.loadVpsConfig()
        }
        val reconciledHub = if (!loadedHub.isConfigured && loadedLegacy.isConfigured) {
            AiHubMigrationHelper.migrateFromLegacy(loadedLegacy)
        } else {
            loadedHub
        }
        val reconciledLegacy = if (reconciledHub.isConfigured && !loadedLegacy.isConfigured) {
            AiHubMigrationHelper.toLegacyConfig(reconciledHub, loadedLegacy)
        } else {
            loadedLegacy
        }
        _aiHubConfig.value = reconciledHub
        _aiConfig.value = reconciledLegacy
        _routers.value = loadedRouters
        _credentials.value = loadedCreds
        _vpsConfig.value = loadedVps

        try {
            if (!stateFile.exists()) {
                legacyJsonAutonomyBootstrapped = true
                refreshAutonomyRuntimeCountsLocked()
                return
            }
            val text = stateFile.readText()
            if (text.isBlank()) {
                legacyJsonAutonomyBootstrapped = true
                refreshAutonomyRuntimeCountsLocked()
                return
            }
            val state = json.decodeFromString<PersistedState>(text)

            // Global app preferences
            _sites.value = state.sites
            _activeSiteId.value = state.activeSiteId
            _dlpThresholdMb.value = state.dlpThresholdMb.coerceIn(1, 2048)
            _darkTheme.value = state.darkTheme
            _flagSecureEnabled.value = state.flagSecureEnabled
            _biometricLockEnabled.value = state.biometricLockEnabled
            _aiAdvancedSettings.value = state.aiAdvancedSettings
            _autoProfileSwitchEnabled.value = state.autoProfileSwitchEnabled
            _appMode.value = state.appMode
            _vpnMode.value = state.vpnMode
            _lastActiveVpnMode.value = state.vpnMode
            if (!state.autonomyV31Bootstrapped) {
                val optedOut = state.aiAdvancedSettings.authorityLevel == AiAuthorityLevel.ADVISORY_ONLY ||
                    !state.aiAutoObserver.aiAutoFixSafeEnabled
                if (optedOut) {
                    _aiAutoObserver.value = state.aiAutoObserver.copy(enabled = false)
                    _watchdogDesiredEnabled.value = false
                } else {
                    _aiAutoObserver.value = state.aiAutoObserver.copy(
                        enabled = true,
                        aiAutoFixSafeEnabled = true,
                        autonomousStartupSweepEnabled = true
                    )
                    _watchdogDesiredEnabled.value = true
                }
                legacyJsonAutonomyBootstrapped = true
            } else {
                _aiAutoObserver.value = state.aiAutoObserver
                _watchdogDesiredEnabled.value = state.watchdogDesiredEnabled
                legacyJsonAutonomyBootstrapped = true
            }
            writeFastPrefsFromLiveState()

            val loadedGlobal = state.rules.filter { it.profileId.isBlank() }
            globalRules = loadedGlobal.ifEmpty { defaultRules() }

            if (state.networkProfiles.isNotEmpty()) {
                // Native v2.0 Network Profiles state: strip persisted pendingHighRiskCommands and high-impact proposals on cold start
                // so commands from a previous process NEVER collide with profileEpochSeq == 1L after restart.
                val loadedProfiles = state.networkProfiles
                    .take(MAX_NETWORK_PROFILES)
                    .map { prof ->
                        val cleanActions = sanitizeAutoActionsForStorage(prof.id, prof.aiAutoActions)
                        val cleanProposals = sanitizeProposalsForStorage(prof.id, prof.aiProposals)
                        if (cleanActions.isNotEmpty()) aiAutoActionsByProfile[prof.id] = cleanActions
                        if (cleanProposals.isNotEmpty()) aiProposalsByProfile[prof.id] = cleanProposals
                        prof.copy(
                            pendingHighRiskCommands = emptyList(),
                            aiAutoActions = cleanActions,
                            aiProposals = cleanProposals
                        )
                    }
                setBoundedNetworkProfilesLocked(loadedProfiles)
                _networkProfiles.value.forEach { p ->
                    if (playbooksByProfile[p.id].isNullOrEmpty()) {
                        playbooksByProfile[p.id] = defaultPlaybooksForProfile(p.id)
                    }
                }
                val active = _networkProfiles.value.firstOrNull { it.id == state.activeProfileId }
                if (active != null) {
                    applyProfileToLiveStateLocked(active, bumpEpoch = false)
                } else {
                    _pendingHighRiskCommands.value = emptyList()
                    _aiAutoActions.value = emptyList()
                    activeProfileAllProposals = emptyList()
                    _aiProposals.value = emptyList()
                    rulesPolicyVersion.incrementAndGet()
                    refreshAutonomyRuntimeCountsLocked()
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
                    setBoundedNetworkProfilesLocked(migrated)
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
                    setBoundedNetworkProfilesLocked(migrated)
                    clearLivePerProfileStateLocked(bumpEpoch = false)
                    refreshCombinedRulesLocked()
                } else {
                    setBoundedNetworkProfilesLocked(migrated)
                    rulesPolicyVersion.incrementAndGet()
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
            rulesPolicyVersion.incrementAndGet()
            refreshCombinedRulesLocked()
        }
        refreshVaultHealthWarning()
    }

    private fun inferTransportFromKey(key: String): String = when {
        key.startsWith("cellular") -> "CELLULAR"
        key.startsWith("eth|") -> "ETHERNET"
        key.startsWith("wifi") -> "WI-FI"
        else -> "CUSTOM"
    }

    @Synchronized
    private fun syncLiveStateIntoActiveProfileLocked() {
        flushRuleHitsNow()
        val activeId = _activeProfileId.value
        if (activeId.isBlank()) return
        val now = System.currentTimeMillis()
        activeShieldPacksByProfile[activeId] = _activeShieldPacks.value.toSet()
        _profileBaseline.value?.let { baselinesByProfile[activeId] = it }
        if (_playbooks.value.isNotEmpty()) {
            playbooksByProfile[activeId] = _playbooks.value.toList()
        }
        playbookRunsByProfile[activeId] = _playbookRuns.value.take(200)
        if (_domainStats.value.isNotEmpty()) {
            domainStatsByProfile[activeId] = _domainStats.value.take(500)
        }
        val nonHighImpactProposals = sanitizeProposalsForStorage(activeId, activeProfileAllProposals)
        val boundedActions = sanitizeAutoActionsForStorage(activeId, _aiAutoActions.value)
        if (boundedActions.isEmpty()) aiAutoActionsByProfile.remove(activeId) else aiAutoActionsByProfile[activeId] = boundedActions
        if (nonHighImpactProposals.isEmpty()) aiProposalsByProfile.remove(activeId) else aiProposalsByProfile[activeId] = nonHighImpactProposals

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
                        localFirewallRules = profileLocalRules.take(MAX_CUSTOM_RULES),
                        customSlaTargets = _pingTargets.value.filterNot { isDefaultSlaLabel(it.label) }.take(16),
                        aiCommandAuditLogs = _aiCommandAuditLogs.value.take(80),
                        pendingHighRiskCommands = _pendingHighRiskCommands.value.take(20),
                        lastAutonomousCycleMs = activeLastAutonomousCycleMs,
                        lastAutonomousMode = activeLastAutonomousMode,
                        lastAutonomousSummaryVi = activeLastAutonomousSummaryVi,
                        lastObservedFingerprint = activeLastObservedFingerprint,
                        aiAutoActions = boundedActions,
                        aiProposals = nonHighImpactProposals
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
        synchronized(packetRingLock) {
            packetRing.clear()
            lastPacketEmitNs = 0L
            packetEmitPending = false
            packetClearSeq++
            _packets.value = emptyList()
            _totalPacketsInspected.value = 0L
            _totalPacketsBlocked.value = 0L
            _totalBytesOut.value = 0L
            _totalBytesIn.value = 0L
        }
        pendingRuleHits.clear()
        _dlpStats.value = emptyList()
        _trafficHistory.value = emptyList()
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
        _activeShieldPacks.value = emptySet()
        _domainStats.value = emptyList()
        _playbookRuns.value = emptyList()
        _profileBaseline.value = null
        _aiAutoActions.value = emptyList()
        activeProfileAllProposals = emptyList()
        _aiProposals.value = emptyList()
        activeLastAutonomousCycleMs = 0L
        activeLastAutonomousMode = ""
        activeLastAutonomousSummaryVi = ""
        activeLastObservedFingerprint = ""
        val pid = _activeProfileId.value
        _playbooks.value = if (pid.isNotBlank()) {
            val freshPlaybooks = defaultPlaybooksForProfile(pid)
            playbooksByProfile[pid] = freshPlaybooks
            freshPlaybooks
        } else {
            emptyList()
        }
        if (pid.isNotBlank()) {
            activeShieldPacksByProfile[pid] = emptySet()
            domainStatsByProfile.remove(pid)
            playbookRunsByProfile.remove(pid)
            baselinesByProfile.remove(pid)
            aiAutoActionsByProfile.remove(pid)
            aiProposalsByProfile.remove(pid)
            pendingBaselinesByProfile.remove(pid)
            pendingPlaybooksByProfile.remove(pid)
            pendingPlaybookRunsByProfile.remove(pid)
            pendingShieldPacksByProfile.remove(pid)
            pendingAiActionsByProfile.remove(pid)
            pendingAiProposalsByProfile.remove(pid)
            _networkProfiles.update { list ->
                list.map { p ->
                    if (p.id == pid) {
                        p.copy(
                            lastAutonomousCycleMs = 0L,
                            lastAutonomousMode = "",
                            lastAutonomousSummaryVi = "",
                            lastObservedFingerprint = "",
                            aiAutoActions = emptyList(),
                            aiProposals = emptyList()
                        )
                    } else p
                }
            }
        }
        profileLocalRules = emptyList()
        globalRules = globalRules.map { it.copy(hitCount = 0L) }
        rulesPolicyVersion.incrementAndGet()
        refreshAutonomyRuntimeCountsLocked()
        refreshCombinedRulesLocked()
        reconcileResolvedProposalsLocked(persistIfChanged = false)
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
        profileLocalRules = profile.localFirewallRules.take(MAX_CUSTOM_RULES)
        globalRules = globalRules.map { it.copy(hitCount = 0L) }
        _activeShieldPacks.value = activeShieldPacksByProfile[profile.id].orEmpty()
        _domainStats.value = domainStatsByProfile[profile.id].orEmpty()
        _profileBaseline.value = baselinesByProfile[profile.id]
        val seededPlaybooks = playbooksByProfile[profile.id]?.takeIf { it.isNotEmpty() }
            ?: defaultPlaybooksForProfile(profile.id).also { playbooksByProfile[profile.id] = it }
        _playbooks.value = seededPlaybooks
        _playbookRuns.value = playbookRunsByProfile[profile.id].orEmpty()
        _aiAutoActions.value = sanitizeAutoActionsForStorage(
            profile.id,
            aiAutoActionsByProfile[profile.id] ?: profile.aiAutoActions
        )
        val rawProposals = aiProposalsByProfile[profile.id] ?: profile.aiProposals
        activeProfileAllProposals = (if (bumpEpoch) {
            rawProposals.filterNot { it.isHighImpact }
        } else {
            rawProposals.filter {
                !it.isHighImpact || (
                    it.sessionId == sessionId &&
                        it.profileId == profile.id &&
                        it.profileEpoch > 0L &&
                        it.profileEpoch == profileEpochSeq.get()
                    )
            }
        }).take(SentinelSchemaSql.MAX_AI_PROPOSALS)
        _aiProposals.value = sortPendingProposals(activeProfileAllProposals)
        activeLastAutonomousCycleMs = profile.lastAutonomousCycleMs
        activeLastAutonomousMode = profile.lastAutonomousMode
        activeLastAutonomousSummaryVi = profile.lastAutonomousSummaryVi
        activeLastObservedFingerprint = profile.lastObservedFingerprint
        rulesPolicyVersion.incrementAndGet()
        refreshAutonomyRuntimeCountsLocked()
        refreshCombinedRulesLocked()
        reconcileResolvedProposalsLocked(persistIfChanged = false)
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

    private fun setBoundedNetworkProfilesLocked(candidate: List<NetworkProfile>): List<String> {
        val bounded = candidate.take(MAX_NETWORK_PROFILES)
        val validIds = bounded.mapTo(HashSet()) { it.id }
        val knownIds = HashSet<String>().apply {
            _networkProfiles.value.forEach { add(it.id) }
            addAll(activeShieldPacksByProfile.keys)
            addAll(baselinesByProfile.keys)
            addAll(playbooksByProfile.keys)
            addAll(playbookRunsByProfile.keys)
            addAll(domainStatsByProfile.keys)
            addAll(aiAutoActionsByProfile.keys)
            addAll(aiProposalsByProfile.keys)
            addAll(pendingBaselinesByProfile.keys)
            addAll(pendingPlaybooksByProfile.keys)
            addAll(pendingPlaybookRunsByProfile.keys)
            addAll(pendingShieldPacksByProfile.keys)
            addAll(pendingAiActionsByProfile.keys)
            addAll(pendingAiProposalsByProfile.keys)
        }
        val evictedIds = knownIds.filter { it.isNotBlank() && it !in validIds }
        for (id in evictedIds) {
            activeShieldPacksByProfile.remove(id)
            baselinesByProfile.remove(id)
            playbooksByProfile.remove(id)
            playbookRunsByProfile.remove(id)
            domainStatsByProfile.remove(id)
            aiAutoActionsByProfile.remove(id)
            aiProposalsByProfile.remove(id)
            pendingBaselinesByProfile.remove(id)
            pendingPlaybooksByProfile.remove(id)
            pendingPlaybookRunsByProfile.remove(id)
            pendingShieldPacksByProfile.remove(id)
            pendingAiActionsByProfile.remove(id)
            pendingAiProposalsByProfile.remove(id)
        }
        _networkProfiles.value = bounded
        return evictedIds
    }

    private fun schedulePinCleanupForProfiles(profileIds: Collection<String>) {
        val cleanIds = profileIds.map { it.trim() }.filter { it.isNotBlank() }.distinct()
        if (cleanIds.isEmpty()) return
        persistExecutor.execute {
            awaitHydratedSync()
            synchronized(vaultIoLock) {
                cleanIds.forEach { clearPinsForProfileLocked(it) }
            }
        }
    }

    private fun clearPinsForProfilesSync(profileIds: Collection<String>) {
        val cleanIds = profileIds.map { it.trim() }.filter { it.isNotBlank() }.distinct()
        if (cleanIds.isEmpty()) return
        synchronized(vaultIoLock) {
            cleanIds.forEach { clearPinsForProfileLocked(it) }
        }
    }

    private fun buildCurrentSnapshotLocked(): SentinelStateSnapshot {
        val orderedProfiles = _networkProfiles.value
            .sortedWith(
                compareByDescending<NetworkProfile> { it.id == _activeProfileId.value }
                    .thenByDescending { it.lastActiveAtMs }
            )
        val evictedIds = setBoundedNetworkProfilesLocked(orderedProfiles)
        if (evictedIds.isNotEmpty()) {
            schedulePinCleanupForProfiles(evictedIds)
        }
        val boundedProfiles = _networkProfiles.value
        val validIds = boundedProfiles.map { it.id }.toSet()
        val sanitizedActionsByProf = LinkedHashMap<String, List<AiAutoActionRecord>>()
        val sanitizedProposalsByProf = LinkedHashMap<String, List<AiRepairProposal>>()
        val persistedProfiles = boundedProfiles.map { prof ->
            val rawActions = aiAutoActionsByProfile[prof.id] ?: prof.aiAutoActions
            val rawProposals = aiProposalsByProfile[prof.id] ?: prof.aiProposals
            val cleanActions = sanitizeAutoActionsForStorage(prof.id, rawActions)
            val cleanProposals = sanitizeProposalsForStorage(prof.id, rawProposals)
            if (cleanActions.isNotEmpty()) sanitizedActionsByProf[prof.id] = cleanActions
            if (cleanProposals.isNotEmpty()) sanitizedProposalsByProf[prof.id] = cleanProposals
            prof.copy(
                pendingHighRiskCommands = emptyList(),
                aiAutoActions = cleanActions,
                aiProposals = cleanProposals
            )
        }
        return SentinelStateSnapshot(
            globalPrefs = SentinelGlobalPrefsSnapshot(
                sites = _sites.value.take(64),
                activeSiteId = _activeSiteId.value,
                dlpThresholdMb = _dlpThresholdMb.value,
                darkTheme = _darkTheme.value,
                flagSecureEnabled = _flagSecureEnabled.value,
                biometricLockEnabled = _biometricLockEnabled.value,
                aiAutoObserver = _aiAutoObserver.value,
                aiAdvancedSettings = _aiAdvancedSettings.value,
                activeProfileId = _activeProfileId.value,
                autoProfileSwitchEnabled = _autoProfileSwitchEnabled.value,
                appMode = _appMode.value,
                vpnMode = _vpnMode.value,
                lastActiveVpnMode = _lastActiveVpnMode.value,
                autoBlockFleetIocs = _autoBlockFleetIocs.value,
                watchdogDesiredEnabled = _watchdogDesiredEnabled.value,
                currentNetworkKey = _currentNetworkKey.value,
                currentNetworkLabel = _currentNetworkLabel.value,
                vpsSyncRevision = vpsSyncRevision.get(),
                fleetIocs = _fleetIocs.value.take(200)
            ),
            globalRules = globalRules.take(MAX_CUSTOM_RULES),
            profiles = persistedProfiles,
            activeShieldPacksByProfile = activeShieldPacksByProfile.filterKeys { it in validIds },
            baselinesByProfile = baselinesByProfile.filterKeys { it in validIds },
            playbooksByProfile = playbooksByProfile.filterKeys { it in validIds },
            playbookRunsByProfile = playbookRunsByProfile.filterKeys { it in validIds },
            domainStatsByProfile = domainStatsByProfile.filterKeys { it in validIds },
            aiAutoActionsByProfile = sanitizedActionsByProf,
            aiProposalsByProfile = sanitizedProposalsByProf,
            kvMeta = LinkedHashMap(kvMetaCache)
        )
    }

    @Synchronized
    fun savePersistedState() {
        if (stateStore != null && !hydrationStateLoaded.get()) return
        try {
            syncLiveStateIntoActiveProfileLocked()
            pendingDomainStatsPersist.set(null)

            if (stateStore != null) {
                val snapshot = buildCurrentSnapshotLocked()
                val wasIdle = pendingPersistSnapshot.getAndSet(snapshot) == null
                if (wasIdle) {
                    persistExecutor.execute { flushPersistedStateQueue() }
                }
                return
            }

            val candidateProfiles = _networkProfiles.value
                .sortedWith(
                    compareByDescending<NetworkProfile> { it.id == _activeProfileId.value }
                        .thenByDescending { it.lastActiveAtMs }
                )
            val evictedLegacy = setBoundedNetworkProfilesLocked(candidateProfiles)
            if (evictedLegacy.isNotEmpty()) {
                schedulePinCleanupForProfiles(evictedLegacy)
            }
            val orderedProfiles = _networkProfiles.value

            // Avoid duplicating active-profile lists twice when native v2.0+ networkProfiles exist
            // (legacy top-level lists remain readable on load when networkProfiles is empty).
            val hasProfiles = orderedProfiles.isNotEmpty()
            val persistedProfiles = orderedProfiles.map { prof ->
                prof.copy(
                    pendingHighRiskCommands = emptyList(),
                    aiProposals = sanitizeProposalsForStorage(prof.id, prof.aiProposals),
                    aiAutoActions = sanitizeAutoActionsForStorage(prof.id, prof.aiAutoActions)
                )
            }
            val state = PersistedState(
                devices = if (hasProfiles) emptyList() else _devices.value.take(MAX_DEVICES),
                rules = globalRules.take(MAX_CUSTOM_RULES),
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
                pendingHighRiskCommands = emptyList(),
                watchdogDesiredEnabled = _watchdogDesiredEnabled.value,
                autonomyV31Bootstrapped = legacyJsonAutonomyBootstrapped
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
        awaitHydratedSync()
        val store = stateStore
        val pendingStats = pendingDomainStatsPersist.getAndSet(null)
        if (store != null && pendingStats != null) {
            persistExecutor.execute {
                runCatching { store.saveDomainStats(pendingStats.first, pendingStats.second) }
            }
        } else if (store == null && pendingStats != null) {
            savePersistedState()
        }
        runCatching { persistExecutor.submit { flushPersistedStateQueue() }.get() }
    }

    private fun flushPersistedStateQueue() {
        awaitHydratedSync()
        val store = stateStore
        if (store != null) {
            while (true) {
                val nextSnap = pendingPersistSnapshot.getAndSet(null) ?: break
                runCatching { store.saveSnapshot(nextSnap) }
            }
            for (pid in pendingBaselinesByProfile.keys.toList()) {
                val baseline = pendingBaselinesByProfile.remove(pid) ?: continue
                runCatching { store.saveBaseline(baseline) }
            }
            for (pid in pendingPlaybooksByProfile.keys.toList()) {
                val playbooks = pendingPlaybooksByProfile.remove(pid) ?: continue
                runCatching { store.savePlaybooks(pid, playbooks) }
            }
            for (pid in pendingPlaybookRunsByProfile.keys.toList()) {
                val runs = pendingPlaybookRunsByProfile.remove(pid) ?: continue
                runCatching { store.savePlaybookRuns(pid, runs) }
            }
            for (pid in pendingShieldPacksByProfile.keys.toList()) {
                val packs = pendingShieldPacksByProfile.remove(pid) ?: continue
                runCatching { store.saveActiveShieldPacks(pid, packs) }
            }
            for (pid in pendingAiActionsByProfile.keys.toList()) {
                val actions = pendingAiActionsByProfile.remove(pid) ?: continue
                runCatching { store.saveAiAutoActions(pid, actions) }
            }
            for (pid in pendingAiProposalsByProfile.keys.toList()) {
                val proposals = pendingAiProposalsByProfile.remove(pid) ?: continue
                runCatching { store.saveAiProposals(pid, proposals) }
            }
            return
        }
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
        val shouldSave = synchronized(fastPrefLock) {
            fastPrefDirtyDarkTheme.set(true)
            _darkTheme.update { !it }
            writeFastPrefsFromLiveState()
            stateStore == null || hydrationStateLoaded.get()
        }
        if (shouldSave) savePersistedState()
    }

    fun setDarkTheme(enabled: Boolean) {
        val shouldSave = synchronized(fastPrefLock) {
            if (_darkTheme.value == enabled && fastPrefDirtyDarkTheme.get()) return@synchronized false
            fastPrefDirtyDarkTheme.set(true)
            _darkTheme.value = enabled
            writeFastPrefsFromLiveState()
            stateStore == null || hydrationStateLoaded.get()
        }
        if (shouldSave) savePersistedState()
    }

    fun setFlagSecure(enabled: Boolean) {
        val shouldSave = synchronized(fastPrefLock) {
            fastPrefDirtyFlagSecure.set(true)
            _flagSecureEnabled.value = enabled
            writeFastPrefsFromLiveState()
            stateStore == null || hydrationStateLoaded.get()
        }
        if (shouldSave) savePersistedState()
    }

    fun setFlagSecureEnabled(enabled: Boolean) = setFlagSecure(enabled)

    fun setBiometricLock(enabled: Boolean) {
        awaitHydratedSync()
        synchronized(this) {
            _biometricLockEnabled.value = enabled
            savePersistedState()
        }
    }

    fun setBiometricLockEnabled(enabled: Boolean) = setBiometricLock(enabled)

    fun setAutoProfileSwitch(enabled: Boolean) {
        awaitHydratedSync()
        synchronized(this) {
            _autoProfileSwitchEnabled.value = enabled
            savePersistedState()
        }
    }

    fun setAppMode(mode: AppExperienceMode) {
        val shouldSave = synchronized(fastPrefLock) {
            fastPrefDirtyAppMode.set(true)
            _appMode.value = mode
            writeFastPrefsFromLiveState()
            stateStore == null || hydrationStateLoaded.get()
        }
        if (shouldSave) savePersistedState()
    }

    fun setAutoBlockFleetIocs(enabled: Boolean) {
        val shouldSave = synchronized(fastPrefLock) {
            fastPrefDirtyAutoBlockIoc.set(true)
            _autoBlockFleetIocs.value = enabled
            writeFastPrefsFromLiveState()
            stateStore == null || hydrationStateLoaded.get()
        }
        if (shouldSave) savePersistedState()
    }

    fun updateForensicsReport(report: DeepForensicsReport?, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _lastForensicsReport.value = report
            savePersistedState()
            refreshSensorCoverage()
        }
    }

    fun updateMeshReport(report: MeshTopologyReport?, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _lastMeshReport.value = report
            savePersistedState()
            refreshSensorCoverage()
        }
    }

    fun updateDeepAuditReport(report: DeepSystemAuditReport?, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _lastDeepAuditReport.value = report
            savePersistedState()
            refreshSensorCoverage()
        }
    }

    // --- AI Provider & Per-Profile History ---
    fun updateAiConfig(config: AiProviderConfig): Boolean {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            val saved = vault.saveAiProvider(config)
            refreshVaultHealthWarning()
            if (!saved) return false

            val nextHubToMirror: AiHubConfig? = synchronized(this) {
                _aiConfig.value = config
                val curHub = _aiHubConfig.value
                val activeExplicit = curHub.slots.firstOrNull { it.id == curHub.activeSlotId }
                val effectiveSlot = curHub.effectiveActiveSlot()
                val normConfigUrl = config.baseUrl.trim().trimEnd('/')
                val targetSlotId = when {
                    activeExplicit != null && activeExplicit.isConfigured -> activeExplicit.id
                    activeExplicit != null && !activeExplicit.isConfigured &&
                        activeExplicit.baseUrl.trim().trimEnd('/').equals(normConfigUrl, ignoreCase = true) &&
                        config.apiKey.isNotBlank() -> activeExplicit.id
                    effectiveSlot != null -> effectiveSlot.id
                    activeExplicit != null -> activeExplicit.id
                    else -> ""
                }
                val nextHub = if (targetSlotId.isNotBlank() && curHub.slots.any { it.id == targetSlotId }) {
                    val updatedSlots = curHub.slots.map {
                        if (it.id == targetSlotId) {
                            val sameUrl = it.baseUrl.trim().trimEnd('/').equals(normConfigUrl, ignoreCase = true)
                            it.copy(
                                baseUrl = config.baseUrl,
                                apiKey = config.apiKey,
                                model = config.selectedModel,
                                dialect = if (sameUrl) it.dialect else AiHubMigrationHelper.inferDialect(config.baseUrl)
                            )
                        } else it
                    }
                    curHub.copy(slots = updatedSlots)
                } else if (curHub.slots.isEmpty()) {
                    AiHubMigrationHelper.migrateFromLegacy(config)
                } else {
                    curHub
                }
                _aiHubConfig.value = nextHub
                nextHub
            }
            if (nextHubToMirror != null && !vault.isFileLocked(CredentialVault.FILE_AI_HUB)) {
                vault.saveAiHubConfigOnly(nextHubToMirror)
                refreshVaultHealthWarning()
            }
            return true
        }
    }

    fun updateAiHubConfig(config: AiHubConfig): Boolean {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            val saved = vault.saveAiHubConfig(config)
            refreshVaultHealthWarning()
            if (saved) {
                synchronized(this) {
                    _aiHubConfig.value = config
                    _aiConfig.value = AiHubMigrationHelper.toLegacyConfig(config, _aiConfig.value)
                }
            }
            return saved
        }
    }

    fun clearAllAiKeys(defaultBaseUrl: String = AiProviderConfig.DEFAULT_AI_BASE_URL): Boolean {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            val clearedHub = synchronized(this) {
                _aiHubConfig.value.let { curHub ->
                    curHub.copy(slots = curHub.slots.map { it.copy(apiKey = "") })
                }
            }
            val hubSaved = if (clearedHub.slots.isNotEmpty()) vault.saveAiHubConfig(clearedHub) else true
            refreshVaultHealthWarning()
            if (!hubSaved) return false
            val legacyCleared = AiProviderConfig(baseUrl = defaultBaseUrl)
            val legacySaved = vault.saveAiProvider(legacyCleared)
            refreshVaultHealthWarning()
            if (!legacySaved) return false
            synchronized(this) {
                _aiHubConfig.value = clearedHub
                _aiConfig.value = legacyCleared
            }
            return true
        }
    }

    fun resolveEffectiveAiHubConfig(): AiHubConfig {
        val hub = _aiHubConfig.value
        if (hub.isConfigured) return hub
        val legacy = _aiConfig.value
        if (legacy.isConfigured) return AiHubMigrationHelper.migrateFromLegacy(legacy)
        return hub
    }

    fun isAiConfigured(): Boolean = _aiHubConfig.value.isConfigured || _aiConfig.value.isConfigured

    private fun persistActiveShieldPacksLocked(profileId: String, packs: Set<ShieldPackId>) {
        val store = stateStore
        if (store == null || profileId.isBlank()) {
            savePersistedState()
            return
        }
        pendingShieldPacksByProfile[profileId] = packs.toSet()
        persistExecutor.execute { flushPersistedStateQueue() }
    }

    private fun persistBaselineLocked(profileId: String, baseline: ProfileBaseline?) {
        val store = stateStore
        if (store == null || profileId.isBlank() || baseline == null) {
            pendingBaselinesByProfile.remove(profileId)
            savePersistedState()
            return
        }
        pendingBaselinesByProfile[profileId] = baseline
        persistExecutor.execute { flushPersistedStateQueue() }
    }

    private fun persistPlaybooksLocked(profileId: String, playbooks: List<AutomationPlaybook>) {
        val store = stateStore
        if (store == null || profileId.isBlank()) {
            savePersistedState()
            return
        }
        pendingPlaybooksByProfile[profileId] = playbooks.toList()
        persistExecutor.execute { flushPersistedStateQueue() }
    }

    private fun persistPlaybookRunsLocked(profileId: String, runs: List<PlaybookRunRecord>) {
        val store = stateStore
        if (store == null || profileId.isBlank()) {
            savePersistedState()
            return
        }
        pendingPlaybookRunsByProfile[profileId] = runs.take(200)
        persistExecutor.execute { flushPersistedStateQueue() }
    }

    fun setActiveShieldPacks(packs: Set<ShieldPackId>, expectedEpoch: Long = -1L) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
            val pid = _activeProfileId.value
            val next = packs.toSet()
            _activeShieldPacks.value = next
            if (pid.isNotBlank()) {
                activeShieldPacksByProfile[pid] = next
            }
            rulesPolicyVersion.incrementAndGet()
            persistActiveShieldPacksLocked(pid, next)
        }
    }

    fun setShieldPackEnabled(packId: ShieldPackId, enabled: Boolean, expectedEpoch: Long = -1L) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
            val next = if (enabled) _activeShieldPacks.value + packId else _activeShieldPacks.value - packId
            setActiveShieldPacks(next, expectedEpoch)
        }
    }

    fun updateDomainStats(stats: List<DomainTrafficStat>, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
            val pid = _activeProfileId.value
            if (stats.isEmpty()) {
                val hasExisting = _domainStats.value.isNotEmpty() ||
                    (pid.isNotBlank() && !domainStatsByProfile[pid].isNullOrEmpty())
                if (hasExisting) return
            }
            val bounded = stats.sortedByDescending { it.bytesOut + it.bytesIn + it.queryCount }.take(500)
            _domainStats.value = bounded
            if (pid.isNotBlank()) {
                domainStatsByProfile[pid] = bounded
                val now = System.currentTimeMillis()
                val store = stateStore
                pendingDomainStatsPersist.set(pid to bounded)
                if (now - lastDomainStatsPersistMs >= DOMAIN_STATS_PERSIST_INTERVAL_MS) {
                    lastDomainStatsPersistMs = now
                    if (store != null) {
                        val toPersist = pendingDomainStatsPersist.getAndSet(null)
                        if (toPersist != null) {
                            persistExecutor.execute {
                                awaitHydratedSync()
                                runCatching { store.saveDomainStats(toPersist.first, toPersist.second) }
                            }
                        }
                    } else {
                        savePersistedState()
                    }
                }
            }
        }
    }

    fun updateProfileBaseline(baseline: ProfileBaseline?, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
            val pid = _activeProfileId.value
            val normalized = if (baseline != null && pid.isNotBlank() && baseline.profileId != pid) {
                baseline.copy(profileId = pid)
            } else {
                baseline
            }
            _profileBaseline.value = normalized
            if (pid.isNotBlank()) {
                if (normalized != null) {
                    baselinesByProfile[pid] = normalized
                } else {
                    baselinesByProfile.remove(pid)
                }
            }
            persistBaselineLocked(pid, normalized)
        }
    }

    fun setPlaybookEnabled(playbookId: String, enabled: Boolean, expectedEpoch: Long = -1L): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
            var changed = false
            _playbooks.update { list ->
                list.map { pb ->
                    if (pb.id == playbookId) {
                        changed = true
                        pb.copy(enabled = enabled)
                    } else pb
                }
            }
            if (changed) {
                val pid = _activeProfileId.value
                if (pid.isNotBlank()) playbooksByProfile[pid] = _playbooks.value
                persistPlaybooksLocked(pid, _playbooks.value)
            }
            return changed
        }
    }

    fun updatePlaybook(playbook: AutomationPlaybook, expectedEpoch: Long = -1L) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
            _playbooks.update { list ->
                val exists = list.any { it.id == playbook.id }
                if (exists) list.map { if (it.id == playbook.id) playbook else it } else list + playbook
            }
            val pid = _activeProfileId.value
            if (pid.isNotBlank()) playbooksByProfile[pid] = _playbooks.value
            persistPlaybooksLocked(pid, _playbooks.value)
        }
    }

    fun recordPlaybookRun(run: PlaybookRunRecord, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
            val pid = _activeProfileId.value
            val stamped = run.copy(profileId = run.profileId.ifBlank { pid })
            _playbookRuns.update { (listOf(stamped) + it.filterNot { r -> r.id == stamped.id }).take(200) }
            if (pid.isNotBlank()) playbookRunsByProfile[pid] = _playbookRuns.value
            persistPlaybookRunsLocked(pid, _playbookRuns.value)
        }
    }

    fun markPlaybookRunUndone(runId: String, expectedEpoch: Long = -1L): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
            var found = false
            _playbookRuns.update { list ->
                list.map { r ->
                    if (r.id == runId) {
                        found = true
                        r.copy(undone = true)
                    } else r
                }
            }
            if (found) {
                val pid = _activeProfileId.value
                if (pid.isNotBlank()) playbookRunsByProfile[pid] = _playbookRuns.value
                persistPlaybookRunsLocked(pid, _playbookRuns.value)
            }
            return found
        }
    }

    fun updateFleetIocs(iocs: List<FleetIocNotice>, syncRevision: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            _fleetIocs.value = iocs.take(200)
            if (syncRevision != null && syncRevision >= 0L) {
                vpsSyncRevision.set(syncRevision)
            }
            savePersistedState()
        }
    }

    fun currentVpsSyncRevision(): Long = vpsSyncRevision.get()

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
        awaitHydratedSync()
        synchronized(this) {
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
    }

    fun addAiCommandAuditEntry(entry: AiCommandAuditEntry, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            val stamped = entry.copy(profileId = entry.profileId.ifBlank { _activeProfileId.value })
            _aiCommandAuditLogs.update { (listOf(stamped) + it).take(80) }
            savePersistedState()
        }
    }

    fun markAiCommandAuditUndone(entryId: String, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _aiCommandAuditLogs.update { list ->
                list.map { if (it.id == entryId) it.copy(undone = true) else it }
            }
            savePersistedState()
        }
    }

    fun enqueuePendingHighRiskCommand(cmd: AiAppCommand, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    fun removePendingHighRiskCommand(cmdId: String, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _pendingHighRiskCommands.update { it.filterNot { cmd -> cmd.id == cmdId } }
            savePersistedState()
        }
    }

    fun clearPendingHighRiskCommands(expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _pendingHighRiskCommands.value = emptyList()
            savePersistedState()
        }
    }

    fun addRouterExecutionLog(
        routerName: String,
        commandSummary: String,
        success: Boolean,
        output: String,
        rollbackHint: String = "",
        expectedEpoch: Long? = null
    ) {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    fun updateMikroTikRestSnapshot(snap: MikroTikRestSnapshot?, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            lastMikroTikRestSnapshot = snap
            if (snap != null && snap.error == null) hasRouterSnapshot = true
            recomputeCorrelation()
        }
    }

    fun updateVpsConfig(config: VpsSyncConfig): Boolean {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            val saved = vault.saveVpsConfig(config)
            refreshVaultHealthWarning()
            if (saved) {
                synchronized(this) {
                    _vpsConfig.value = config
                }
            }
            return saved
        }
    }

    fun setWatchdogRunning(running: Boolean) {
        _watchdogRunning.value = running
    }

    fun updateAiAutoObserver(config: AiAutoObserverConfig, expectedEpoch: Long = -1L) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
            _aiAutoObserver.value = config
            refreshAutonomyRuntimeCountsLocked()
            savePersistedState()
        }
    }

    fun setWatchdogDesiredEnabled(enabled: Boolean) {
        awaitHydratedSync()
        synchronized(this) {
            _watchdogDesiredEnabled.value = enabled
            savePersistedState()
        }
    }

    fun updateAutonomyRuntimeStatus(status: AiAutonomyRuntimeStatus) {
        awaitHydratedSync()
        synchronized(this) {
            _autonomyRuntimeStatus.value = status
        }
    }

    fun updateActiveProfileAutonomyMeta(
        cycleMs: Long,
        mode: String,
        summaryVi: String,
        fingerprint: String,
        expectedEpoch: Long? = null
    ) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            activeLastAutonomousCycleMs = cycleMs
            activeLastAutonomousMode = mode
            activeLastAutonomousSummaryVi = summaryVi
            activeLastObservedFingerprint = fingerprint
            val activeId = _activeProfileId.value
            if (activeId.isNotBlank()) {
                _networkProfiles.update { list ->
                    list.map { p ->
                        if (p.id == activeId) {
                            p.copy(
                                lastAutonomousCycleMs = cycleMs,
                                lastAutonomousMode = mode,
                                lastAutonomousSummaryVi = summaryVi,
                                lastObservedFingerprint = fingerprint
                            )
                        } else p
                    }
                }
            }
            refreshAutonomyRuntimeCountsLocked()
            savePersistedState()
        }
    }

    fun recordAiAutoAction(record: AiAutoActionRecord, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            val pid = _activeProfileId.value
            val rawId = record.id.trim().ifBlank { "auto-${UUID.randomUUID().toString().take(8)}" }
            val scopedId = scopeIdToProfile(pid, rawId)
            val stamped = record.copy(
                id = scopedId,
                profileId = pid
            )
            val nextList = (listOf(stamped) + _aiAutoActions.value.filterNot { matchesScopedId(it.id, rawId, pid) })
                .sortedByDescending { it.timestampMs }
                .take(SentinelSchemaSql.MAX_AI_AUTO_ACTIONS)
            _aiAutoActions.value = nextList
            if (pid.isNotBlank()) {
                aiAutoActionsByProfile[pid] = nextList
                _networkProfiles.update { list ->
                    list.map { if (it.id == pid) it.copy(aiAutoActions = nextList) else it }
                }
            }
            refreshAutonomyRuntimeCountsLocked()
            persistAiAutoActionsLocked(pid, nextList)
        }
    }

    fun markAiAutoActionUndone(actionId: String, expectedEpoch: Long? = null): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return false
            val pid = _activeProfileId.value
            var found = false
            val nextList = _aiAutoActions.value.map { act ->
                if (matchesScopedId(act.id, actionId, pid)) {
                    found = true
                    act.copy(undone = true)
                } else act
            }
            if (!found) return false
            _aiAutoActions.value = nextList
            if (pid.isNotBlank()) {
                aiAutoActionsByProfile[pid] = nextList
                _networkProfiles.update { list ->
                    list.map { if (it.id == pid) it.copy(aiAutoActions = nextList) else it }
                }
            }
            refreshAutonomyRuntimeCountsLocked()
            persistAiAutoActionsLocked(pid, nextList)
            return true
        }
    }

    fun upsertAiProposal(
        proposal: AiRepairProposal,
        expectedEpoch: Long? = null,
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            val currentEpoch = profileEpochSeq.get()
            if (expectedEpoch != null && expectedEpoch != currentEpoch) return false
            val cleanDedup = proposal.dedupKey.trim()
            if (cleanDedup.isBlank()) return false

            val pid = _activeProfileId.value
            if (proposal.isHighImpact) {
                if (proposal.sessionId.isNotBlank() && proposal.sessionId != sessionId) return false
                if (proposal.profileEpoch > 0L && proposal.profileEpoch != currentEpoch) return false
                if ((pid.isBlank() && proposal.profileId.isNotBlank()) ||
                    (pid.isNotBlank() && proposal.profileId.isNotBlank() && proposal.profileId != pid)
                ) {
                    return false
                }
            }

            val existingSameKey = activeProfileAllProposals.firstOrNull { it.dedupKey == cleanDedup }
            if (existingSameKey != null &&
                existingSameKey.status == AiProposalStatus.DISMISSED &&
                (nowMs - existingSameKey.createdAtMs) in 0L until PROPOSAL_DISMISS_SUPPRESSION_MS &&
                proposal.severity != AlertSeverity.CRITICAL
            ) {
                return false
            }

            val rawId = proposal.id.trim().ifBlank { "prop-${UUID.randomUUID().toString().take(8)}" }
            val scopedId = scopeIdToProfile(pid, rawId)
            val normalized = if (proposal.isHighImpact) {
                proposal.copy(
                    id = scopedId,
                    dedupKey = cleanDedup,
                    profileId = pid,
                    sessionId = sessionId,
                    profileEpoch = currentEpoch
                )
            } else {
                proposal.copy(
                    id = scopedId,
                    dedupKey = cleanDedup,
                    profileId = pid
                )
            }

            val replacedNonHighImpact = existingSameKey != null && !existingSameKey.isHighImpact
            val filtered = activeProfileAllProposals.filterNot {
                it.dedupKey == cleanDedup || matchesScopedId(it.id, rawId, pid)
            }
            val nextAll = (listOf(normalized) + filtered).take(SentinelSchemaSql.MAX_AI_PROPOSALS)
            syncProposalsStateLocked(
                pid,
                nextAll,
                persistNonHighImpact = !normalized.isHighImpact || replacedNonHighImpact,
                nowMs = nowMs
            )
            return true
        }
    }

    fun dismissAiProposal(
        proposalId: String,
        expectedEpoch: Long? = null,
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return false
            val pid = _activeProfileId.value
            val target = activeProfileAllProposals.firstOrNull { matchesScopedId(it.id, proposalId, pid) } ?: return false
            val nextAll = activeProfileAllProposals.map { prop ->
                if (prop.id == target.id) {
                    prop.copy(status = AiProposalStatus.DISMISSED, createdAtMs = nowMs)
                } else prop
            }
            syncProposalsStateLocked(pid, nextAll, persistNonHighImpact = !target.isHighImpact, nowMs = nowMs)
            return true
        }
    }

    fun resolveAiProposal(
        proposalId: String,
        status: AiProposalStatus = AiProposalStatus.APPROVED,
        expectedEpoch: Long? = null
    ): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return false
            val pid = _activeProfileId.value
            val target = activeProfileAllProposals.firstOrNull { matchesScopedId(it.id, proposalId, pid) } ?: return false
            val nextAll = if (status == AiProposalStatus.DISMISSED || status == AiProposalStatus.EXPIRED) {
                activeProfileAllProposals.map { prop ->
                    if (prop.id == target.id) prop.copy(status = status) else prop
                }
            } else {
                activeProfileAllProposals.filterNot { it.id == target.id }
            }
            syncProposalsStateLocked(pid, nextAll, persistNonHighImpact = !target.isHighImpact)
            return true
        }
    }

    fun reconcileResolvedProposals(expectedEpoch: Long? = null, nowMs: Long = System.currentTimeMillis()) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            reconcileResolvedProposalsLocked(persistIfChanged = true, nowMs = nowMs)
        }
    }

    private fun reconcileResolvedProposalsLocked(
        persistIfChanged: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (activeProfileAllProposals.isEmpty()) return
        val vpnOn = _vpnRunning.value
        val curVpnMode = _vpnMode.value
        val curDevices = _devices.value
        val enabledRules = _rules.value.filter { it.enabled }

        var changedNonHighImpact = false
        var anyChanged = false
        val nextAll = ArrayList<AiRepairProposal>(activeProfileAllProposals.size)
        for (prop in activeProfileAllProposals) {
            if (prop.status != AiProposalStatus.PENDING) {
                nextAll += prop
                continue
            }
            if (prop.expiresAtMs > 0L && nowMs >= prop.expiresAtMs) {
                if (!prop.isHighImpact) changedNonHighImpact = true
                anyChanged = true
                nextAll += prop.copy(status = AiProposalStatus.EXPIRED)
                continue
            }
            val resolved = when (prop.kind) {
                AiProposalKind.ENABLE_VPN_SHIELD ->
                    vpnOn && (prop.targetMode == null || curVpnMode == prop.targetMode || curVpnMode == VpnInspectionMode.FULL_DPI)
                AiProposalKind.QUARANTINE_STRANGER -> {
                    val targetIp = prop.targetDeviceIp.trim()
                    targetIp.isNotBlank() && (
                        curDevices.any { it.ip.trim().equals(targetIp, ignoreCase = true) && it.isTrusted } ||
                            enabledRules.any {
                                it.type == RuleType.BLOCK_IP &&
                                    (it.value.trim().equals(targetIp, ignoreCase = true) ||
                                        it.value.trim().equals("$targetIp/32", ignoreCase = true))
                            }
                        )
                }
                AiProposalKind.SUGGESTED_FIREWALL_RULE -> {
                    val sug = prop.suggestedRule
                    sug != null && enabledRules.any {
                        it.type == sug.type && it.value.trim().equals(sug.value.trim(), ignoreCase = true)
                    }
                }
                else -> false
            }
            if (resolved) {
                if (!prop.isHighImpact) changedNonHighImpact = true
                anyChanged = true
            } else {
                nextAll += prop
            }
        }
        if (anyChanged) {
            syncProposalsStateLocked(
                _activeProfileId.value,
                nextAll,
                persistNonHighImpact = persistIfChanged && changedNonHighImpact,
                nowMs = nowMs
            )
        }
    }

    private fun syncProposalsStateLocked(
        profileId: String,
        nextAll: List<AiRepairProposal>,
        persistNonHighImpact: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ) {
        activeProfileAllProposals = nextAll.take(SentinelSchemaSql.MAX_AI_PROPOSALS)
        _aiProposals.value = sortPendingProposals(activeProfileAllProposals, nowMs)
        val nonHighImpact = sanitizeProposalsForStorage(profileId, activeProfileAllProposals)
        if (profileId.isNotBlank()) {
            if (nonHighImpact.isEmpty()) aiProposalsByProfile.remove(profileId) else aiProposalsByProfile[profileId] = nonHighImpact
            _networkProfiles.update { list ->
                list.map { if (it.id == profileId) it.copy(aiProposals = nonHighImpact) else it }
            }
        }
        refreshAutonomyRuntimeCountsLocked(nowMs = nowMs)
        if (persistNonHighImpact) {
            persistAiProposalsLocked(profileId, nonHighImpact)
        }
    }

    private fun persistAiAutoActionsLocked(profileId: String, actions: List<AiAutoActionRecord>) {
        val store = stateStore
        if (store == null) {
            savePersistedState()
            return
        }
        if (profileId.isBlank()) return
        pendingAiActionsByProfile[profileId] = sanitizeAutoActionsForStorage(profileId, actions)
        persistExecutor.execute { flushPersistedStateQueue() }
    }

    private fun persistAiProposalsLocked(profileId: String, proposals: List<AiRepairProposal>) {
        val store = stateStore
        if (store == null) {
            savePersistedState()
            return
        }
        if (profileId.isBlank()) return
        pendingAiProposalsByProfile[profileId] = sanitizeProposalsForStorage(profileId, proposals)
        persistExecutor.execute { flushPersistedStateQueue() }
    }

    private fun refreshAutonomyRuntimeCountsLocked(nowMs: Long = System.currentTimeMillis()) {
        val active = _aiAutoObserver.value.enabled
        val fixed24h = _aiAutoActions.value.count {
            !it.undone && (nowMs - it.timestampMs) < PROPOSAL_DISMISS_SUPPRESSION_MS
        }
        val pendingCount = _aiProposals.value.size
        val cur = _autonomyRuntimeStatus.value
        val mode = when {
            !active -> "PAUSED"
            activeLastAutonomousMode.isNotBlank() -> activeLastAutonomousMode
            isAiConfigured() -> "CLOUD_HUB"
            else -> "OFFLINE_BRAIN"
        }
        val label = when {
            cur.runningCycle -> cur.stageLabelVi
            active -> "AI đang tự bảo vệ 24/7"
            else -> "Tự động đang tắt"
        }
        _autonomyRuntimeStatus.value = cur.copy(
            active = active,
            stageLabelVi = label,
            engineMode = mode,
            lastCycleAtMs = activeLastAutonomousCycleMs,
            lastSummaryVi = activeLastAutonomousSummaryVi,
            autoFixedCount24h = fixed24h,
            pendingProposalCount = pendingCount
        )
    }

    private fun sortPendingProposals(
        proposals: List<AiRepairProposal>,
        nowMs: Long = System.currentTimeMillis()
    ): List<AiRepairProposal> =
        proposals
            .filter {
                it.status == AiProposalStatus.PENDING &&
                    (it.expiresAtMs <= 0L || nowMs < it.expiresAtMs)
            }
            .sortedWith(
                compareByDescending<AiRepairProposal> { severityWeight(it.severity) }
                    .thenByDescending { it.createdAtMs }
            )

    private fun severityWeight(severity: AlertSeverity): Int = when (severity) {
        AlertSeverity.CRITICAL -> 4
        AlertSeverity.HIGH -> 3
        AlertSeverity.WARNING -> 2
        AlertSeverity.INFO -> 1
    }

    fun updateAiAdvancedSettings(settings: AiAdvancedSettings) {
        awaitHydratedSync()
        synchronized(this) {
            _aiAdvancedSettings.value = settings
            savePersistedState()
        }
    }

    fun addCustomBookmark(url: String) {
        awaitHydratedSync()
        synchronized(this) {
            val clean = url.trim()
            if (clean.isBlank()) return
            _customBookmarks.update { (listOf(clean) + it.filterNot { x -> x.equals(clean, ignoreCase = true) }).take(30) }
            savePersistedState()
        }
    }

    fun removeCustomBookmark(url: String) {
        awaitHydratedSync()
        synchronized(this) {
            _customBookmarks.update { it.filterNot { x -> x.equals(url, ignoreCase = true) } }
            savePersistedState()
        }
    }

    fun updateAiExecutiveVerdict(
        verdict: AiExecutiveVerdict?,
        expectedEpoch: Long? = null,
        suggestedAppCommands: List<AiAppCommand> = emptyList()
    ) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _aiExecutiveVerdict.value = if (verdict != null && suggestedAppCommands.isNotEmpty() && verdict.suggestedAppCommands.isEmpty()) {
                verdict.copy(suggestedAppCommands = suggestedAppCommands)
            } else {
                verdict
            }
            savePersistedState()
        }
    }

    fun updateFinalUserReport(report: AiFinalUserReport?, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _lastFinalUserReport.value = report
            savePersistedState()
        }
    }

    fun markRouterDataAvailable(available: Boolean = true, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            hasRouterSnapshot = available
            refreshSensorCoverage()
        }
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

    fun fuseRouterLeases(leases: List<DhcpLeaseEntry>, expectedEpoch: Long? = null): Int {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    @Synchronized
    fun recomputeCorrelation(expectedEpoch: Long = -1L): CorrelationReport {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) {
            return _correlationReport.value
        }
        val packetSnapshot = synchronized(packetRingLock) { ArrayList(packetRing) }
        val report = ThreatCorrelationEngine.correlate(
            localNet = _localNetwork.value,
            wan = _wanTelemetry.value,
            wifiScan = _wifiScan.value,
            devices = _devices.value,
            alerts = _alerts.value,
            packets = packetSnapshot,
            dlpStats = _dlpStats.value,
            pingTargets = _pingTargets.value,
            activeSite = activeSite(),
            fusedFromRouterCount = lastFusedFromRouterCount,
            mikrotikRest = lastMikroTikRestSnapshot,
            activeProfileId = _activeProfileId.value,
            deepForensics = _lastForensicsReport.value
        )
        _correlationReport.value = report
        refreshSensorCoverage()
        return report
    }

    fun clearAiMessages() {
        awaitHydratedSync()
        synchronized(this) {
            _aiMessages.value = emptyList()
            savePersistedState()
        }
    }

    // --- Encrypted Router Profiles (scoped to active NetworkProfile when created) ---
    fun saveRouterProfile(profile: RouterProfile, expectedEpoch: Long = -1L): Boolean {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            val nextList = synchronized(this) {
                if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
                val normMac = if (profile.mac.isNotBlank()) OuiDatabase.normalizeMac(profile.mac) else ""
                val boundProfileId = profile.networkProfileId.ifBlank { _activeProfileId.value }
                val cleaned = profile.copy(
                    id = profile.id.ifBlank { "rtr-${UUID.randomUUID().toString().take(8)}" },
                    mac = normMac,
                    networkProfileId = boundProfileId
                )
                val filtered = _routers.value.filterNot { existing ->
                    existing.id == cleaned.id ||
                        (normMac.isNotBlank() && existing.mac.equals(normMac, ignoreCase = true))
                }
                listOf(cleaned) + filtered
            }
            val saved = vault.saveRouters(nextList)
            refreshVaultHealthWarning()
            if (saved) {
                synchronized(this) {
                    _routers.value = nextList
                }
            }
            return saved
        }
    }

    fun deleteRouterProfile(id: String) {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            val nextList = synchronized(this) {
                _routers.value.filterNot { r -> r.id == id }
            }
            val saved = vault.saveRouters(nextList)
            refreshVaultHealthWarning()
            if (saved) {
                synchronized(this) {
                    _routers.value = nextList
                }
            }
        }
    }

    fun wipeAllVaultCredentials() {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            vault.wipeAllSecrets()
            refreshVaultHealthWarning()
            synchronized(this) {
                _aiConfig.value = AiProviderConfig()
                _aiHubConfig.value = AiHubMigrationHelper.migrateFromLegacy(null)
                _routers.value = emptyList()
                _credentials.value = emptyMap()
                _vpsConfig.value = VpsSyncConfig()
            }
        }
    }

    // --- Wi-Fi Spectrum & Live Mesh Correlation ---
    fun updateWifiScan(scan: WifiScanSnapshot, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    // --- Multi-Company Site Profiles ---
    fun saveCompanySite(site: CompanySiteProfile) {
        awaitHydratedSync()
        synchronized(this) {
            val cleaned = site.copy(id = site.id.ifBlank { "site-${UUID.randomUUID().toString().take(8)}" })
            _sites.update { list ->
                listOf(cleaned) + list.filterNot { it.id == cleaned.id }
            }
            _activeSiteId.value = cleaned.id
            savePersistedState()
        }
    }

    fun selectCompanySite(siteId: String) {
        awaitHydratedSync()
        synchronized(this) {
            _activeSiteId.value = siteId
            savePersistedState()
        }
    }

    fun toggleCompanySiteActive(siteId: String) {
        awaitHydratedSync()
        synchronized(this) {
            _activeSiteId.value = if (_activeSiteId.value == siteId) "" else siteId
            savePersistedState()
        }
    }

    fun deleteCompanySite(siteId: String) {
        awaitHydratedSync()
        synchronized(this) {
            _sites.update { it.filterNot { s -> s.id == siteId } }
            if (_activeSiteId.value == siteId) _activeSiteId.value = ""
            savePersistedState()
        }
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
    fun switchToProfile(profileId: String): NetworkProfile? {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    /**
     * Creates a brand-new 100% EMPTY [NetworkProfile] and immediately activates it so the user
     * gets a completely clean slate for the current network (or a custom standalone profile).
     */
    fun createNewProfile(
        name: String,
        bindCurrentNetwork: Boolean = true,
        liveSnapshot: LocalNetworkSnapshot? = null
    ): NetworkProfile {
        awaitHydratedSync()
        var evictedIds: List<String> = emptyList()
        val created = synchronized(this) {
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
            evictedIds = setBoundedNetworkProfilesLocked(listOf(fresh) + updatedList)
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
            fresh
        }
        clearPinsForProfilesSync(evictedIds)
        return created
    }

    fun renameProfile(profileId: String, newName: String): Boolean {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    fun bindCurrentNetworkToProfile(profileId: String): NetworkProfile? {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    fun deleteProfile(profileId: String): Boolean {
        awaitHydratedSync()
        var routersToSave: List<RouterProfile>? = null
        val deleted = synchronized(this) {
            val exists = _networkProfiles.value.any { it.id == profileId }
            if (!exists) return false

            val deletingActive = _activeProfileId.value == profileId
            _networkProfiles.update { it.filterNot { p -> p.id == profileId } }
            activeShieldPacksByProfile.remove(profileId)
            baselinesByProfile.remove(profileId)
            playbooksByProfile.remove(profileId)
            playbookRunsByProfile.remove(profileId)
            domainStatsByProfile.remove(profileId)
            aiAutoActionsByProfile.remove(profileId)
            aiProposalsByProfile.remove(profileId)
            pendingBaselinesByProfile.remove(profileId)
            pendingPlaybooksByProfile.remove(profileId)
            pendingPlaybookRunsByProfile.remove(profileId)
            pendingShieldPacksByProfile.remove(profileId)
            pendingAiActionsByProfile.remove(profileId)
            pendingAiProposalsByProfile.remove(profileId)

            // Unbind routers that pointed to the deleted profile (never destroy encrypted credentials silently)
            val updatedRouters = _routers.value.map { r ->
                if (r.networkProfileId == profileId) r.copy(networkProfileId = "") else r
            }
            if (updatedRouters != _routers.value) {
                _routers.value = updatedRouters
                routersToSave = updatedRouters
            }

            if (deletingActive) {
                val snap = _localNetwork.value
                val fallback = NetworkContextManager.findBestProfileForNetwork(_networkProfiles.value, snap)
                    ?: _networkProfiles.value.firstOrNull()
                if (fallback != null) {
                    applyProfileToLiveStateLocked(fallback, bumpEpoch = true)
                } else if (snap.isConnected) {
                    val fresh = buildFreshProfileForSnapshot(snap)
                    setBoundedNetworkProfilesLocked(listOf(fresh))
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
            true
        }
        if (deleted) {
            synchronized(vaultIoLock) {
                clearPinsForProfileLocked(profileId)
                routersToSave?.let { vault.saveRouters(it) }
                refreshVaultHealthWarning()
            }
        }
        return deleted
    }

    /**
     * Clears ALL operational data belonging ONLY to the active Network Profile
     * (keeps Profile slot, AI Key, Router Vault, Global Rules, Company Sites, and App Settings intact).
     */
    fun resetCurrentNetworkData() {
        awaitHydratedSync()
        val activeIdToClearPins = synchronized(this) {
            val activeId = _activeProfileId.value.ifBlank { "default" }
            clearLivePerProfileStateLocked(bumpEpoch = true)
            domainStatsByProfile.remove(activeId)
            val pending = pendingDomainStatsPersist.get()
            if (pending != null && pending.first == activeId) {
                pendingDomainStatsPersist.compareAndSet(pending, null)
            }
            stateStore?.let { store ->
                persistExecutor.execute { runCatching { store.saveDomainStats(activeId, emptyList()) } }
            }
            _lastNetworkSwitch.value = null
            syncLiveStateIntoActiveProfileLocked()
            recomputeCorrelation()
            savePersistedState()
            activeId
        }
        synchronized(vaultIoLock) {
            clearPinsForProfileLocked(activeIdToClearPins)
        }
    }

    private fun clearPinsForProfileLocked(profileId: String) {
        val clean = profileId.trim()
        if (clean.isBlank()) return
        val (sshPins, tlsPins) = vault.listPinsForProfile(clean)
        sshPins.forEach { vault.clearSshHostPin(clean, it.targetKey) }
        tlsPins.forEach { vault.clearLanTlsPin(clean, it.targetKey) }
    }

    // --- Config Backups & Diff (Per-Profile) ---
    fun addConfigBackup(
        deviceIp: String,
        deviceName: String,
        source: String,
        content: String,
        expectedEpoch: Long? = null
    ) {
        awaitHydratedSync()
        synchronized(this) {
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
    }

    fun deleteConfigBackup(id: String) {
        awaitHydratedSync()
        synchronized(this) {
            _configBackups.update { it.filterNot { c -> c.id == id } }
            savePersistedState()
        }
    }

    fun setVpnMode(mode: VpnInspectionMode) {
        val shouldSave = synchronized(fastPrefLock) {
            fastPrefDirtyVpnMode.set(true)
            _vpnMode.value = mode
            _lastActiveVpnMode.value = mode
            writeFastPrefsFromLiveState()
            stateStore == null || hydrationStateLoaded.get()
        }
        if (shouldSave) {
            reconcileResolvedProposals()
            savePersistedState()
        }
    }

    fun setVpnRunning(running: Boolean) {
        _vpnRunning.value = running
        refreshSensorCoverage()
        if (stateStore == null || hydrationStateLoaded.get()) {
            reconcileResolvedProposals()
        }
        if (!running) {
            savePersistedState()
        }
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
        awaitHydratedSync()
        synchronized(this) {
            _dlpThresholdMb.value = mb.coerceIn(1, 2048)
            savePersistedState()
        }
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
    fun updateLocalNetwork(snapshot: LocalNetworkSnapshot): Boolean {
        awaitHydratedSync()
        var evictedProfileIds: List<String> = emptyList()
        val profileChanged = synchronized(this) {
            _localNetwork.value = snapshot

            val newKey = NetworkContextManager.computeNetworkKey(snapshot)
            var changed = false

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
                        evictedProfileIds = evictedProfileIds + setBoundedNetworkProfilesLocked(listOf(fresh) + _networkProfiles.value)
                        fresh
                    }
                    applyProfileToLiveStateLocked(chosen, bumpEpoch = true)
                    changed = true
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
                            changed = true
                        } else if (matched == null && (currentProf.networkKey != newKey ||
                                NetworkContextManager.scoreProfileMatch(currentProf, snapshot) == Int.MIN_VALUE)
                        ) {
                            syncLiveStateIntoActiveProfileLocked()
                            val fresh = buildFreshProfileForSnapshot(snapshot)
                            evictedProfileIds = evictedProfileIds + setBoundedNetworkProfilesLocked(listOf(fresh) + _networkProfiles.value)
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
                            changed = true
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
                if (!changed && knownGatewayMac.isNotBlank() && !knownGatewayMac.equals(normalizedGwMac, ignoreCase = true)) {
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

            if (changed || gatewayMacChanged) {
                savePersistedState()
            }
            recomputeCorrelation()
            changed
        }
        clearPinsForProfilesSync(evictedProfileIds)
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
    fun reconcileActiveProfileWithHardwareAndWan(
        gatewaySig: GatewayHardwareSignature? = null,
        wan: WanTelemetry? = null,
        snapshot: LocalNetworkSnapshot = _localNetwork.value,
        expectedEpoch: Long? = null
    ): Boolean {
        awaitHydratedSync()
        var evictedProfileIds: List<String> = emptyList()
        val switched = synchronized(this) {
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
                    evictedProfileIds = setBoundedNetworkProfilesLocked(listOf(fresh) + _networkProfiles.value)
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
                true
            } else {
                // Otherwise enrich active profile with newly discovered modem/router hardware + ISP ASN + WAN IP
                enrichProfileWithHardwareAndWanLocked(currentProf.id, snapshot, effectiveWan, gatewaySig)
                savePersistedState()
                refreshSensorCoverage()
                false
            }
        }
        clearPinsForProfilesSync(evictedProfileIds)
        return switched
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

    fun updateWanTelemetry(telemetry: WanTelemetry, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _wanTelemetry.value = telemetry
            refreshSensorCoverage()
        }
    }

    fun updateWanTelemetryTransform(
        expectedEpoch: Long = -1L,
        transform: (WanTelemetry) -> WanTelemetry
    ): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
            _wanTelemetry.value = transform(_wanTelemetry.value)
            refreshSensorCoverage()
            return true
        }
    }

    fun updatePingTargets(targets: List<PingTargetStats>, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _pingTargets.value = targets
        }
    }

    private fun normalizedValidMac(mac: String): String {
        val norm = mac.trim().uppercase().replace('-', ':')
        return if (norm.isNotBlank() &&
            norm != "00:00:00:00:00:00" &&
            norm != "02:00:00:00:00:00" &&
            norm != "FF:FF:FF:FF:FF:FF"
        ) norm else ""
    }

    fun upsertDevices(
        discovered: List<NetworkDevice>,
        markMissingOffline: Boolean = false,
        expectedEpoch: Long? = null
    ) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            val now = System.currentTimeMillis()
            val newlyDetectedRogues = mutableListOf<NetworkDevice>()
            val existingByKey = _devices.value.associateBy { it.uniqueKey }
            val orderedExisting = _devices.value.sortedWith(
                compareByDescending<NetworkDevice> { it.isOnline }.thenByDescending { it.lastSeenEpochMs }
            )
            // Prefer online/most-recently-seen record when indexing by IP or stableFingerprintKey
            val existingByIp = LinkedHashMap<String, NetworkDevice>()
            val existingByFp = LinkedHashMap<String, NetworkDevice>()
            for (dev in orderedExisting) {
                existingByIp.putIfAbsent(dev.ip, dev)
                val fp = dev.stableFingerprintKey.trim().lowercase()
                if (fp.isNotBlank()) {
                    existingByFp.putIfAbsent(fp, dev)
                }
            }
            val hadBaseline = _devices.value.isNotEmpty()

            val mergedMap = LinkedHashMap<String, NetworkDevice>()
            for (old in _devices.value) {
                mergedMap[old.uniqueKey] = if (markMissingOffline) old.copy(isOnline = false) else old
            }

            fun fpMatches(cand: NetworkDevice, itemFp: String): Boolean {
                val cfp = cand.stableFingerprintKey.trim().lowercase()
                return itemFp.isNotBlank() && cfp.isNotBlank() && itemFp == cfp
            }

            fun fpConflicts(cand: NetworkDevice, itemFp: String): Boolean {
                val cfp = cand.stableFingerprintKey.trim().lowercase()
                return itemFp.isNotBlank() && cfp.isNotBlank() && itemFp != cfp
            }

            for (item in discovered) {
                val byKey = existingByKey[item.uniqueKey]
                val itemMacNorm = normalizedValidMac(item.mac)
                val itemFp = item.stableFingerprintKey.trim().lowercase()
                val prev: NetworkDevice? = if (itemMacNorm.isNotBlank()) {
                    if (byKey != null) {
                        byKey
                    } else {
                        val ipCandidate = existingByIp[item.ip]
                        if (ipCandidate != null) {
                            val prevMacNorm = normalizedValidMac(ipCandidate.mac)
                            if (!fpConflicts(ipCandidate, itemFp) && (prevMacNorm.isBlank() || itemMacNorm == prevMacNorm)) {
                                ipCandidate
                            } else {
                                // D4: Both MACs are non-blank and DIFFERENT (or different stable fingerprints) on same IP
                                mergedMap[ipCandidate.uniqueKey] = ipCandidate.copy(isOnline = false)
                                if (itemFp.isNotBlank()) {
                                    existingByFp[itemFp]?.takeIf { cand ->
                                        normalizedValidMac(cand.mac).let { it.isBlank() || it == itemMacNorm }
                                    }
                                } else null
                            }
                        } else if (itemFp.isNotBlank()) {
                            existingByFp[itemFp]?.takeIf { cand ->
                                normalizedValidMac(cand.mac).let { it.isBlank() || it == itemMacNorm }
                            }
                        } else {
                            null
                        }
                    }
                } else {
                    // Wave 4 Anti-Trust-Hijack for MAC-less / placeholder-MAC devices:
                    // Never auto-inherit isTrusted or customLabel from ipCandidate unless BOTH share matching non-blank stableFingerprintKey.
                    val ipCandidate = byKey ?: existingByIp[item.ip]
                    var ipMatched: NetworkDevice? = null
                    if (ipCandidate != null) {
                        val prevMacNorm = normalizedValidMac(ipCandidate.mac)
                        val sameFp = fpMatches(ipCandidate, itemFp)
                        val conflictFp = fpConflicts(ipCandidate, itemFp)
                        when {
                            conflictFp -> {
                                if (ipCandidate.uniqueKey != item.uniqueKey) {
                                    mergedMap[ipCandidate.uniqueKey] = ipCandidate.copy(isOnline = false)
                                }
                            }
                            sameFp || item.isGateway || item.isLocalDevice -> {
                                ipMatched = ipCandidate
                            }
                            ipCandidate.isTrusted || ipCandidate.customLabel.isNotBlank() || prevMacNorm.isNotBlank() -> {
                                // Refuse trust/label/MAC-host hijack on bare IP reuse
                                if (ipCandidate.uniqueKey != item.uniqueKey) {
                                    mergedMap[ipCandidate.uniqueKey] = ipCandidate.copy(isOnline = false)
                                }
                            }
                            else -> {
                                ipMatched = ipCandidate
                            }
                        }
                    }
                    if (ipMatched != null) {
                        ipMatched
                    } else if (itemFp.isNotBlank()) {
                        // Conversely, correlate MAC-less DHCP IP renewals via exact non-blank stableFingerprintKey
                        existingByFp[itemFp]
                    } else {
                        null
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
                    val prevMacNorm = normalizedValidMac(prev.mac)
                    val mergedMac = itemMacNorm.ifBlank { prevMacNorm }.ifBlank { prev.mac.ifBlank { item.mac } }
                    val mergedHost = item.hostname.ifBlank { prev.hostname }
                    val mergedGateway = prev.isGateway || item.isGateway
                    val mergedLocal = prev.isLocalDevice || item.isLocalDevice
                    val mergedFp = item.stableFingerprintKey.ifBlank { prev.stableFingerprintKey }
                    val mergedEvidence = (prev.identityEvidence + item.identityEvidence).distinct()
                    val mergedConf = maxOf(item.categoryConfidence, prev.categoryConfidence)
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
                        onvifEndpoint = item.onvifEndpoint.ifBlank { prev.onvifEndpoint },
                        categoryConfidence = mergedConf,
                        identityEvidence = mergedEvidence,
                        stableFingerprintKey = mergedFp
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
    }

    fun updateSingleDevice(ip: String, expectedEpoch: Long? = null, transform: (NetworkDevice) -> NetworkDevice) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            _devices.update { list ->
                list.map { if (it.ip == ip) transform(it) else it }
            }
            savePersistedState()
        }
    }

    fun setDeviceTrusted(ip: String, trusted: Boolean) {
        awaitHydratedSync()
        synchronized(this) {
            _devices.update { list ->
                list.map { if (it.ip == ip) it.copy(isTrusted = trusted) else it }
            }
            if (trusted) {
                reconcileResolvedProposalsLocked(persistIfChanged = false)
            }
            savePersistedState()
        }
    }

    fun setDeviceLabel(ip: String, label: String, category: DeviceCategory) {
        updateSingleDevice(ip) { it.copy(customLabel = label.trim(), category = category) }
    }

    fun saveDeviceCredentials(creds: DeviceCredentials, expectedEpoch: Long = -1L): Boolean {
        awaitHydratedSync()
        synchronized(vaultIoLock) {
            val nextMap = synchronized(this) {
                if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
                val profId = creds.networkProfileId.ifBlank { _activeProfileId.value }
                val scoped = creds.copy(networkProfileId = profId)
                val key = if (profId.isBlank()) scoped.ip else "$profId|${scoped.ip}"
                _credentials.value + (key to scoped)
            }
            val saved = vault.saveDeviceCredentials(nextMap)
            refreshVaultHealthWarning()
            if (saved) {
                synchronized(this) {
                    _credentials.value = nextMap
                }
            }
            return saved
        }
    }

    fun getDeviceCredentials(ip: String): DeviceCredentials {
        val profId = _activeProfileId.value
        val map = _credentials.value
        if (profId.isNotBlank()) {
            map["$profId|$ip"]?.let { return it }
        }
        return map[ip] ?: DeviceCredentials(ip = ip, webAdminUrl = "http://$ip", networkProfileId = profId)
    }

    fun recordPacket(record: PacketRecord, expectedEpoch: Long? = null) {
        recordPacketFast(record, expectedEpoch)
    }

    /**
     * Lock-free VPN hot-path packet ingestion:
     * NEVER acquires `SentinelRepository`'s coarse persistence/profile lock (`this`).
     * Buffers into a bounded dedicated ring flushed to `_packets` on a 250ms ticker
     * (or immediately on BLOCKED / FLAGGED / HIGH+ threat packets).
     */
    fun recordPacketFast(pkt: PacketRecord, expectedEpoch: Long? = null) {
        if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return

        var shouldSchedule = false
        var scheduledEpoch = 0L
        var scheduledClearSeq = 0L
        synchronized(packetRingLock) {
            if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
            _totalPacketsInspected.update { it + 1 }
            if (pkt.action == PacketAction.BLOCKED) {
                _totalPacketsBlocked.update { it + 1 }
            }
            if (pkt.direction == TrafficDirection.OUTBOUND) {
                _totalBytesOut.update { it + pkt.sizeBytes }
            } else if (pkt.direction == TrafficDirection.INBOUND) {
                _totalBytesIn.update { it + pkt.sizeBytes }
            }

            if (packetRing.size >= MAX_PACKETS) {
                packetRing.removeLast()
            }
            packetRing.addFirst(pkt)

            val nowNs = System.nanoTime()
            val isUrgent = pkt.action == PacketAction.BLOCKED ||
                pkt.action == PacketAction.FLAGGED ||
                pkt.risk.weight >= RiskLevel.HIGH.weight
            if (isUrgent || lastPacketEmitNs == 0L || (nowNs - lastPacketEmitNs) >= PACKET_EMIT_INTERVAL_NS) {
                lastPacketEmitNs = nowNs
                packetEmitPending = false
                _packets.value = ArrayList(packetRing)
            } else if (!packetEmitPending) {
                packetEmitPending = true
                shouldSchedule = true
                scheduledEpoch = profileEpochSeq.get()
                scheduledClearSeq = packetClearSeq
            }
        }
        if (shouldSchedule) {
            runCatching {
                packetFlushExecutor.schedule(
                    { flushPendingPackets(expectedEpoch = scheduledEpoch, expectedClearSeq = scheduledClearSeq) },
                    PACKET_EMIT_INTERVAL_MS,
                    TimeUnit.MILLISECONDS
                )
            }.onFailure {
                synchronized(packetRingLock) {
                    if (packetClearSeq == scheduledClearSeq) {
                        packetEmitPending = false
                    }
                }
            }
        }
    }

    internal fun flushPendingPackets(expectedEpoch: Long = -1L, expectedClearSeq: Long = -1L) {
        synchronized(packetRingLock) {
            if (!packetEmitPending) return
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
            if (expectedClearSeq >= 0L && expectedClearSeq != packetClearSeq) return
            packetEmitPending = false
            lastPacketEmitNs = System.nanoTime()
            _packets.value = ArrayList(packetRing)
        }
    }

    fun clearPackets() {
        synchronized(packetRingLock) {
            packetRing.clear()
            lastPacketEmitNs = 0L
            packetEmitPending = false
            packetClearSeq++
            _packets.value = emptyList()
        }
    }

    fun updateDlpStats(stats: List<DlpDestinationStat>, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
            _dlpStats.value = stats.sortedByDescending { it.bytesOut }.take(100)
        }
    }

    fun appendTrafficSample(sample: TrafficSample, expectedEpoch: Long? = null) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != -1L && expectedEpoch != profileEpochSeq.get()) return
            _trafficHistory.update { list -> (list + sample).takeLast(45) }
        }
    }

    fun addFirewallRule(
        type: RuleType,
        value: String,
        description: String,
        scopeToCurrentProfile: Boolean? = null,
        expectedEpoch: Long = -1L,
        origin: String = "LOCAL",
        remotePolicyId: String = "",
        expiresAtEpochMs: Long? = null
    ): Boolean {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return false
            val clean = value.trim()
            if (!isValidFirewallRuleValue(type, clean)) return false
            if (_rules.value.size >= MAX_CUSTOM_RULES) return false
            val existing = _rules.value.any { it.type == type && it.value.equals(clean, ignoreCase = true) }
            if (existing) return false

            val isLanIpRule = (type == RuleType.BLOCK_IP || type == RuleType.ALLOW_IP) &&
                PacketCodec.isPrivateOrLanIp(clean.substringBefore("/"))
            val useProfileScope = (scopeToCurrentProfile ?: isLanIpRule) && _activeProfileId.value.isNotBlank()
            val rule = FirewallRule(
                id = "rule-${UUID.randomUUID().toString().take(8)}",
                type = type,
                value = clean,
                enabled = true,
                description = description.ifBlank { "${type.labelVi}: $clean" },
                profileId = if (useProfileScope) _activeProfileId.value else "",
                origin = origin.ifBlank { "LOCAL" },
                remotePolicyId = remotePolicyId,
                expiresAtEpochMs = expiresAtEpochMs
            )
            if (useProfileScope) {
                profileLocalRules = (listOf(rule) + profileLocalRules).take(MAX_CUSTOM_RULES)
            } else {
                globalRules = (listOf(rule) + globalRules).take(MAX_CUSTOM_RULES)
            }
            rulesPolicyVersion.incrementAndGet()
            refreshCombinedRulesLocked()
            reconcileResolvedProposalsLocked(persistIfChanged = false)
            savePersistedState()
            return true
        }
    }

    /**
     * Authoritative reconciliation for `origin == "VPS"` policies ONLY:
     * adds new remote policies, updates changed remote policies (preserving local hit counts),
     * and deletes VPS policies removed remotely — NEVER mutating or deleting `origin == "LOCAL"` rules.
     */
    fun reconcileVpsRules(remoteRules: List<FirewallRule>, expectedEpoch: Long = -1L) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return

            val existingVpsByKey = LinkedHashMap<String, FirewallRule>()
            (profileLocalRules + globalRules)
                .filter { it.origin.equals("VPS", ignoreCase = true) }
                .forEach { existing ->
                    val key = existing.remotePolicyId.ifBlank { existing.id }
                    existingVpsByKey[key] = existing
                }

            val localNonVpsGlobal = globalRules.filterNot { it.origin.equals("VPS", ignoreCase = true) }
            val localNonVpsProfile = profileLocalRules.filterNot { it.origin.equals("VPS", ignoreCase = true) }
            val nonVpsIds = (localNonVpsGlobal + localNonVpsProfile).map { it.id }.toSet()
            val nonVpsCount = (localNonVpsProfile + localNonVpsGlobal).distinctBy { it.id }.size
            val vpsBudget = (MAX_CUSTOM_RULES - nonVpsCount).coerceAtLeast(0)

            val usedIds = HashSet<String>(nonVpsIds)
            val seenPolIds = HashSet<String>()
            val reconciledVps = remoteRules
                .asSequence()
                .filter { isValidFirewallRuleValue(it.type, it.value) }
                .mapNotNull { raw ->
                    val trimmedVal = raw.value.trim()
                    val polId = raw.remotePolicyId.trim().ifBlank {
                        raw.id.trim().ifBlank { "${raw.type.name}:${trimmedVal.lowercase()}" }
                    }
                    if (!seenPolIds.add(polId)) return@mapNotNull null

                    val rawId = raw.id.trim()
                    val baseCandidate = rawId.ifBlank { "vps-$polId" }
                    val prev = existingVpsByKey[polId] ?: existingVpsByKey[baseCandidate]
                    var finalId = prev?.id?.takeIf { it.isNotBlank() && it !in usedIds } ?: baseCandidate
                    if (finalId in usedIds) {
                        var attempt = "vps-$finalId"
                        var suffix = 2
                        while (attempt in usedIds) {
                            attempt = "vps-$polId-$suffix"
                            suffix++
                        }
                        finalId = attempt
                    }
                    usedIds.add(finalId)

                    raw.copy(
                        id = finalId,
                        value = trimmedVal,
                        origin = "VPS",
                        remotePolicyId = polId,
                        hitCount = prev?.hitCount ?: raw.hitCount,
                        createdAtMs = prev?.createdAtMs ?: raw.createdAtMs,
                        profileId = ""
                    )
                }
                .take(vpsBudget)
                .toList()

            profileLocalRules = localNonVpsProfile
            globalRules = localNonVpsGlobal + reconciledVps
            rulesPolicyVersion.incrementAndGet()
            refreshCombinedRulesLocked()
            savePersistedState()
        }
    }

    fun isValidFirewallRuleValue(type: RuleType, rawValue: String): Boolean =
        Companion.isValidFirewallRuleValue(type, rawValue)

    fun setFirewallRuleEnabled(id: String, enabled: Boolean, expectedEpoch: Long = -1L): Boolean {
        awaitHydratedSync()
        synchronized(this) {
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
                rulesPolicyVersion.incrementAndGet()
                refreshCombinedRulesLocked()
                savePersistedState()
            }
            return found
        }
    }

    fun toggleFirewallRule(id: String) {
        awaitHydratedSync()
        synchronized(this) {
            profileLocalRules = profileLocalRules.map { if (it.id == id) it.copy(enabled = !it.enabled) else it }
            globalRules = globalRules.map { if (it.id == id) it.copy(enabled = !it.enabled) else it }
            rulesPolicyVersion.incrementAndGet()
            refreshCombinedRulesLocked()
            savePersistedState()
        }
    }

    fun deleteFirewallRule(id: String) {
        awaitHydratedSync()
        synchronized(this) {
            pendingRuleHits.remove(id)
            profileLocalRules = profileLocalRules.filterNot { it.id == id }
            globalRules = globalRules.filterNot { it.id == id }
            rulesPolicyVersion.incrementAndGet()
            refreshCombinedRulesLocked()
            savePersistedState()
        }
    }

    fun incrementRuleHit(id: String, expectedEpoch: Long = -1L) {
        incrementRuleHitFast(id, expectedEpoch)
    }

    /**
     * Lock-free per-packet firewall rule hit accumulator using [ConcurrentHashMap] + [AtomicLong],
     * batched into `_rules` every 1s (or on demand via [flushRuleHitsNow]).
     */
    fun incrementRuleHitFast(ruleId: String, expectedEpoch: Long = -1L) {
        if (expectedEpoch > 0L && expectedEpoch != profileEpochSeq.get()) return
        if (ruleId.isBlank()) return
        pendingRuleHits.computeIfAbsent(ruleId) { AtomicLong(0L) }.incrementAndGet()
        if (ruleHitFlushScheduled.compareAndSet(false, true)) {
            runCatching {
                packetFlushExecutor.schedule({ flushRuleHitsNow() }, RULE_HIT_FLUSH_INTERVAL_MS, TimeUnit.MILLISECONDS)
            }.onFailure {
                ruleHitFlushScheduled.set(false)
            }
        }
    }

    fun flushRuleHitsNow() {
        ruleHitFlushScheduled.set(false)
        if (pendingRuleHits.isEmpty()) return
        val drained = HashMap<String, Long>()
        for (key in pendingRuleHits.keys) {
            val delta = pendingRuleHits[key]?.getAndSet(0L) ?: 0L
            if (delta > 0L) {
                drained[key] = delta
            }
        }
        synchronized(this) {
            val activeIds = HashSet<String>(profileLocalRules.size + globalRules.size).apply {
                profileLocalRules.forEach { add(it.id) }
                globalRules.forEach { add(it.id) }
            }
            pendingRuleHits.keys.removeAll { it !in activeIds }
            if (drained.isEmpty()) return
            var anyUpdated = false
            profileLocalRules = profileLocalRules.map { rule ->
                val d = drained[rule.id]
                if (d != null && d > 0L) {
                    anyUpdated = true
                    rule.copy(hitCount = rule.hitCount + d)
                } else rule
            }
            globalRules = globalRules.map { rule ->
                val d = drained[rule.id]
                if (d != null && d > 0L) {
                    anyUpdated = true
                    rule.copy(hitCount = rule.hitCount + d)
                } else rule
            }
            if (anyUpdated) {
                refreshCombinedRulesLocked()
            }
        }
    }

    fun addAlert(
        severity: AlertSeverity,
        category: AlertCategory,
        title: String,
        detail: String,
        sourceIp: String = "",
        targetIp: String = "",
        expectedEpoch: Long? = null
    ) {
        awaitHydratedSync()
        synchronized(this) {
            if (expectedEpoch != null && expectedEpoch != profileEpochSeq.get()) return
            val now = System.currentTimeMillis()
            val cleanTarget = targetIp.trim().lowercase()
            val duplicate = _alerts.value.take(15).any { existing ->
                if (existing.category != category || (now - existing.timestampMs) >= 15_000L) {
                    false
                } else if (category == AlertCategory.DNS_TUNNEL || category == AlertCategory.WAN_OUTAGE) {
                    existing.targetIp.trim().lowercase() == cleanTarget
                } else {
                    existing.title == title && existing.sourceIp == sourceIp
                }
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
    }

    fun acknowledgeAllAlerts() {
        awaitHydratedSync()
        synchronized(this) {
            _alerts.update { list -> list.map { it.copy(acknowledged = true) } }
            savePersistedState()
        }
    }

    fun clearAlerts() {
        awaitHydratedSync()
        synchronized(this) {
            _alerts.value = emptyList()
            onCancelAlertNotifications()
            savePersistedState()
        }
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
        const val MAX_CUSTOM_RULES = 500
        const val META_LEGACY_V2_CORRUPT_WARNING = "legacy_v2_corrupt_warning"
        const val KEY_AUTONOMY_V31_BOOTSTRAPPED = "autonomy_v31_bootstrapped"
        const val DEFAULT_RECOVERY_PROFILE_ID = "prof-default"
        private const val PROPOSAL_DISMISS_SUPPRESSION_MS = 24L * 3_600_000L
        private const val MAX_PACKETS = 1500
        private const val MAX_DEVICES = 256
        private const val MAX_FIREWALL_RULES = MAX_CUSTOM_RULES
        private const val MAX_NETWORK_PROFILES = 24
        private const val MAX_CONFIG_BACKUP_BYTES = 64 * 1024
        private const val PACKET_EMIT_INTERVAL_MS = 250L
        private const val PACKET_EMIT_INTERVAL_NS = PACKET_EMIT_INTERVAL_MS * 1_000_000L
        private const val RULE_HIT_FLUSH_INTERVAL_MS = 1000L
        private const val DOMAIN_STATS_PERSIST_INTERVAL_MS = 10_000L

        private val PORT_TOKEN_REGEX = Regex("^\\d{1,5}(-\\d{1,5})?$")
        private val STRICT_RFC_DOMAIN_REGEX = Regex(
            "^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{1,59})$"
        )

        fun defaultPlaybooksForProfile(profileId: String): List<AutomationPlaybook> =
            com.lanwan.sentinel.engine.soc.AutomationPlaybookEngine.defaultPresets(profileId)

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
                RuleType.BLOCK_IP, RuleType.ALLOW_IP -> {
                    if (clean.any { it.isWhitespace() }) return false
                    val parts = clean.split("/")
                    if (parts.size > 2) return false
                    val addrPart = parts[0]
                    val ipBytes = PacketCodec.parseIpv4Bytes(addrPart)
                    if (ipBytes != null) {
                        if ((ipBytes[0].toInt() and 0xFF) == 0) return false
                        if (parts.size == 2) {
                            val prefix = parts[1].toIntOrNull() ?: return false
                            prefix in 8..32
                        } else {
                            true
                        }
                    } else if (addrPart.contains(':')) {
                        if (!addrPart.all { it in "0123456789abcdefABCDEF:." }) return false
                        val parsed = runCatching { InetAddress.getByName(addrPart) }.getOrNull() as? Inet6Address
                            ?: return false
                        if (parsed.isAnyLocalAddress) return false
                        if (parts.size == 2) {
                            val prefix = parts[1].toIntOrNull() ?: return false
                            prefix in 8..128
                        } else {
                            true
                        }
                    } else {
                        false
                    }
                }
                RuleType.BLOCK_DOMAIN, RuleType.ALLOW_DOMAIN -> {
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
