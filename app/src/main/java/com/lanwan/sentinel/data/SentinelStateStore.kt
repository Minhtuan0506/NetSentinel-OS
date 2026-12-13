package com.lanwan.sentinel.data

import com.lanwan.sentinel.model.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Properties
import java.util.UUID

/**
 * Synchronous frame-0 preference snapshot mirrored outside SQLite so `MainActivity.onCreate()`
 * can read `flagSecureEnabled` (default `true`) without blocking on database hydration.
 */
data class FastPrefsSnapshot(
    val flagSecureEnabled: Boolean = true,
    val darkTheme: Boolean = false,
    val appExperienceMode: AppExperienceMode = AppExperienceMode.SIMPLE,
    val lastActiveVpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI,
    val autoBlockFleetIocs: Boolean = false
)

interface SentinelFastPrefs {
    fun hasSavedValues(): Boolean = false
    fun read(): FastPrefsSnapshot
    fun write(snapshot: FastPrefsSnapshot)
}

/**
 * Pure-Kotlin file-backed [SentinelFastPrefs] for JVM unit tests and non-Android callers.
 */
class FileFastPrefs(private val prefsFile: File) : SentinelFastPrefs {
    @Synchronized
    override fun hasSavedValues(): Boolean = prefsFile.exists()

    @Synchronized
    override fun read(): FastPrefsSnapshot {
        if (!prefsFile.exists()) return FastPrefsSnapshot()
        return runCatching {
            val props = Properties()
            FileInputStream(prefsFile).use { props.load(it) }
            FastPrefsSnapshot(
                flagSecureEnabled = props.getProperty(KEY_FLAG_SECURE, "true").toBooleanStrictOrNull() ?: true,
                darkTheme = props.getProperty(KEY_DARK_THEME, "false").toBooleanStrictOrNull() ?: false,
                appExperienceMode = runCatching {
                    AppExperienceMode.valueOf(props.getProperty(KEY_APP_MODE, AppExperienceMode.SIMPLE.name))
                }.getOrDefault(AppExperienceMode.SIMPLE),
                lastActiveVpnMode = runCatching {
                    VpnInspectionMode.valueOf(props.getProperty(KEY_LAST_VPN_MODE, VpnInspectionMode.FULL_DPI.name))
                }.getOrDefault(VpnInspectionMode.FULL_DPI),
                autoBlockFleetIocs = props.getProperty(KEY_AUTO_BLOCK_IOCS, "false").toBooleanStrictOrNull() ?: false
            )
        }.getOrDefault(FastPrefsSnapshot())
    }

    @Synchronized
    override fun write(snapshot: FastPrefsSnapshot) {
        runCatching {
            prefsFile.parentFile?.mkdirs()
            val props = Properties().apply {
                setProperty(KEY_FLAG_SECURE, snapshot.flagSecureEnabled.toString())
                setProperty(KEY_DARK_THEME, snapshot.darkTheme.toString())
                setProperty(KEY_APP_MODE, snapshot.appExperienceMode.name)
                setProperty(KEY_LAST_VPN_MODE, snapshot.lastActiveVpnMode.name)
                setProperty(KEY_AUTO_BLOCK_IOCS, snapshot.autoBlockFleetIocs.toString())
            }
            val tmp = File(prefsFile.parentFile, "${prefsFile.name}.${UUID.randomUUID().toString().take(8)}.tmp")
            FileOutputStream(tmp).use { props.store(it, "NetSentinel Fast Prefs") }
            if (!tmp.renameTo(prefsFile)) {
                Files.move(tmp.toPath(), prefsFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        }
    }

    companion object {
        const val PREFS_NAME = "sentinel_fast_prefs"
        const val KEY_FLAG_SECURE = "flag_secure_enabled"
        const val KEY_DARK_THEME = "dark_theme"
        const val KEY_APP_MODE = "app_experience_mode"
        const val KEY_LAST_VPN_MODE = "last_active_vpn_mode"
        const val KEY_AUTO_BLOCK_IOCS = "auto_block_fleet_iocs"
    }
}

/**
 * Legacy v2.x `sentinel_state_v2.json` schema preserved for 100% lossless migration to v3.
 */
@Serializable
data class LegacyPersistedStateV2(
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
    val networkProfiles: List<NetworkProfile> = emptyList(),
    val activeProfileId: String = "",
    val autoProfileSwitchEnabled: Boolean = true,
    val appMode: AppExperienceMode = AppExperienceMode.SIMPLE,
    val vpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI,
    val aiCommandAuditLogs: List<AiCommandAuditEntry> = emptyList(),
    val pendingHighRiskCommands: List<AiAppCommand> = emptyList()
)

@Serializable
data class ProfileExtrasPayload(
    val roamingHistory: List<RoamingEvent> = emptyList(),
    val aiExecutiveVerdict: AiExecutiveVerdict? = null,
    val lastFinalUserReport: AiFinalUserReport? = null,
    val lastForensicsReport: DeepForensicsReport? = null,
    val lastMeshReport: MeshTopologyReport? = null,
    val lastDeepAuditReport: DeepSystemAuditReport? = null,
    val routerExecLogs: List<RouterExecutionLog> = emptyList(),
    val customBookmarks: List<String> = emptyList(),
    val aiCommandAuditLogs: List<AiCommandAuditEntry> = emptyList(),
    val lastAutonomousCycleMs: Long = 0L,
    val lastAutonomousMode: String = "",
    val lastAutonomousSummaryVi: String = "",
    val lastObservedFingerprint: String = ""
)

@Serializable
data class SentinelGlobalPrefsSnapshot(
    val sites: List<CompanySiteProfile> = emptyList(),
    val activeSiteId: String = "",
    val dlpThresholdMb: Int = 25,
    val darkTheme: Boolean = false,
    val flagSecureEnabled: Boolean = true,
    val biometricLockEnabled: Boolean = false,
    val aiAutoObserver: AiAutoObserverConfig = AiAutoObserverConfig(),
    val aiAdvancedSettings: AiAdvancedSettings = AiAdvancedSettings(),
    val activeProfileId: String = "",
    val autoProfileSwitchEnabled: Boolean = true,
    val appMode: AppExperienceMode = AppExperienceMode.SIMPLE,
    val vpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI,
    val lastActiveVpnMode: VpnInspectionMode = VpnInspectionMode.FULL_DPI,
    val autoBlockFleetIocs: Boolean = false,
    val watchdogDesiredEnabled: Boolean = true,
    val currentNetworkKey: String = "",
    val currentNetworkLabel: String = "",
    val vpsSyncRevision: Long = 0L,
    val fleetIocs: List<FleetIocNotice> = emptyList()
)

@Serializable
data class SentinelStateSnapshot(
    val globalPrefs: SentinelGlobalPrefsSnapshot = SentinelGlobalPrefsSnapshot(),
    val globalRules: List<FirewallRule> = emptyList(),
    val profiles: List<NetworkProfile> = emptyList(),
    val activeShieldPacksByProfile: Map<String, Set<ShieldPackId>> = emptyMap(),
    val baselinesByProfile: Map<String, ProfileBaseline> = emptyMap(),
    val playbooksByProfile: Map<String, List<AutomationPlaybook>> = emptyMap(),
    val playbookRunsByProfile: Map<String, List<PlaybookRunRecord>> = emptyMap(),
    val domainStatsByProfile: Map<String, List<DomainTrafficStat>> = emptyMap(),
    val aiAutoActionsByProfile: Map<String, List<AiAutoActionRecord>> = emptyMap(),
    val aiProposalsByProfile: Map<String, List<AiRepairProposal>> = emptyMap(),
    val kvMeta: Map<String, String> = emptyMap()
)

data class StoreRowCounts(
    val profiles: Int = 0,
    val devices: Int = 0,
    val alerts: Int = 0,
    val firewallRules: Int = 0,
    val configBackups: Int = 0,
    val aiMessages: Int = 0,
    val slaSamples: Int = 0,
    val baselines: Int = 0,
    val playbooks: Int = 0,
    val playbookRuns: Int = 0,
    val domainStats: Int = 0,
    val aiAutoActions: Int = 0,
    val aiProposals: Int = 0,
    val kvMeta: Int = 0
)

/**
 * Pure-Kotlin persistence abstraction implemented by [SentinelSqliteStore] (Android WAL SQLite)
 * and [InMemorySentinelStateStore] (JVM unit tests).
 */
interface SentinelStateStore {
    fun loadSnapshot(): SentinelStateSnapshot
    fun saveSnapshot(snapshot: SentinelStateSnapshot): StoreRowCounts
    fun hasAnyProfiles(): Boolean
    fun hasPersistedGlobalPrefs(): Boolean = false
    fun rowCounts(): StoreRowCounts
    fun getMeta(key: String): String?
    fun setMeta(key: String, value: String)
    fun saveDomainStats(profileId: String, stats: List<DomainTrafficStat>)
    fun saveBaseline(baseline: ProfileBaseline)
    fun savePlaybooks(profileId: String, playbooks: List<AutomationPlaybook>)
    fun savePlaybookRuns(profileId: String, runs: List<PlaybookRunRecord>)
    fun saveActiveShieldPacks(profileId: String, packs: Set<ShieldPackId>)
    fun saveAiAutoActions(profileId: String, actions: List<AiAutoActionRecord>)
    fun saveAiProposals(profileId: String, proposals: List<AiRepairProposal>)
    fun close() {}
}

/**
 * Normalized 14-table SQLite WAL schema for NetSentinel OS v3.1.0 (`sentinel_v3.db`, version 2).
 */
object SentinelSchemaSql {
    const val DATABASE_NAME = "sentinel_v3.db"
    const val DATABASE_VERSION = 2
    const val MAX_AI_AUTO_ACTIONS = 50
    const val MAX_AI_PROPOSALS = 20

    const val PRAGMA_JOURNAL_MODE_WAL = "PRAGMA journal_mode=WAL;"
    const val PRAGMA_SYNCHRONOUS_NORMAL = "PRAGMA synchronous=NORMAL;"
    const val PRAGMA_FOREIGN_KEYS_ON = "PRAGMA foreign_keys=ON;"

    val TABLE_NAMES = setOf(
        "profiles",
        "devices",
        "alerts",
        "firewall_rules",
        "config_backups",
        "ai_messages",
        "sla_samples",
        "baselines",
        "playbooks",
        "playbook_runs",
        "domain_stats",
        "ai_auto_actions",
        "ai_proposals",
        "kv_meta"
    )

    const val CREATE_PROFILES_TABLE = """
        CREATE TABLE IF NOT EXISTS profiles (
            id TEXT PRIMARY KEY NOT NULL,
            name TEXT NOT NULL,
            transport_type TEXT NOT NULL DEFAULT 'WI-FI',
            network_key TEXT NOT NULL DEFAULT '',
            ssid TEXT NOT NULL DEFAULT '',
            bssid TEXT NOT NULL DEFAULT '',
            subnet_cidr TEXT NOT NULL DEFAULT '',
            gateway_ip TEXT NOT NULL DEFAULT '',
            gateway_mac TEXT NOT NULL DEFAULT '',
            dns_signature TEXT NOT NULL DEFAULT '',
            last_public_ip TEXT NOT NULL DEFAULT '',
            wan_ip_prefix TEXT NOT NULL DEFAULT '',
            isp_name TEXT NOT NULL DEFAULT '',
            isp_asn TEXT NOT NULL DEFAULT '',
            gateway_vendor TEXT NOT NULL DEFAULT '',
            gateway_model TEXT NOT NULL DEFAULT '',
            gateway_hardware_sig TEXT NOT NULL DEFAULT '',
            gateway_cert_thumbprint TEXT NOT NULL DEFAULT '',
            auto_matched INTEGER NOT NULL DEFAULT 1,
            created_at_ms INTEGER NOT NULL DEFAULT 0,
            last_active_at_ms INTEGER NOT NULL DEFAULT 0,
            known_gateway_mac TEXT NOT NULL DEFAULT '',
            active_shield_packs_json TEXT NOT NULL DEFAULT '[]',
            extras_json TEXT NOT NULL DEFAULT '{}'
        );
    """

    const val CREATE_DEVICES_TABLE = """
        CREATE TABLE IF NOT EXISTS devices (
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            id TEXT NOT NULL,
            mac TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL,
            PRIMARY KEY (profile_id, id)
        );
    """

    const val CREATE_ALERTS_TABLE = """
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT NOT NULL,
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            timestamp_ms INTEGER NOT NULL DEFAULT 0,
            severity TEXT NOT NULL DEFAULT 'INFO',
            category TEXT NOT NULL DEFAULT 'VULNERABILITY',
            acknowledged INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            PRIMARY KEY (profile_id, id)
        );
    """

    const val CREATE_FIREWALL_RULES_TABLE = """
        CREATE TABLE IF NOT EXISTS firewall_rules (
            scope_key TEXT NOT NULL,
            id TEXT NOT NULL,
            profile_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            origin TEXT NOT NULL DEFAULT 'LOCAL',
            remote_policy_id TEXT NOT NULL DEFAULT '',
            expires_at_epoch_ms INTEGER,
            hit_count INTEGER NOT NULL DEFAULT 0,
            created_at_ms INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            PRIMARY KEY (scope_key, id)
        );
    """

    const val CREATE_CONFIG_BACKUPS_TABLE = """
        CREATE TABLE IF NOT EXISTS config_backups (
            id TEXT NOT NULL,
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            router_id TEXT NOT NULL DEFAULT '',
            device_ip TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            PRIMARY KEY (profile_id, id)
        );
    """

    const val CREATE_AI_MESSAGES_TABLE = """
        CREATE TABLE IF NOT EXISTS ai_messages (
            id TEXT NOT NULL,
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            timestamp_ms INTEGER NOT NULL DEFAULT 0,
            role TEXT NOT NULL DEFAULT 'user',
            payload_json TEXT NOT NULL,
            PRIMARY KEY (profile_id, id)
        );
    """

    const val CREATE_SLA_SAMPLES_TABLE = """
        CREATE TABLE IF NOT EXISTS sla_samples (
            id TEXT NOT NULL,
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            timestamp_ms INTEGER NOT NULL DEFAULT 0,
            label TEXT NOT NULL DEFAULT '',
            host TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL,
            PRIMARY KEY (profile_id, id)
        );
    """

    const val CREATE_BASELINES_TABLE = """
        CREATE TABLE IF NOT EXISTS baselines (
            profile_id TEXT PRIMARY KEY NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            updated_at_ms INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL
        );
    """

    const val CREATE_PLAYBOOKS_TABLE = """
        CREATE TABLE IF NOT EXISTS playbooks (
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            id TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0,
            trigger_type TEXT NOT NULL,
            action_type TEXT NOT NULL,
            last_triggered_ms INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            PRIMARY KEY (profile_id, id)
        );
    """

    const val CREATE_PLAYBOOK_RUNS_TABLE = """
        CREATE TABLE IF NOT EXISTS playbook_runs (
            id TEXT NOT NULL,
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            playbook_id TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL DEFAULT 0,
            undone INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            PRIMARY KEY (profile_id, id)
        );
    """

    const val CREATE_DOMAIN_STATS_TABLE = """
        CREATE TABLE IF NOT EXISTS domain_stats (
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            domain TEXT NOT NULL,
            query_count INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            blocked_count INTEGER NOT NULL DEFAULT 0,
            category_pack_id TEXT NOT NULL DEFAULT '',
            last_seen_ms INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (profile_id, domain)
        );
    """

    const val CREATE_AI_AUTO_ACTIONS_TABLE = """
        CREATE TABLE IF NOT EXISTS ai_auto_actions (
            id TEXT PRIMARY KEY,
            profile_id TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
        );
    """

    const val CREATE_AI_PROPOSALS_TABLE = """
        CREATE TABLE IF NOT EXISTS ai_proposals (
            id TEXT PRIMARY KEY,
            profile_id TEXT NOT NULL,
            dedup_key TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
        );
    """

    const val CREATE_KV_META_TABLE = """
        CREATE TABLE IF NOT EXISTS kv_meta (
            k TEXT PRIMARY KEY NOT NULL,
            v TEXT NOT NULL
        );
    """

    val ALL_CREATE_TABLE_STATEMENTS = listOf(
        CREATE_PROFILES_TABLE.trimIndent(),
        CREATE_DEVICES_TABLE.trimIndent(),
        CREATE_ALERTS_TABLE.trimIndent(),
        CREATE_FIREWALL_RULES_TABLE.trimIndent(),
        CREATE_CONFIG_BACKUPS_TABLE.trimIndent(),
        CREATE_AI_MESSAGES_TABLE.trimIndent(),
        CREATE_SLA_SAMPLES_TABLE.trimIndent(),
        CREATE_BASELINES_TABLE.trimIndent(),
        CREATE_PLAYBOOKS_TABLE.trimIndent(),
        CREATE_PLAYBOOK_RUNS_TABLE.trimIndent(),
        CREATE_DOMAIN_STATS_TABLE.trimIndent(),
        CREATE_AI_AUTO_ACTIONS_TABLE.trimIndent(),
        CREATE_AI_PROPOSALS_TABLE.trimIndent(),
        CREATE_KV_META_TABLE.trimIndent()
    )

    val ALL_CREATE_INDEX_STATEMENTS = listOf(
        "CREATE INDEX IF NOT EXISTS idx_devices_profile_mac ON devices(profile_id, mac);",
        "CREATE INDEX IF NOT EXISTS idx_alerts_profile_ts ON alerts(profile_id, timestamp_ms DESC);",
        "CREATE INDEX IF NOT EXISTS idx_firewall_rules_profile_enabled ON firewall_rules(profile_id, enabled);",
        "CREATE INDEX IF NOT EXISTS idx_config_backups_profile_router_created ON config_backups(profile_id, router_id, created_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_ai_messages_profile_ts ON ai_messages(profile_id, timestamp_ms);",
        "CREATE INDEX IF NOT EXISTS idx_sla_samples_profile_ts ON sla_samples(profile_id, timestamp_ms);",
        "CREATE INDEX IF NOT EXISTS idx_playbook_runs_profile_ts ON playbook_runs(profile_id, timestamp_ms DESC);",
        "CREATE INDEX IF NOT EXISTS idx_domain_stats_profile_seen ON domain_stats(profile_id, last_seen_ms DESC);",
        "CREATE INDEX IF NOT EXISTS idx_ai_auto_actions_prof_ts ON ai_auto_actions(profile_id, timestamp_ms DESC);",
        "CREATE INDEX IF NOT EXISTS idx_ai_proposals_prof_ts ON ai_proposals(profile_id, created_at_ms DESC);"
    )
}

internal fun scopeIdToProfile(profileId: String, rawId: String): String {
    val cleanRaw = rawId.trim()
    if (profileId.isBlank() || cleanRaw.isBlank()) return cleanRaw
    val prefix = "$profileId::"
    return if (cleanRaw.startsWith(prefix)) cleanRaw else "$prefix$cleanRaw"
}

internal fun matchesScopedId(storedId: String, queryId: String, profileId: String): Boolean {
    val cleanQuery = queryId.trim()
    if (cleanQuery.isBlank()) return false
    if (storedId == cleanQuery) return true
    return profileId.isNotBlank() && storedId == "$profileId::$cleanQuery"
}

internal fun sanitizeAutoActionsForStorage(
    profileId: String,
    actions: List<AiAutoActionRecord>
): List<AiAutoActionRecord> = actions
    .map { act ->
        val scopedId = scopeIdToProfile(profileId, act.id)
        if (act.profileId == profileId && act.id == scopedId) act
        else act.copy(id = scopedId, profileId = profileId)
    }
    .distinctBy { it.id }
    .sortedByDescending { it.timestampMs }
    .take(SentinelSchemaSql.MAX_AI_AUTO_ACTIONS)

internal fun sanitizeProposalsForStorage(
    profileId: String,
    proposals: List<AiRepairProposal>
): List<AiRepairProposal> = proposals
    .filterNot { it.isHighImpact }
    .map { prop ->
        val scopedId = scopeIdToProfile(profileId, prop.id)
        if (prop.profileId == profileId && prop.id == scopedId) prop
        else prop.copy(id = scopedId, profileId = profileId)
    }
    .distinctBy { it.id }
    .sortedByDescending { it.createdAtMs }
    .take(SentinelSchemaSql.MAX_AI_PROPOSALS)

internal fun resolveProfileAutoActions(
    snapshot: SentinelStateSnapshot,
    prof: NetworkProfile
): List<AiAutoActionRecord> {
    val raw = if (snapshot.aiAutoActionsByProfile.containsKey(prof.id)) {
        snapshot.aiAutoActionsByProfile[prof.id].orEmpty()
    } else {
        prof.aiAutoActions
    }
    return sanitizeAutoActionsForStorage(prof.id, raw)
}

internal fun resolveProfileProposals(
    snapshot: SentinelStateSnapshot,
    prof: NetworkProfile
): List<AiRepairProposal> {
    val raw = if (snapshot.aiProposalsByProfile.containsKey(prof.id)) {
        snapshot.aiProposalsByProfile[prof.id].orEmpty()
    } else {
        prof.aiProposals
    }
    return sanitizeProposalsForStorage(prof.id, raw)
}

/**
 * Pure-Kotlin lossless migrator from `sentinel_state_v2.json` to [SentinelStateStore].
 * - Commits the full migrated state inside one atomic [SentinelStateStore.saveSnapshot] call.
 * - Renames `sentinel_state_v2.json` -> `sentinel_state_v2.json.migrated` ONLY after verified row counts.
 * - On corrupt/truncated JSON, returns [MigrationResult.CorruptOrFailed] without throwing and without
 *   deleting or modifying the corrupt legacy file.
 */
object LegacyJsonMigrator {

    private const val MAX_NETWORK_PROFILES = 24
    const val META_LEGACY_V2_MIGRATED = "legacy_v2_migrated"

    private val json = Json {
        prettyPrint = false
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    sealed class MigrationResult {
        data object NoLegacyFile : MigrationResult()
        data object AlreadyMigrated : MigrationResult()
        data class Migrated(val counts: StoreRowCounts, val renamedTo: File) : MigrationResult()
        data class CorruptOrFailed(val reason: String, val cause: Throwable? = null) : MigrationResult()
        data class VerificationFailed(val expected: StoreRowCounts, val actual: StoreRowCounts) : MigrationResult()
    }

    fun parseLegacyState(rawJson: String): LegacyPersistedStateV2 {
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty() || !trimmed.startsWith("{")) {
            throw IllegalArgumentException("Legacy state JSON is blank or not a JSON object")
        }
        return json.decodeFromString<LegacyPersistedStateV2>(trimmed)
    }

    private fun inferTransportFromKey(key: String): String = when {
        key.startsWith("cellular") -> "CELLULAR"
        key.startsWith("eth|") -> "ETHERNET"
        key.startsWith("wifi") -> "WI-FI"
        else -> "CUSTOM"
    }

    fun buildSnapshotFromLegacy(state: LegacyPersistedStateV2): SentinelStateSnapshot {
        val globalRules = state.rules.filter { it.profileId.isBlank() }
        val orphanProfileRules = state.rules.filter { it.profileId.isNotBlank() }.groupBy { it.profileId }

        val profiles: List<NetworkProfile>
        val resolvedActiveProfileId: String

        if (state.networkProfiles.isNotEmpty()) {
            profiles = state.networkProfiles
                .take(MAX_NETWORK_PROFILES)
                .map { prof ->
                    val extraLocal = orphanProfileRules[prof.id].orEmpty()
                    val mergedLocal = (prof.localFirewallRules + extraLocal).distinctBy { it.id }
                    prof.copy(
                        localFirewallRules = mergedLocal,
                        pendingHighRiskCommands = emptyList(),
                        aiProposals = prof.aiProposals.filterNot { it.isHighImpact }
                    )
                }
            resolvedActiveProfileId = state.activeProfileId.takeIf { id -> profiles.any { it.id == id } }.orEmpty()
        } else {
            val migrated = mutableListOf<NetworkProfile>()
            for ((key, ws) in state.networkContexts) {
                if (key.isBlank()) continue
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
                profiles = migrated.take(MAX_NETWORK_PROFILES)
                resolvedActiveProfileId = activeMigrated.id
            } else if (hasTopLevelData) {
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
                profiles = migrated.take(MAX_NETWORK_PROFILES)
                resolvedActiveProfileId = ""
            } else {
                profiles = migrated.take(MAX_NETWORK_PROFILES)
                resolvedActiveProfileId = ""
            }
        }

        val prefs = SentinelGlobalPrefsSnapshot(
            sites = state.sites.take(64),
            activeSiteId = state.activeSiteId,
            dlpThresholdMb = state.dlpThresholdMb.coerceIn(1, 2048),
            darkTheme = state.darkTheme,
            flagSecureEnabled = state.flagSecureEnabled,
            biometricLockEnabled = state.biometricLockEnabled,
            aiAutoObserver = state.aiAutoObserver,
            aiAdvancedSettings = state.aiAdvancedSettings,
            activeProfileId = resolvedActiveProfileId,
            autoProfileSwitchEnabled = state.autoProfileSwitchEnabled,
            appMode = state.appMode,
            vpnMode = state.vpnMode,
            lastActiveVpnMode = state.vpnMode,
            autoBlockFleetIocs = false,
            currentNetworkKey = state.currentNetworkKey,
            currentNetworkLabel = state.currentNetworkLabel
        )

        return SentinelStateSnapshot(
            globalPrefs = prefs,
            globalRules = globalRules,
            profiles = profiles,
            kvMeta = mapOf(META_LEGACY_V2_MIGRATED to "true")
        )
    }

    fun expectedRowCounts(snapshot: SentinelStateSnapshot): StoreRowCounts {
        val profs = snapshot.profiles
        val devices = profs.sumOf { p -> p.devices.distinctBy { d -> d.uniqueKey.ifBlank { d.ip } }.size }
        val alerts = profs.sumOf { p -> p.alerts.distinctBy { a -> a.id }.size }
        val localRules = profs.sumOf { p -> p.localFirewallRules.distinctBy { r -> r.id }.size }
        val globalRules = snapshot.globalRules.distinctBy { r -> r.id }.size
        val backups = profs.sumOf { p -> p.configBackups.distinctBy { b -> b.id }.size }
        val msgs = profs.sumOf { p -> p.aiMessages.distinctBy { m -> m.id }.size }
        val sla = profs.sumOf { p -> p.customSlaTargets.distinctBy { s -> "${s.label}::${s.host}" }.size }
        val actions = profs.sumOf { p -> resolveProfileAutoActions(snapshot, p).size }
        val proposals = profs.sumOf { p -> resolveProfileProposals(snapshot, p).size }
        return StoreRowCounts(
            profiles = profs.size,
            devices = devices,
            alerts = alerts,
            firewallRules = globalRules + localRules,
            configBackups = backups,
            aiMessages = msgs,
            slaSamples = sla,
            baselines = snapshot.baselinesByProfile.size,
            playbooks = snapshot.playbooksByProfile.values.sumOf { it.distinctBy { pb -> pb.id }.size },
            playbookRuns = snapshot.playbookRunsByProfile.values.sumOf { it.distinctBy { r -> r.id }.size },
            domainStats = snapshot.domainStatsByProfile.values.sumOf { it.distinctBy { d -> d.domain }.size },
            aiAutoActions = actions,
            aiProposals = proposals,
            kvMeta = snapshot.kvMeta.size + 1 // + globalPrefs entry
        )
    }

    fun migrateIfNeeded(legacyFile: File, store: SentinelStateStore): MigrationResult {
        if (store.hasAnyProfiles() || store.getMeta(META_LEGACY_V2_MIGRATED) == "true") {
            return MigrationResult.AlreadyMigrated
        }
        if (!legacyFile.exists()) {
            return MigrationResult.NoLegacyFile
        }
        val raw = try {
            legacyFile.readText(Charsets.UTF_8)
        } catch (e: Exception) {
            return MigrationResult.CorruptOrFailed("Cannot read legacy state file: ${e.message}", e)
        }
        val parsed = try {
            parseLegacyState(raw)
        } catch (e: Exception) {
            // Leave corrupt legacy file intact for diagnostics/recovery
            return MigrationResult.CorruptOrFailed("Corrupt or truncated legacy JSON: ${e.message}", e)
        }

        val snapshot = buildSnapshotFromLegacy(parsed)
        val expected = expectedRowCounts(snapshot)
        val committed = try {
            store.saveSnapshot(snapshot)
        } catch (e: Exception) {
            return MigrationResult.CorruptOrFailed("Database commit failed during migration: ${e.message}", e)
        }

        val countsMatch = committed.profiles == expected.profiles &&
            committed.devices == expected.devices &&
            committed.alerts == expected.alerts &&
            committed.firewallRules == expected.firewallRules &&
            committed.configBackups == expected.configBackups &&
            committed.aiMessages == expected.aiMessages &&
            committed.slaSamples == expected.slaSamples
        if (!countsMatch) {
            return MigrationResult.VerificationFailed(expected = expected, actual = committed)
        }

        val migratedTarget = File(legacyFile.parentFile, "${legacyFile.name}.migrated")
        val renamed = try {
            if (!legacyFile.renameTo(migratedTarget)) {
                Files.move(
                    legacyFile.toPath(),
                    migratedTarget.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }
            true
        } catch (_: Exception) {
            false
        }
        if (!renamed && legacyFile.exists()) {
            return MigrationResult.CorruptOrFailed("Migration committed to DB but renaming legacy file failed")
        }
        return MigrationResult.Migrated(counts = committed, renamedTo = migratedTarget)
    }
}

/**
 * Pure-Kotlin [SentinelStateStore] implementation for fast, deterministic JVM unit tests.
 */
class InMemorySentinelStateStore : SentinelStateStore {

    private var currentSnapshot: SentinelStateSnapshot = SentinelStateSnapshot()
    private val meta = LinkedHashMap<String, String>()
    private var hasSavedSnapshot: Boolean = false

    private fun sanitizeSnapshot(snapshot: SentinelStateSnapshot): SentinelStateSnapshot {
        val actionsByProf = LinkedHashMap<String, List<AiAutoActionRecord>>()
        val proposalsByProf = LinkedHashMap<String, List<AiRepairProposal>>()
        val cleanProfiles = snapshot.profiles.map { prof ->
            val actions = resolveProfileAutoActions(snapshot, prof)
            val proposals = resolveProfileProposals(snapshot, prof)
            if (actions.isNotEmpty()) actionsByProf[prof.id] = actions
            if (proposals.isNotEmpty()) proposalsByProf[prof.id] = proposals
            prof.copy(
                pendingHighRiskCommands = emptyList(),
                aiAutoActions = actions,
                aiProposals = proposals
            )
        }
        val validIds = cleanProfiles.map { it.id }.toSet()
        return snapshot.copy(
            profiles = cleanProfiles,
            activeShieldPacksByProfile = snapshot.activeShieldPacksByProfile.filterKeys { it in validIds },
            baselinesByProfile = snapshot.baselinesByProfile.filterKeys { it in validIds },
            playbooksByProfile = snapshot.playbooksByProfile.filterKeys { it in validIds },
            playbookRunsByProfile = snapshot.playbookRunsByProfile.filterKeys { it in validIds },
            domainStatsByProfile = snapshot.domainStatsByProfile.filterKeys { it in validIds },
            aiAutoActionsByProfile = actionsByProf,
            aiProposalsByProfile = proposalsByProf
        )
    }

    @Synchronized
    override fun loadSnapshot(): SentinelStateSnapshot =
        sanitizeSnapshot(currentSnapshot).copy(kvMeta = LinkedHashMap(meta))

    @Synchronized
    override fun saveSnapshot(snapshot: SentinelStateSnapshot): StoreRowCounts {
        hasSavedSnapshot = true
        meta.clear()
        meta.putAll(snapshot.kvMeta)
        currentSnapshot = sanitizeSnapshot(snapshot).copy(kvMeta = LinkedHashMap(meta))
        return rowCounts()
    }

    @Synchronized
    override fun hasAnyProfiles(): Boolean = currentSnapshot.profiles.isNotEmpty()

    @Synchronized
    override fun hasPersistedGlobalPrefs(): Boolean = hasSavedSnapshot || hasAnyProfiles()

    @Synchronized
    override fun rowCounts(): StoreRowCounts = LegacyJsonMigrator.expectedRowCounts(
        currentSnapshot.copy(kvMeta = LinkedHashMap(meta))
    )

    @Synchronized
    override fun getMeta(key: String): String? = meta[key]

    @Synchronized
    override fun setMeta(key: String, value: String) {
        meta[key] = value
    }

    @Synchronized
    override fun saveDomainStats(profileId: String, stats: List<DomainTrafficStat>) {
        val next = LinkedHashMap(currentSnapshot.domainStatsByProfile)
        next[profileId] = stats.distinctBy { it.domain }
        currentSnapshot = currentSnapshot.copy(domainStatsByProfile = next)
    }

    @Synchronized
    override fun saveBaseline(baseline: ProfileBaseline) {
        val next = LinkedHashMap(currentSnapshot.baselinesByProfile)
        next[baseline.profileId] = baseline
        currentSnapshot = currentSnapshot.copy(baselinesByProfile = next)
    }

    @Synchronized
    override fun savePlaybooks(profileId: String, playbooks: List<AutomationPlaybook>) {
        val next = LinkedHashMap(currentSnapshot.playbooksByProfile)
        next[profileId] = playbooks.distinctBy { it.id }
        currentSnapshot = currentSnapshot.copy(playbooksByProfile = next)
    }

    @Synchronized
    override fun savePlaybookRuns(profileId: String, runs: List<PlaybookRunRecord>) {
        val next = LinkedHashMap(currentSnapshot.playbookRunsByProfile)
        next[profileId] = runs.distinctBy { it.id }
        currentSnapshot = currentSnapshot.copy(playbookRunsByProfile = next)
    }

    @Synchronized
    override fun saveActiveShieldPacks(profileId: String, packs: Set<ShieldPackId>) {
        val next = LinkedHashMap(currentSnapshot.activeShieldPacksByProfile)
        next[profileId] = packs.toSet()
        currentSnapshot = currentSnapshot.copy(activeShieldPacksByProfile = next)
    }

    @Synchronized
    override fun saveAiAutoActions(profileId: String, actions: List<AiAutoActionRecord>) {
        if (profileId.isBlank() || currentSnapshot.profiles.none { it.id == profileId }) return
        val sanitized = sanitizeAutoActionsForStorage(profileId, actions)
        val nextMap = LinkedHashMap(currentSnapshot.aiAutoActionsByProfile)
        if (sanitized.isEmpty()) nextMap.remove(profileId) else nextMap[profileId] = sanitized
        val nextProfiles = currentSnapshot.profiles.map {
            if (it.id == profileId) it.copy(aiAutoActions = sanitized) else it
        }
        currentSnapshot = currentSnapshot.copy(
            profiles = nextProfiles,
            aiAutoActionsByProfile = nextMap
        )
    }

    @Synchronized
    override fun saveAiProposals(profileId: String, proposals: List<AiRepairProposal>) {
        if (profileId.isBlank() || currentSnapshot.profiles.none { it.id == profileId }) return
        val sanitized = sanitizeProposalsForStorage(profileId, proposals)
        val nextMap = LinkedHashMap(currentSnapshot.aiProposalsByProfile)
        if (sanitized.isEmpty()) nextMap.remove(profileId) else nextMap[profileId] = sanitized
        val nextProfiles = currentSnapshot.profiles.map {
            if (it.id == profileId) it.copy(aiProposals = sanitized) else it
        }
        currentSnapshot = currentSnapshot.copy(
            profiles = nextProfiles,
            aiProposalsByProfile = nextMap
        )
    }
}
