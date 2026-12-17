package com.lanwan.sentinel.data

import android.content.ContentValues
import android.content.Context
import android.database.DefaultDatabaseErrorHandler
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import androidx.core.content.edit
import androidx.core.database.sqlite.transaction
import com.lanwan.sentinel.model.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Synchronous SharedPreferences-backed fast prefs (`sentinel_fast_prefs`) so `MainActivity.onCreate`
 * reads `flagSecureEnabled` on frame 0 without touching SQLite.
 */
class AndroidFastPrefs(context: Context) : SentinelFastPrefs {
    private val prefs = context.applicationContext.getSharedPreferences(
        FileFastPrefs.PREFS_NAME,
        Context.MODE_PRIVATE
    )

    override fun hasSavedValues(): Boolean = prefs.contains(FileFastPrefs.KEY_FLAG_SECURE)

    override fun read(): FastPrefsSnapshot = FastPrefsSnapshot(
        flagSecureEnabled = prefs.getBoolean(FileFastPrefs.KEY_FLAG_SECURE, true),
        darkTheme = prefs.getBoolean(FileFastPrefs.KEY_DARK_THEME, false),
        appExperienceMode = runCatching {
            AppExperienceMode.valueOf(
                prefs.getString(FileFastPrefs.KEY_APP_MODE, AppExperienceMode.SIMPLE.name)
                    ?: AppExperienceMode.SIMPLE.name
            )
        }.getOrDefault(AppExperienceMode.SIMPLE),
        lastActiveVpnMode = runCatching {
            VpnInspectionMode.valueOf(
                prefs.getString(FileFastPrefs.KEY_LAST_VPN_MODE, VpnInspectionMode.FULL_DPI.name)
                    ?: VpnInspectionMode.FULL_DPI.name
            )
        }.getOrDefault(VpnInspectionMode.FULL_DPI),
        autoBlockFleetIocs = prefs.getBoolean(FileFastPrefs.KEY_AUTO_BLOCK_IOCS, false)
    )

    override fun write(snapshot: FastPrefsSnapshot) {
        prefs.edit {
            putBoolean(FileFastPrefs.KEY_FLAG_SECURE, snapshot.flagSecureEnabled)
            putBoolean(FileFastPrefs.KEY_DARK_THEME, snapshot.darkTheme)
            putString(FileFastPrefs.KEY_APP_MODE, snapshot.appExperienceMode.name)
            putString(FileFastPrefs.KEY_LAST_VPN_MODE, snapshot.lastActiveVpnMode.name)
            putBoolean(FileFastPrefs.KEY_AUTO_BLOCK_IOCS, snapshot.autoBlockFleetIocs)
        }
    }
}

/**
 * Native Android `SQLiteOpenHelper` WAL persistence (`sentinel_v3.db`) implementing [SentinelStateStore].
 * Zero Room/KSP/kapt overhead; strict foreign-key integrity and single-transaction migration.
 */
class SentinelSqliteStore(context: Context) : SentinelStateStore {

    private val json = Json {
        prettyPrint = false
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    @Volatile
    var lastCorruptionRecoveryNote: String = ""
        private set

    private val defaultErrorHandler = DefaultDatabaseErrorHandler()

    private val openHelper = object : SQLiteOpenHelper(
        context.applicationContext,
        SentinelSchemaSql.DATABASE_NAME,
        null,
        SentinelSchemaSql.DATABASE_VERSION,
        { dbObj ->
            runCatching {
                val path = dbObj.path
                if (!path.isNullOrBlank()) {
                    val f = File(path)
                    if (f.exists()) {
                        val backup = File(f.parentFile, "${f.name}.corrupt.${System.currentTimeMillis()}.bak")
                        f.copyTo(backup, overwrite = true)
                    }
                }
                lastCorruptionRecoveryNote = "Phát hiện lỗi cơ sở dữ liệu SQLite cục bộ — đã sao lưu bản hỏng và khôi phục an toàn."
            }
            defaultErrorHandler.onCorruption(dbObj)
        }
    ) {
        override fun onConfigure(db: SQLiteDatabase) {
            super.onConfigure(db)
            db.setForeignKeyConstraintsEnabled(true)
            db.enableWriteAheadLogging()
            runCatching { db.rawQuery("PRAGMA busy_timeout = 5000;", null).use { it.moveToFirst() } }
        }

        override fun onCreate(db: SQLiteDatabase) {
            for (stmt in SentinelSchemaSql.ALL_CREATE_TABLE_STATEMENTS) {
                db.execSQL(stmt)
            }
            for (stmt in SentinelSchemaSql.ALL_CREATE_INDEX_STATEMENTS) {
                db.execSQL(stmt)
            }
        }

        override fun onOpen(db: SQLiteDatabase) {
            super.onOpen(db)
            if (!db.isReadOnly) {
                runCatching { db.execSQL(SentinelSchemaSql.PRAGMA_SYNCHRONOUS_NORMAL) }
            }
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            // Versioned incremental migration: v1 -> v2 adds ai_auto_actions & ai_proposals + indexes
            if (oldVersion < 2) {
                db.execSQL(SentinelSchemaSql.CREATE_AI_AUTO_ACTIONS_TABLE.trimIndent())
                db.execSQL(SentinelSchemaSql.CREATE_AI_PROPOSALS_TABLE.trimIndent())
            }
            // Ensure all tables & indexes exist idempotently across any version jump
            onCreate(db)
        }
    }

    fun migrateFromLegacyJsonIfNeeded(legacyFile: File): LegacyJsonMigrator.MigrationResult =
        LegacyJsonMigrator.migrateIfNeeded(legacyFile, this)

    @Synchronized
    override fun hasAnyProfiles(): Boolean {
        val db = openHelper.readableDatabase
        return db.rawQuery("SELECT 1 FROM profiles LIMIT 1", null).use { it.moveToFirst() }
    }

    @Synchronized
    override fun hasPersistedGlobalPrefs(): Boolean = getMeta(META_GLOBAL_PREFS) != null

    @Synchronized
    override fun getMeta(key: String): String? {
        val db = openHelper.readableDatabase
        return db.rawQuery("SELECT v FROM kv_meta WHERE k = ?", arrayOf(key)).use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }

    @Synchronized
    override fun setMeta(key: String, value: String) {
        val db = openHelper.writableDatabase
        db.transaction {
            val cv = ContentValues().apply {
                put("k", key)
                put("v", value)
            }
            insertWithOnConflict("kv_meta", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
        }
    }

    @Synchronized
    override fun rowCounts(): StoreRowCounts = readRowCounts(openHelper.readableDatabase)

    private fun readRowCounts(db: SQLiteDatabase): StoreRowCounts {
        fun count(table: String): Int =
            db.rawQuery("SELECT COUNT(*) FROM $table", null).use { c ->
                if (c.moveToFirst()) c.getInt(0) else 0
            }
        return StoreRowCounts(
            profiles = count("profiles"),
            devices = count("devices"),
            alerts = count("alerts"),
            firewallRules = count("firewall_rules"),
            configBackups = count("config_backups"),
            aiMessages = count("ai_messages"),
            slaSamples = count("sla_samples"),
            baselines = count("baselines"),
            playbooks = count("playbooks"),
            playbookRuns = count("playbook_runs"),
            domainStats = count("domain_stats"),
            aiAutoActions = count("ai_auto_actions"),
            aiProposals = count("ai_proposals"),
            kvMeta = count("kv_meta")
        )
    }

    @Synchronized
    override fun loadSnapshot(): SentinelStateSnapshot {
        val db = openHelper.readableDatabase
        val kvMeta = LinkedHashMap<String, String>()
        var globalPrefs = SentinelGlobalPrefsSnapshot()

        db.rawQuery("SELECT k, v FROM kv_meta", null).use { c ->
            while (c.moveToNext()) {
                val k = c.getString(0)
                val v = c.getString(1)
                if (k == META_GLOBAL_PREFS) {
                    globalPrefs = runCatching {
                        json.decodeFromString<SentinelGlobalPrefsSnapshot>(v)
                    }.getOrDefault(SentinelGlobalPrefsSnapshot())
                } else {
                    kvMeta[k] = v
                }
            }
        }

        val devicesByProf = LinkedHashMap<String, MutableList<NetworkDevice>>()
        db.rawQuery("SELECT profile_id, payload_json FROM devices", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<NetworkDevice>(payload) }.getOrNull()?.let { dev ->
                    devicesByProf.getOrPut(pid) { mutableListOf() }.add(dev)
                }
            }
        }

        val alertsByProf = LinkedHashMap<String, MutableList<SecurityAlert>>()
        db.rawQuery("SELECT profile_id, payload_json FROM alerts ORDER BY timestamp_ms DESC", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<SecurityAlert>(payload) }.getOrNull()?.let { al ->
                    alertsByProf.getOrPut(pid) { mutableListOf() }.add(al)
                }
            }
        }

        val globalRules = mutableListOf<FirewallRule>()
        val rulesByProf = LinkedHashMap<String, MutableList<FirewallRule>>()
        db.rawQuery("SELECT profile_id, payload_json FROM firewall_rules ORDER BY created_at_ms DESC", null).use { c ->
            while (c.moveToNext()) {
                val pid = if (c.isNull(0)) "" else c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<FirewallRule>(payload) }.getOrNull()?.let { rule ->
                    if (pid.isBlank()) {
                        globalRules += rule
                    } else {
                        rulesByProf.getOrPut(pid) { mutableListOf() }.add(rule)
                    }
                }
            }
        }

        val backupsByProf = LinkedHashMap<String, MutableList<ConfigBackupRecord>>()
        db.rawQuery("SELECT profile_id, payload_json FROM config_backups ORDER BY created_at DESC", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<ConfigBackupRecord>(payload) }.getOrNull()?.let { b ->
                    backupsByProf.getOrPut(pid) { mutableListOf() }.add(b)
                }
            }
        }

        val messagesByProf = LinkedHashMap<String, MutableList<AiMessage>>()
        db.rawQuery("SELECT profile_id, payload_json FROM ai_messages ORDER BY timestamp_ms ASC", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<AiMessage>(payload) }.getOrNull()?.let { m ->
                    messagesByProf.getOrPut(pid) { mutableListOf() }.add(m)
                }
            }
        }

        val slaByProf = LinkedHashMap<String, MutableList<PingTargetStats>>()
        db.rawQuery("SELECT profile_id, payload_json FROM sla_samples ORDER BY timestamp_ms ASC", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<PingTargetStats>(payload) }.getOrNull()?.let { s ->
                    slaByProf.getOrPut(pid) { mutableListOf() }.add(s)
                }
            }
        }

        val baselinesByProf = LinkedHashMap<String, ProfileBaseline>()
        db.rawQuery("SELECT profile_id, payload_json FROM baselines", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<ProfileBaseline>(payload) }.getOrNull()?.let { bl ->
                    baselinesByProf[pid] = bl
                }
            }
        }

        val playbooksByProf = LinkedHashMap<String, MutableList<AutomationPlaybook>>()
        db.rawQuery("SELECT profile_id, payload_json FROM playbooks", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<AutomationPlaybook>(payload) }.getOrNull()?.let { pb ->
                    playbooksByProf.getOrPut(pid) { mutableListOf() }.add(pb)
                }
            }
        }

        val runsByProf = LinkedHashMap<String, MutableList<PlaybookRunRecord>>()
        db.rawQuery("SELECT profile_id, payload_json FROM playbook_runs ORDER BY timestamp_ms DESC", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<PlaybookRunRecord>(payload) }.getOrNull()?.let { r ->
                    runsByProf.getOrPut(pid) { mutableListOf() }.add(r)
                }
            }
        }

        val domainStatsByProf = LinkedHashMap<String, MutableList<DomainTrafficStat>>()
        db.rawQuery(
            "SELECT profile_id, domain, query_count, bytes_out, bytes_in, blocked_count, category_pack_id, last_seen_ms FROM domain_stats ORDER BY (bytes_out + bytes_in) DESC",
            null
        ).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val stat = DomainTrafficStat(
                    domain = c.getString(1),
                    queryCount = c.getLong(2),
                    bytesOut = c.getLong(3),
                    bytesIn = c.getLong(4),
                    blockedCount = c.getLong(5),
                    categoryPackId = c.getString(6),
                    lastSeenMs = c.getLong(7)
                )
                domainStatsByProf.getOrPut(pid) { mutableListOf() }.add(stat)
            }
        }

        val aiAutoActionsByProf = LinkedHashMap<String, MutableList<AiAutoActionRecord>>()
        db.rawQuery("SELECT profile_id, payload_json FROM ai_auto_actions ORDER BY timestamp_ms DESC", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<AiAutoActionRecord>(payload) }.getOrNull()?.let { act ->
                    aiAutoActionsByProf.getOrPut(pid) { mutableListOf() }.add(act)
                }
            }
        }
        val cleanActionsByProf = LinkedHashMap<String, List<AiAutoActionRecord>>()
        aiAutoActionsByProf.forEach { (pid, list) ->
            cleanActionsByProf[pid] = sanitizeAutoActionsForStorage(pid, list)
        }

        val aiProposalsByProf = LinkedHashMap<String, MutableList<AiRepairProposal>>()
        db.rawQuery("SELECT profile_id, payload_json FROM ai_proposals ORDER BY created_at_ms DESC", null).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val payload = c.getString(1)
                runCatching { json.decodeFromString<AiRepairProposal>(payload) }.getOrNull()?.let { prop ->
                    // Fail-closed: NEVER load persisted high-impact proposals from SQLite
                    if (!prop.isHighImpact) {
                        aiProposalsByProf.getOrPut(pid) { mutableListOf() }.add(prop)
                    }
                }
            }
        }
        val cleanProposalsByProf = LinkedHashMap<String, List<AiRepairProposal>>()
        aiProposalsByProf.forEach { (pid, list) ->
            val sanitized = sanitizeProposalsForStorage(pid, list)
            if (sanitized.isNotEmpty()) cleanProposalsByProf[pid] = sanitized
        }

        val shieldPacksByProf = LinkedHashMap<String, Set<ShieldPackId>>()
        val profiles = mutableListOf<NetworkProfile>()

        db.rawQuery(
            """
            SELECT id, name, transport_type, network_key, ssid, bssid, subnet_cidr,
                   gateway_ip, gateway_mac, dns_signature, last_public_ip, wan_ip_prefix,
                   isp_name, isp_asn, gateway_vendor, gateway_model, gateway_hardware_sig,
                   gateway_cert_thumbprint, auto_matched, created_at_ms, last_active_at_ms,
                   known_gateway_mac, active_shield_packs_json, extras_json
            FROM profiles ORDER BY last_active_at_ms DESC
            """.trimIndent(),
            null
        ).use { c ->
            while (c.moveToNext()) {
                val pid = c.getString(0)
                val packNames = runCatching {
                    json.decodeFromString<List<String>>(c.getString(22))
                }.getOrDefault(emptyList())
                val packSet = packNames.mapNotNull { n ->
                    runCatching { ShieldPackId.valueOf(n) }.getOrNull()
                }.toSet()
                if (packSet.isNotEmpty()) {
                    shieldPacksByProf[pid] = packSet
                }

                val extras = runCatching {
                    json.decodeFromString<ProfileExtrasPayload>(c.getString(23))
                }.getOrDefault(ProfileExtrasPayload())

                profiles += NetworkProfile(
                    id = pid,
                    name = c.getString(1),
                    transportType = c.getString(2),
                    networkKey = c.getString(3),
                    ssid = c.getString(4),
                    bssid = c.getString(5),
                    subnetCidr = c.getString(6),
                    gatewayIp = c.getString(7),
                    gatewayMac = c.getString(8),
                    dnsSignature = c.getString(9),
                    lastPublicIp = c.getString(10),
                    wanIpPrefix = c.getString(11),
                    ispName = c.getString(12),
                    ispAsn = c.getString(13),
                    gatewayVendor = c.getString(14),
                    gatewayModel = c.getString(15),
                    gatewayHardwareSig = c.getString(16),
                    gatewayCertThumbprint = c.getString(17),
                    autoMatched = c.getInt(18) != 0,
                    createdAtMs = c.getLong(19),
                    lastActiveAtMs = c.getLong(20),
                    devices = devicesByProf[pid].orEmpty(),
                    alerts = alertsByProf[pid].orEmpty(),
                    knownGatewayMac = c.getString(21),
                    roamingHistory = extras.roamingHistory,
                    aiMessages = messagesByProf[pid].orEmpty(),
                    aiExecutiveVerdict = extras.aiExecutiveVerdict,
                    lastFinalUserReport = extras.lastFinalUserReport,
                    lastForensicsReport = extras.lastForensicsReport,
                    lastMeshReport = extras.lastMeshReport,
                    lastDeepAuditReport = extras.lastDeepAuditReport,
                    routerExecLogs = extras.routerExecLogs,
                    configBackups = backupsByProf[pid].orEmpty(),
                    customBookmarks = extras.customBookmarks,
                    localFirewallRules = rulesByProf[pid].orEmpty(),
                    customSlaTargets = slaByProf[pid].orEmpty(),
                    aiCommandAuditLogs = extras.aiCommandAuditLogs,
                    pendingHighRiskCommands = emptyList(),
                    lastAutonomousCycleMs = extras.lastAutonomousCycleMs,
                    lastAutonomousMode = extras.lastAutonomousMode,
                    lastAutonomousSummaryVi = extras.lastAutonomousSummaryVi,
                    lastObservedFingerprint = extras.lastObservedFingerprint,
                    aiAutoActions = cleanActionsByProf[pid].orEmpty(),
                    aiProposals = cleanProposalsByProf[pid].orEmpty()
                )
            }
        }

        return SentinelStateSnapshot(
            globalPrefs = globalPrefs,
            globalRules = globalRules,
            profiles = profiles,
            activeShieldPacksByProfile = shieldPacksByProf,
            baselinesByProfile = baselinesByProf,
            playbooksByProfile = playbooksByProf,
            playbookRunsByProfile = runsByProf,
            domainStatsByProfile = domainStatsByProf,
            aiAutoActionsByProfile = cleanActionsByProf,
            aiProposalsByProfile = cleanProposalsByProf,
            kvMeta = kvMeta
        )
    }

    @Synchronized
    override fun saveSnapshot(snapshot: SentinelStateSnapshot): StoreRowCounts {
        val db = openHelper.writableDatabase
        return db.transaction {
            for (table in listOf(
                "ai_proposals", "ai_auto_actions", "domain_stats", "playbook_runs",
                "playbooks", "baselines", "sla_samples", "ai_messages", "config_backups",
                "firewall_rules", "alerts", "devices", "profiles", "kv_meta"
            )) {
                delete(table, null, null)
            }

            // 1. kv_meta (globalPrefs + meta keys)
            val prefsCv = ContentValues().apply {
                put("k", META_GLOBAL_PREFS)
                put("v", json.encodeToString(snapshot.globalPrefs))
            }
            insertWithOnConflict("kv_meta", null, prefsCv, SQLiteDatabase.CONFLICT_REPLACE)
            for ((k, v) in snapshot.kvMeta) {
                if (k == META_GLOBAL_PREFS) continue
                val cv = ContentValues().apply {
                    put("k", k)
                    put("v", v)
                }
                insertWithOnConflict("kv_meta", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
            }

            // 2. profiles + child tables
            for (prof in snapshot.profiles) {
                val packList = snapshot.activeShieldPacksByProfile[prof.id].orEmpty().map { it.name }
                val extras = ProfileExtrasPayload(
                    roamingHistory = prof.roamingHistory,
                    aiExecutiveVerdict = prof.aiExecutiveVerdict,
                    lastFinalUserReport = prof.lastFinalUserReport,
                    lastForensicsReport = prof.lastForensicsReport,
                    lastMeshReport = prof.lastMeshReport,
                    lastDeepAuditReport = prof.lastDeepAuditReport,
                    routerExecLogs = prof.routerExecLogs,
                    customBookmarks = prof.customBookmarks,
                    aiCommandAuditLogs = prof.aiCommandAuditLogs,
                    lastAutonomousCycleMs = prof.lastAutonomousCycleMs,
                    lastAutonomousMode = prof.lastAutonomousMode,
                    lastAutonomousSummaryVi = prof.lastAutonomousSummaryVi,
                    lastObservedFingerprint = prof.lastObservedFingerprint
                )
                val profCv = ContentValues().apply {
                    put("id", prof.id)
                    put("name", prof.name)
                    put("transport_type", prof.transportType)
                    put("network_key", prof.networkKey)
                    put("ssid", prof.ssid)
                    put("bssid", prof.bssid)
                    put("subnet_cidr", prof.subnetCidr)
                    put("gateway_ip", prof.gatewayIp)
                    put("gateway_mac", prof.gatewayMac)
                    put("dns_signature", prof.dnsSignature)
                    put("last_public_ip", prof.lastPublicIp)
                    put("wan_ip_prefix", prof.wanIpPrefix)
                    put("isp_name", prof.ispName)
                    put("isp_asn", prof.ispAsn)
                    put("gateway_vendor", prof.gatewayVendor)
                    put("gateway_model", prof.gatewayModel)
                    put("gateway_hardware_sig", prof.gatewayHardwareSig)
                    put("gateway_cert_thumbprint", prof.gatewayCertThumbprint)
                    put("auto_matched", if (prof.autoMatched) 1 else 0)
                    put("created_at_ms", prof.createdAtMs)
                    put("last_active_at_ms", prof.lastActiveAtMs)
                    put("known_gateway_mac", prof.knownGatewayMac)
                    put("active_shield_packs_json", json.encodeToString(packList))
                    put("extras_json", json.encodeToString(extras))
                }
                db.insertWithOnConflict("profiles", null, profCv, SQLiteDatabase.CONFLICT_REPLACE)

                for (dev in prof.devices.distinctBy { d -> d.uniqueKey.ifBlank { d.ip } }) {
                    val devCv = ContentValues().apply {
                        put("profile_id", prof.id)
                        put("id", dev.uniqueKey.ifBlank { dev.ip })
                        put("mac", dev.mac)
                        put("ip", dev.ip)
                        put("payload_json", json.encodeToString(dev))
                    }
                    db.insertWithOnConflict("devices", null, devCv, SQLiteDatabase.CONFLICT_REPLACE)
                }

                for (al in prof.alerts.distinctBy { it.id }) {
                    val alCv = ContentValues().apply {
                        put("id", al.id)
                        put("profile_id", prof.id)
                        put("timestamp_ms", al.timestampMs)
                        put("severity", al.severity.name)
                        put("category", al.category.name)
                        put("acknowledged", if (al.acknowledged) 1 else 0)
                        put("payload_json", json.encodeToString(al))
                    }
                    db.insertWithOnConflict("alerts", null, alCv, SQLiteDatabase.CONFLICT_REPLACE)
                }

                for (rule in prof.localFirewallRules.distinctBy { it.id }) {
                    insertFirewallRuleRow(db, scopeKey = prof.id, profileId = prof.id, rule = rule)
                }

                for (bk in prof.configBackups.distinctBy { it.id }) {
                    val bkCv = ContentValues().apply {
                        put("id", bk.id)
                        put("profile_id", prof.id)
                        put("router_id", bk.deviceIp.ifBlank { bk.deviceName })
                        put("device_ip", bk.deviceIp)
                        put("created_at", bk.createdAtMs)
                        put("payload_json", json.encodeToString(bk))
                    }
                    db.insertWithOnConflict("config_backups", null, bkCv, SQLiteDatabase.CONFLICT_REPLACE)
                }

                for (msg in prof.aiMessages.distinctBy { it.id }) {
                    val msgCv = ContentValues().apply {
                        put("id", msg.id)
                        put("profile_id", prof.id)
                        put("timestamp_ms", msg.timestampMs)
                        put("role", msg.role)
                        put("payload_json", json.encodeToString(msg))
                    }
                    db.insertWithOnConflict("ai_messages", null, msgCv, SQLiteDatabase.CONFLICT_REPLACE)
                }

                prof.customSlaTargets.distinctBy { "${it.label}::${it.host}" }.forEachIndexed { idx, sla ->
                    val slaCv = ContentValues().apply {
                        put("id", "${sla.label}::${sla.host}")
                        put("profile_id", prof.id)
                        put("timestamp_ms", idx.toLong())
                        put("label", sla.label)
                        put("host", sla.host)
                        put("payload_json", json.encodeToString(sla))
                    }
                    db.insertWithOnConflict("sla_samples", null, slaCv, SQLiteDatabase.CONFLICT_REPLACE)
                }

                snapshot.baselinesByProfile[prof.id]?.let { bl ->
                    insertBaselineRow(db, prof.id, bl)
                }
                snapshot.playbooksByProfile[prof.id].orEmpty().distinctBy { it.id }.forEach { pb ->
                    insertPlaybookRow(db, prof.id, pb)
                }
                snapshot.playbookRunsByProfile[prof.id].orEmpty().distinctBy { it.id }.forEach { run ->
                    insertPlaybookRunRow(db, prof.id, run)
                }
                snapshot.domainStatsByProfile[prof.id].orEmpty().distinctBy { it.domain }.forEach { st ->
                    insertDomainStatRow(db, prof.id, st)
                }
                resolveProfileAutoActions(snapshot, prof).forEach { act ->
                    insertAiAutoActionRow(db, prof.id, act)
                }
                resolveProfileProposals(snapshot, prof).forEach { prop ->
                    insertAiProposalRow(db, prof.id, prop)
                }
            }

            // 3. Global firewall rules (profile_id IS NULL)
            for (rule in snapshot.globalRules.distinctBy { it.id }) {
                insertFirewallRuleRow(db, scopeKey = "", profileId = null, rule = rule)
            }

            readRowCounts(db)
        }
    }

    private fun insertFirewallRuleRow(
        db: SQLiteDatabase,
        scopeKey: String,
        profileId: String?,
        rule: FirewallRule
    ) {
        val cv = ContentValues().apply {
            put("scope_key", scopeKey)
            put("id", rule.id)
            if (profileId.isNullOrBlank()) putNull("profile_id") else put("profile_id", profileId)
            put("type", rule.type.name)
            put("value", rule.value)
            put("enabled", if (rule.enabled) 1 else 0)
            put("origin", rule.origin)
            put("remote_policy_id", rule.remotePolicyId)
            if (rule.expiresAtEpochMs != null) put("expires_at_epoch_ms", rule.expiresAtEpochMs) else putNull("expires_at_epoch_ms")
            put("hit_count", rule.hitCount)
            put("created_at_ms", rule.createdAtMs)
            put("payload_json", json.encodeToString(rule))
        }
        db.insertWithOnConflict("firewall_rules", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun insertBaselineRow(db: SQLiteDatabase, profileId: String, baseline: ProfileBaseline) {
        val record = buildBaselineRowRecord(profileId, baseline)
        val cv = ContentValues().apply {
            put("profile_id", record.profileId)
            put("updated_at_ms", record.updatedAtMs)
            put("payload_json", record.payloadJson)
        }
        db.insertWithOnConflict("baselines", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun insertPlaybookRow(db: SQLiteDatabase, profileId: String, pb: AutomationPlaybook) {
        val cv = ContentValues().apply {
            put("profile_id", profileId)
            put("id", pb.id)
            put("enabled", if (pb.enabled) 1 else 0)
            put("trigger_type", pb.triggerType.name)
            put("action_type", pb.actionType.name)
            put("last_triggered_ms", pb.lastTriggeredMs)
            put("payload_json", json.encodeToString(pb))
        }
        db.insertWithOnConflict("playbooks", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun insertPlaybookRunRow(db: SQLiteDatabase, profileId: String, run: PlaybookRunRecord) {
        val cv = ContentValues().apply {
            put("id", run.id)
            put("profile_id", profileId)
            put("playbook_id", run.playbookId)
            put("timestamp_ms", run.timestampMs)
            put("undone", if (run.undone) 1 else 0)
            put("payload_json", json.encodeToString(run))
        }
        db.insertWithOnConflict("playbook_runs", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun insertDomainStatRow(db: SQLiteDatabase, profileId: String, st: DomainTrafficStat) {
        val cv = ContentValues().apply {
            put("profile_id", profileId)
            put("domain", st.domain)
            put("query_count", st.queryCount)
            put("bytes_out", st.bytesOut)
            put("bytes_in", st.bytesIn)
            put("blocked_count", st.blockedCount)
            put("category_pack_id", st.categoryPackId)
            put("last_seen_ms", st.lastSeenMs)
        }
        db.insertWithOnConflict("domain_stats", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun insertAiAutoActionRow(db: SQLiteDatabase, profileId: String, action: AiAutoActionRecord) {
        val rec = buildAutoActionRowRecord(profileId, action)
        val cv = ContentValues().apply {
            put("id", rec.id)
            put("profile_id", rec.profileId)
            put("timestamp_ms", rec.timestampMs)
            put("payload_json", rec.payloadJson)
        }
        db.insertWithOnConflict("ai_auto_actions", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun insertAiProposalRow(db: SQLiteDatabase, profileId: String, proposal: AiRepairProposal) {
        val rec = buildProposalRowRecord(profileId, proposal) ?: return
        val cv = ContentValues().apply {
            put("id", rec.id)
            put("profile_id", rec.profileId)
            put("dedup_key", rec.dedupKey)
            put("created_at_ms", rec.createdAtMs)
            put("payload_json", rec.payloadJson)
        }
        db.insertWithOnConflict("ai_proposals", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    private fun profileExists(db: SQLiteDatabase, profileId: String): Boolean =
        db.rawQuery("SELECT 1 FROM profiles WHERE id = ? LIMIT 1", arrayOf(profileId)).use { it.moveToFirst() }

    @Synchronized
    override fun saveDomainStats(profileId: String, stats: List<DomainTrafficStat>) {
        if (profileId.isBlank()) return
        val db = openHelper.writableDatabase
        db.transaction {
            if (!profileExists(this, profileId)) return@transaction
            delete("domain_stats", "profile_id = ?", arrayOf(profileId))
            stats.distinctBy { it.domain }.forEach { insertDomainStatRow(this, profileId, it) }
        }
    }

    @Synchronized
    override fun saveBaseline(baseline: ProfileBaseline) {
        if (baseline.profileId.isBlank()) return
        val db = openHelper.writableDatabase
        db.transaction {
            if (!profileExists(this, baseline.profileId)) return@transaction
            insertBaselineRow(this, baseline.profileId, baseline)
        }
    }

    @Synchronized
    override fun savePlaybooks(profileId: String, playbooks: List<AutomationPlaybook>) {
        if (profileId.isBlank()) return
        val db = openHelper.writableDatabase
        db.transaction {
            if (!profileExists(this, profileId)) return@transaction
            delete("playbooks", "profile_id = ?", arrayOf(profileId))
            playbooks.distinctBy { it.id }.forEach { insertPlaybookRow(this, profileId, it) }
        }
    }

    @Synchronized
    override fun savePlaybookRuns(profileId: String, runs: List<PlaybookRunRecord>) {
        if (profileId.isBlank()) return
        val db = openHelper.writableDatabase
        db.transaction {
            if (!profileExists(this, profileId)) return@transaction
            delete("playbook_runs", "profile_id = ?", arrayOf(profileId))
            runs.distinctBy { it.id }.forEach { insertPlaybookRunRow(this, profileId, it) }
        }
    }

    @Synchronized
    override fun saveActiveShieldPacks(profileId: String, packs: Set<ShieldPackId>) {
        if (profileId.isBlank()) return
        val db = openHelper.writableDatabase
        db.transaction {
            val cv = ContentValues().apply {
                put("active_shield_packs_json", json.encodeToString(packs.map { it.name }))
            }
            update("profiles", cv, "id = ?", arrayOf(profileId))
        }
    }

    @Synchronized
    override fun saveAiAutoActions(profileId: String, actions: List<AiAutoActionRecord>) {
        if (profileId.isBlank()) return
        val db = openHelper.writableDatabase
        db.transaction {
            if (!profileExists(this, profileId)) return@transaction
            delete("ai_auto_actions", "profile_id = ?", arrayOf(profileId))
            sanitizeAutoActionsForStorage(profileId, actions).forEach { insertAiAutoActionRow(this, profileId, it) }
        }
    }

    @Synchronized
    override fun saveAiProposals(profileId: String, proposals: List<AiRepairProposal>) {
        if (profileId.isBlank()) return
        val db = openHelper.writableDatabase
        db.transaction {
            if (!profileExists(this, profileId)) return@transaction
            delete("ai_proposals", "profile_id = ?", arrayOf(profileId))
            sanitizeProposalsForStorage(profileId, proposals).forEach { insertAiProposalRow(this, profileId, it) }
        }
    }

    override fun close() {
        runCatching { openHelper.close() }
    }

    companion object {
        private const val META_GLOBAL_PREFS = "__global_prefs_json__"

        private val sharedJson = Json {
            prettyPrint = false
            ignoreUnknownKeys = true
            encodeDefaults = true
            coerceInputValues = true
        }

        internal data class BaselineRowRecord(
            val profileId: String,
            val updatedAtMs: Long,
            val payloadJson: String
        )

        internal data class AutoActionRowRecord(
            val id: String,
            val profileId: String,
            val timestampMs: Long,
            val payloadJson: String
        )

        internal data class ProposalRowRecord(
            val id: String,
            val profileId: String,
            val dedupKey: String,
            val createdAtMs: Long,
            val payloadJson: String
        )

        internal fun buildBaselineRowRecord(profileId: String, baseline: ProfileBaseline): BaselineRowRecord {
            val normalized = if (baseline.profileId == profileId) baseline else baseline.copy(profileId = profileId)
            return BaselineRowRecord(
                profileId = profileId,
                updatedAtMs = normalized.updatedAtMs,
                payloadJson = sharedJson.encodeToString(normalized)
            )
        }

        internal fun buildAutoActionRowRecord(profileId: String, action: AiAutoActionRecord): AutoActionRowRecord {
            val scopedId = scopeIdToProfile(profileId, action.id)
            val normalized = if (action.profileId == profileId && action.id == scopedId) {
                action
            } else {
                action.copy(id = scopedId, profileId = profileId)
            }
            return AutoActionRowRecord(
                id = normalized.id,
                profileId = profileId,
                timestampMs = normalized.timestampMs,
                payloadJson = sharedJson.encodeToString(normalized)
            )
        }

        internal fun buildProposalRowRecord(profileId: String, proposal: AiRepairProposal): ProposalRowRecord? {
            if (proposal.isHighImpact) return null
            val scopedId = scopeIdToProfile(profileId, proposal.id)
            val normalized = if (proposal.profileId == profileId && proposal.id == scopedId) {
                proposal
            } else {
                proposal.copy(id = scopedId, profileId = profileId)
            }
            return ProposalRowRecord(
                id = normalized.id,
                profileId = profileId,
                dedupKey = normalized.dedupKey,
                createdAtMs = normalized.createdAtMs,
                payloadJson = sharedJson.encodeToString(normalized)
            )
        }
    }
}
