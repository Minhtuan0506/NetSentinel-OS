package com.lanwan.sentinel.engine.vps

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant

/**
 * Hardened HTTPS Cloud / VPS Fleet Sync Client (pre-configured for https://soc.tuannguyenminh.com).
 * - Strictly enforces HTTPS (no userinfo/query/fragment)
 * - Uses Bearer token stored encrypted inside Android Keystore (vps-sync.enc) ONLY on authenticated endpoints
 * - Bounded exponential backoff (2 retries on IOException / 5xx) with CancellationException preservation
 * - Pushes ONLY password-redacted LAN/WAN/SOC snapshots strictly bounded < 480 KB UTF-8
 * - Pulls centralized company Firewall blocklist policies from VPS.
 */
object VpsSyncClient {

    private const val CLIENT_VERSION = "3.0.0"
    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val MAX_RESPONSE_BYTES = 256 * 1024
    private const val MAX_TELEMETRY_PAYLOAD_BYTES = 480 * 1024
    private const val MAX_RETRIES = 2
    private const val BASE_BACKOFF_MS = 200L

    private val SECRET_KV_REGEX = Regex(
        """(?i)(["']?)(\b[A-Za-z0-9_-]{0,32}?(?:password|passwd|pwd|passphrase|pre[_-]?shared[_-]?key|psk|secret|token|api[_-]?key|access[_-]?key|auth[_-]?key|community))\1\s*([:=])\s*("(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s&;,|\]\}"']+)"""
    )
    private val AUTH_HEADER_SECRET_REGEX = Regex(
        """(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}"""
    )
    private val URI_CRED_REGEX = Regex(
        """(?i)\b(https?|rtsp|ftp|ssh)://[^/\s:@]+:[^/\s@]+@"""
    )

    internal fun redactInlineSecrets(raw: String, maxLen: Int): String {
        if (raw.isEmpty() || maxLen <= 0) return ""
        val window = raw.take(maxLen + 256)
        var cleaned = URI_CRED_REGEX.replace(window, "$1://[REDACTED]@")
        cleaned = AUTH_HEADER_SECRET_REGEX.replace(cleaned, "$1 [REDACTED]")
        cleaned = SECRET_KV_REGEX.replace(cleaned) { m ->
            val quote = m.groupValues[1]
            val key = m.groupValues[2]
            val sep = m.groupValues[3]
            if (quote.isNotEmpty()) "$quote$key$quote$sep$quote[REDACTED]$quote"
            else "$key=[REDACTED]"
        }
        return cleaned.take(maxLen)
    }

    data class VpsCallResult(
        val ok: Boolean,
        val message: String,
        val latencyMs: Long = 0L,
        val pulledRules: List<AiSuggestedRule> = emptyList()
    )

    data class SyncUpdateMeta(
        val versionCode: Int = 0,
        val versionName: String = "",
        val apkUrl: String = "",
        val sha256: String = "",
        val apkAvailable: Boolean = false
    )

    data class SyncBundleResult(
        val ok: Boolean,
        val message: String,
        val notModified: Boolean = false,
        val revision: Int = 0,
        val etag: String = "",
        val policies: List<FirewallRule> = emptyList(),
        val fleetIocs: List<FleetIocNotice> = emptyList(),
        val hasFleetIocs: Boolean = false,
        val updateMeta: SyncUpdateMeta? = null,
        val otaUpdateInfo: OtaUpdateInfo? = null,
        val latencyMs: Long = 0L
    )

    private data class HttpResponseWithHeaders(
        val code: Int,
        val body: String,
        val etag: String = ""
    )

    private val SHA256_HEX_REGEX = Regex("^[0-9a-fA-F]{64}$")

    suspend fun testHealth(config: VpsSyncConfig): VpsCallResult = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(config.baseUrl, "URL VPS Sync")
        if (!check.ok) return@withContext VpsCallResult(false, check.error)
        val base = SecurityConfigValidator.normalizeBaseUrl(config.baseUrl)
        val t0 = System.nanoTime()
        try {
            // Do NOT send Authorization: Bearer to unauthenticated /api/v1/sentinel/health
            val (code, body) = executeRequestWithRetry("$base/api/v1/sentinel/health", "GET", token = "", body = null)
            val rtt = (System.nanoTime() - t0) / 1_000_000L
            if (code in 200..299) {
                VpsCallResult(true, "VPS $base sẵn sàng (HTTP $code • ${rtt}ms)", rtt)
            } else if (code == 404) {
                VpsCallResult(false, "Đã nối tới $base (${rtt}ms) nhưng chưa triển khai endpoint /api/v1/sentinel/health (HTTP 404). Hãy deploy gói vps-server/ lên VPS.", rtt)
            } else {
                VpsCallResult(false, "VPS trả HTTP $code (${body.take(120)})", rtt)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            VpsCallResult(false, "Không kết nối được VPS $base: ${e.message}")
        }
    }

    suspend fun pushRedactedTelemetry(
        config: VpsSyncConfig,
        siteName: String,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        correlation: CorrelationReport,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifiScan: WifiScanSnapshot,
        networkProfileId: String = "",
        networkKey: String = ""
    ): VpsCallResult = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(config.baseUrl, "URL VPS Sync")
        if (!check.ok) return@withContext VpsCallResult(false, check.error)
        if (config.apiToken.isBlank()) return@withContext VpsCallResult(false, "Chưa nhập VPS Sync Token")
        val tokCheck = SecurityConfigValidator.validateVpsToken(config.apiToken)
        if (!tokCheck.ok) return@withContext VpsCallResult(false, tokCheck.error)

        val base = SecurityConfigValidator.normalizeBaseUrl(config.baseUrl)
        val payload = buildRedactedTelemetryJson(
            agentName = config.agentName,
            siteName = siteName,
            localNet = localNet,
            wan = wan,
            correlation = correlation,
            devices = devices,
            alerts = alerts,
            wifiScan = wifiScan,
            networkProfileId = networkProfileId,
            networkKey = networkKey
        )
        if (payload.toByteArray(Charsets.UTF_8).size >= MAX_TELEMETRY_PAYLOAD_BYTES) {
            return@withContext VpsCallResult(false, "Gói snapshot vượt quá giới hạn an toàn 480 KB")
        }

        val t0 = System.nanoTime()
        try {
            val (code, body) = executeRequestWithRetry("$base/api/v1/sentinel/snapshots", "POST", config.apiToken, payload)
            val rtt = (System.nanoTime() - t0) / 1_000_000L
            if (code in 200..299) {
                VpsCallResult(true, "Đã đồng bộ snapshot lên $base (${rtt}ms • ${devices.size} thiết bị, ${alerts.size} cảnh báo)", rtt)
            } else {
                VpsCallResult(false, "Đồng bộ thất bại HTTP $code: ${body.take(140)}", rtt)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            VpsCallResult(false, "Lỗi gửi dữ liệu tới $base: ${e.message}")
        }
    }

    suspend fun pullFirewallPolicy(config: VpsSyncConfig): VpsCallResult = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(config.baseUrl, "URL VPS Sync")
        if (!check.ok) return@withContext VpsCallResult(false, check.error)
        if (config.apiToken.isBlank()) return@withContext VpsCallResult(false, "Chưa nhập VPS Sync Token")
        val tokCheck = SecurityConfigValidator.validateVpsToken(config.apiToken)
        if (!tokCheck.ok) return@withContext VpsCallResult(false, tokCheck.error)

        val base = SecurityConfigValidator.normalizeBaseUrl(config.baseUrl)
        val t0 = System.nanoTime()
        try {
            val (code, body) = executeRequestWithRetry("$base/api/v1/sentinel/policy", "GET", config.apiToken, null)
            val rtt = (System.nanoTime() - t0) / 1_000_000L
            if (code !in 200..299) {
                return@withContext VpsCallResult(false, "Không tải được chính sách tường lửa (HTTP $code)", rtt)
            }
            val rules = parsePolicyRules(body)
            VpsCallResult(true, "Đã tải ${rules.size} luật bảo mật từ VPS (${rtt}ms)", rtt, rules)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            VpsCallResult(false, "Lỗi kéo chính sách từ VPS: ${e.message}")
        }
    }

    /**
     * Pulls the unified v3 `/api/v1/sentinel/sync-bundle` over strict HTTPS with ETag (`304 Not Modified`)
     * support and exact Ruling 4 JSON decoding (`revision`, `etag`, `policies`, `fleetIocs`, `updateMeta`).
     */
    suspend fun pullSyncBundle(
        config: VpsSyncConfig,
        sinceRevision: Int = 0,
        etag: String = ""
    ): SyncBundleResult = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(config.baseUrl, "URL VPS Sync")
        if (!check.ok) return@withContext SyncBundleResult(ok = false, message = check.error)
        if (config.apiToken.isBlank()) return@withContext SyncBundleResult(ok = false, message = "Chưa nhập VPS Sync Token")
        val tokCheck = SecurityConfigValidator.validateVpsToken(config.apiToken)
        if (!tokCheck.ok) return@withContext SyncBundleResult(ok = false, message = tokCheck.error)

        val base = SecurityConfigValidator.normalizeBaseUrl(config.baseUrl)
        val safeRev = sinceRevision.coerceAtLeast(0)
        val cleanEtag = etag.trim().filterNot { it == '\r' || it == '\n' }
        val extraHeaders = if (cleanEtag.isNotBlank()) mapOf("If-None-Match" to cleanEtag) else emptyMap()
        val t0 = System.nanoTime()
        try {
            val resp = executeRequestWithHeadersRetry(
                urlStr = "$base/api/v1/sentinel/sync-bundle?since_revision=$safeRev",
                method = "GET",
                token = config.apiToken,
                body = null,
                extraHeaders = extraHeaders
            )
            val rtt = (System.nanoTime() - t0) / 1_000_000L
            if (resp.code == 304) {
                return@withContext SyncBundleResult(
                    ok = true,
                    message = "VPS không có thay đổi mới (304 Not Modified • ${rtt}ms)",
                    notModified = true,
                    revision = safeRev,
                    etag = resp.etag.ifBlank { cleanEtag },
                    latencyMs = rtt
                )
            }
            if (resp.code == 404) {
                val legacy = pullFirewallPolicy(config)
                val totalRtt = (System.nanoTime() - t0) / 1_000_000L
                if (legacy.ok) {
                    val usedIds = HashSet<String>()
                    val mapped = legacy.pulledRules
                        .filter { SentinelRepository.isValidFirewallRuleValue(it.type, it.value) }
                        .map { r ->
                            val cleanVal = r.value.trim()
                            val baseId = "vps-${r.type.name}-${cleanVal.lowercase()}"
                            var uniq = baseId
                            var c = 2
                            while (!usedIds.add(uniq)) {
                                uniq = "$baseId-$c"
                                c++
                            }
                            FirewallRule(
                                id = uniq,
                                type = r.type,
                                value = cleanVal,
                                enabled = true,
                                description = r.reason,
                                origin = "VPS",
                                remotePolicyId = "${r.type.name}:${cleanVal.lowercase()}"
                            )
                        }
                    return@withContext SyncBundleResult(
                        ok = true,
                        message = "Đồng bộ /policy legacy (${mapped.size} luật • ${totalRtt}ms)",
                        notModified = false,
                        revision = safeRev,
                        etag = "",
                        policies = mapped,
                        fleetIocs = emptyList(),
                        hasFleetIocs = false,
                        latencyMs = totalRtt
                    )
                }
                return@withContext SyncBundleResult(
                    ok = false,
                    message = legacy.message,
                    latencyMs = totalRtt
                )
            }
            if (resp.code !in 200..299) {
                return@withContext SyncBundleResult(
                    ok = false,
                    message = "Đồng bộ /sync-bundle thất bại (HTTP ${resp.code})",
                    latencyMs = rtt
                )
            }
            parseSyncBundle(
                jsonBody = resp.body,
                baseUrl = base,
                headerEtag = resp.etag.ifBlank { cleanEtag }
            ).copy(latencyMs = rtt)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            SyncBundleResult(ok = false, message = "Lỗi đồng bộ /sync-bundle từ VPS: ${e.message}")
        }
    }

    fun parseSyncBundle(
        jsonBody: String,
        baseUrl: String = "",
        headerEtag: String = ""
    ): SyncBundleResult {
        val root = Json.parseToJsonElement(jsonBody).jsonObject
        val revision = root["revision"]?.jsonPrimitive?.intOrNull ?: 0
        val bodyEtag = root["etag"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
        val resolvedEtag = bodyEtag.ifBlank { headerEtag.trim() }

        val policiesArr = (root["policies"] as? JsonArray) ?: (root["rules"] as? JsonArray)
        val policies = mutableListOf<FirewallRule>()
        policiesArr?.forEachIndexed { idx, el ->
            val obj = el as? JsonObject ?: return@forEachIndexed
            val typeStr = obj["type"]?.jsonPrimitive?.contentOrNull?.trim()?.uppercase().orEmpty()
            val ruleType = when (typeStr) {
                "BLOCK_DOMAIN", "DOMAIN" -> RuleType.BLOCK_DOMAIN
                "BLOCK_IP", "IP", "CIDR" -> RuleType.BLOCK_IP
                "BLOCK_PORT", "PORT" -> RuleType.BLOCK_PORT
                "ALLOW_DOMAIN" -> RuleType.ALLOW_DOMAIN
                "ALLOW_IP" -> RuleType.ALLOW_IP
                else -> return@forEachIndexed
            }
            val value = obj["value"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            if (value.isBlank() || !SentinelRepository.isValidFirewallRuleValue(ruleType, value)) {
                return@forEachIndexed
            }
            val policyId = obj["id"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                .ifBlank { "vps-${ruleType.name}-${idx}" }
            val reason = obj["reason"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            val enabled = obj["enabled"]?.jsonPrimitive?.booleanOrNull ?: true
            val createdAt = parseTimestampField(obj["createdAt"] ?: obj["created_at"])
            policies += FirewallRule(
                id = policyId,
                type = ruleType,
                value = value,
                enabled = enabled,
                description = reason.ifBlank { "Chính sách từ VPS tuannguyenminh.com" },
                createdAtMs = createdAt,
                origin = "VPS",
                remotePolicyId = policyId
            )
        }

        val iocsArr = (root["fleetIocs"] as? JsonArray) ?: (root["fleet_iocs"] as? JsonArray)
        val fleetIocs = mutableListOf<FleetIocNotice>()
        iocsArr?.forEach { el ->
            val obj = el as? JsonObject ?: return@forEach
            val iocVal = obj["value"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            val typeStr = obj["type"]?.jsonPrimitive?.contentOrNull?.trim()?.uppercase().orEmpty()
            val iocType = when (typeStr) {
                "BLOCK_IP", "IP", "CIDR" -> RuleType.BLOCK_IP
                "BLOCK_DOMAIN", "DOMAIN" -> RuleType.BLOCK_DOMAIN
                else -> return@forEach
            }
            if (iocVal.isBlank() || !SentinelRepository.isValidFirewallRuleValue(iocType, iocVal)) {
                return@forEach
            }
            val iocId = obj["id"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                .ifBlank { "ioc-${iocType.name}-${iocVal.lowercase()}" }
            val sites = (obj["sites"] as? JsonArray)
                ?.mapNotNull { it.jsonPrimitive.contentOrNull?.trim()?.takeIf { s -> s.isNotEmpty() } }
                ?.take(20)
                .orEmpty()
            val siteCount = obj["siteCount"]?.jsonPrimitive?.intOrNull
                ?: obj["site_count"]?.jsonPrimitive?.intOrNull
                ?: sites.size
            val severity = obj["severity"]?.jsonPrimitive?.contentOrNull?.trim()?.uppercase()?.let { sev ->
                runCatching { AlertSeverity.valueOf(sev) }.getOrNull()
            } ?: AlertSeverity.HIGH
            val lastSeenMs = parseTimestampField(obj["lastSeenMs"] ?: obj["last_seen_ms"])
            fleetIocs += FleetIocNotice(
                id = iocId,
                type = iocType,
                value = iocVal,
                siteCount = siteCount,
                sites = sites,
                severity = severity,
                lastSeenMs = lastSeenMs,
                blockedLocally = false
            )
        }

        val metaObj = (root["updateMeta"] as? JsonObject) ?: (root["update_meta"] as? JsonObject)
        val updateMeta = metaObj?.let { m ->
            SyncUpdateMeta(
                versionCode = m["versionCode"]?.jsonPrimitive?.intOrNull
                    ?: m["version_code"]?.jsonPrimitive?.intOrNull ?: 0,
                versionName = (m["versionName"] ?: m["version_name"])?.jsonPrimitive?.contentOrNull?.trim().orEmpty(),
                apkUrl = (m["apkUrl"] ?: m["apk_url"])?.jsonPrimitive?.contentOrNull?.trim().orEmpty(),
                sha256 = m["sha256"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty(),
                apkAvailable = (m["apkAvailable"] ?: m["apk_available"])?.jsonPrimitive?.booleanOrNull ?: false
            )
        }

        val baseHost = runCatching { URL(SecurityConfigValidator.normalizeBaseUrl(baseUrl)).host }.getOrDefault("")
        val otaInfo = updateMeta?.takeIf { meta ->
            meta.apkAvailable &&
                meta.versionCode > 0 &&
                SHA256_HEX_REGEX.matches(meta.sha256) &&
                SecurityConfigValidator.validateHttpsUrl(meta.apkUrl, "URL OTA APK").ok &&
                (baseHost.isBlank() || runCatching { URL(meta.apkUrl).host.equals(baseHost, ignoreCase = true) }.getOrDefault(false))
        }?.let { meta ->
            OtaUpdateInfo(
                versionCode = meta.versionCode,
                versionName = meta.versionName,
                apkUrl = meta.apkUrl,
                sha256 = meta.sha256
            )
        }

        return SyncBundleResult(
            ok = true,
            message = "Đồng bộ VPS rev=$revision (${policies.size} policy, ${fleetIocs.size} Fleet IOC)",
            notModified = false,
            revision = revision,
            etag = resolvedEtag,
            policies = policies,
            fleetIocs = fleetIocs,
            hasFleetIocs = iocsArr != null,
            updateMeta = updateMeta,
            otaUpdateInfo = otaInfo
        )
    }

    private fun parseTimestampField(el: JsonElement?): Long {
        val prim = el as? JsonPrimitive ?: return 0L
        prim.longOrNull?.let { return it }
        val str = prim.contentOrNull?.trim().orEmpty()
        if (str.isBlank()) return 0L
        return runCatching { Instant.parse(str).toEpochMilli() }.getOrDefault(0L)
    }

    private fun buildTelemetryJsonWithCaps(
        agentName: String,
        siteName: String,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        correlation: CorrelationReport,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifiScan: WifiScanSnapshot,
        networkProfileId: String,
        networkKey: String,
        maxDevices: Int,
        maxFindings: Int,
        maxAlerts: Int,
        maxTextLen: Int
    ): String = buildJsonObject {
        put("schema", "netsentinel-v1.2")
        put("clientVersion", CLIENT_VERSION)
        put("timestampMs", System.currentTimeMillis())
        put("agentName", redactInlineSecrets(agentName.trim().ifBlank { "Android-SOC-Admin" }, 80))
        put("siteName", redactInlineSecrets(siteName.trim().ifBlank { "Default Site" }, 80))
        put("networkProfileId", networkProfileId.trim().take(64))
        put("networkKey", redactInlineSecrets(networkKey.trim(), 160))
        put("healthScore", correlation.healthScore)
        put("threatLevel", correlation.threatLevelLabel.take(60))
        putJsonObject("lan") {
            put("transport", localNet.transportType.take(32))
            put("localIp", localNet.localIp.take(64))
            put("subnetCidr", localNet.subnetCidr.take(64))
            put("gatewayIp", localNet.gatewayIp.take(64))
            put("gatewayMac", localNet.gatewayMac.take(32))
            put("ssid", redactInlineSecrets(localNet.wifiSsid, 64))
        }
        putJsonObject("wan") {
            put("publicIp", wan.publicIp.take(64))
            put("isp", wan.isp.take(80))
            put("asn", wan.asn.take(32))
            put("dnsIntegrityOk", wan.dnsIntegrityOk)
            put("downloadMbps", wan.downloadMbps)
            put("uploadMbps", wan.uploadMbps)
        }
        put("wifiApCount", wifiScan.accessPoints.size)
        put("recommended24Ch", wifiScan.recommended24Channel)
        put("recommended5Ch", wifiScan.recommended5Channel)
        putJsonArray("devices") {
            devices.take(maxDevices).forEach { d ->
                addJsonObject {
                    put("ip", d.ip.take(64))
                    put("mac", d.mac.take(32))
                    put("name", redactInlineSecrets(d.displayName, maxTextLen))
                    put("vendor", redactInlineSecrets(d.vendor, maxTextLen))
                    put("category", d.category.name)
                    put("online", d.isOnline)
                    put("trusted", d.isTrusted)
                    put("risk", d.riskLevel.name)
                    put("openPorts", d.openPorts.take(16).joinToString(",") { "${it.port}/${it.service.take(24)}" }.take(160))
                }
            }
        }
        putJsonArray("correlatedFindings") {
            correlation.findings.take(maxFindings).forEach { f ->
                addJsonObject {
                    put("severity", f.severity.name)
                    put("title", redactInlineSecrets(f.title, maxTextLen))
                    put("detail", redactInlineSecrets(f.detail, maxTextLen * 2))
                }
            }
        }
        putJsonArray("alerts") {
            alerts.take(maxAlerts).forEach { a ->
                addJsonObject {
                    put("timestampMs", a.timestampMs)
                    put("severity", a.severity.name)
                    put("category", a.category.name)
                    put("title", redactInlineSecrets(a.title, maxTextLen))
                    put("detail", redactInlineSecrets(a.detail, maxTextLen * 2))
                    put("sourceIp", a.sourceIp.take(64))
                }
            }
        }
    }.toString()

    fun buildRedactedTelemetryJson(
        agentName: String,
        siteName: String,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        correlation: CorrelationReport,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifiScan: WifiScanSnapshot,
        networkProfileId: String = "",
        networkKey: String = ""
    ): String {
        val tiers = listOf(
            intArrayOf(150, 30, 50, 120),
            intArrayOf(80, 20, 30, 96),
            intArrayOf(40, 10, 15, 64),
            intArrayOf(15, 5, 8, 48),
            intArrayOf(0, 0, 0, 32)
        )
        var serialized = ""
        for (tier in tiers) {
            serialized = buildTelemetryJsonWithCaps(
                agentName = agentName,
                siteName = siteName,
                localNet = localNet,
                wan = wan,
                correlation = correlation,
                devices = devices,
                alerts = alerts,
                wifiScan = wifiScan,
                networkProfileId = networkProfileId,
                networkKey = networkKey,
                maxDevices = tier[0],
                maxFindings = tier[1],
                maxAlerts = tier[2],
                maxTextLen = tier[3]
            )
            if (serialized.toByteArray(Charsets.UTF_8).size < MAX_TELEMETRY_PAYLOAD_BYTES) {
                return serialized
            }
        }
        return serialized
    }

    fun parsePolicyRules(jsonBody: String): List<AiSuggestedRule> {
        val root = Json.parseToJsonElement(jsonBody).jsonObject
        val arr = (root["rules"] as? JsonArray) ?: (root["policies"] as? JsonArray) ?: return emptyList()
        val out = mutableListOf<AiSuggestedRule>()
        for (el in arr) {
            val o = el.jsonObject
            val typeStr = o["type"]?.jsonPrimitive?.contentOrNull?.uppercase() ?: continue
            val value = o["value"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            val reason = o["reason"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
            if (value.isBlank()) continue
            val type = when (typeStr) {
                "BLOCK_DOMAIN", "DOMAIN" -> RuleType.BLOCK_DOMAIN
                "BLOCK_IP", "IP", "CIDR" -> RuleType.BLOCK_IP
                "BLOCK_PORT", "PORT" -> RuleType.BLOCK_PORT
                "ALLOW_DOMAIN" -> RuleType.ALLOW_DOMAIN
                "ALLOW_IP" -> RuleType.ALLOW_IP
                else -> continue
            }
            out += AiSuggestedRule(type, value, reason.ifBlank { "Chính sách từ VPS tuannguyenminh.com" })
        }
        return out
    }

    private suspend fun executeRequestWithRetry(
        urlStr: String,
        method: String,
        token: String,
        body: String?
    ): Pair<Int, String> {
        val res = executeRequestWithHeadersRetry(urlStr, method, token, body)
        return res.code to res.body
    }

    private suspend fun executeRequestWithHeadersRetry(
        urlStr: String,
        method: String,
        token: String,
        body: String?,
        extraHeaders: Map<String, String> = emptyMap()
    ): HttpResponseWithHeaders {
        var lastError: IOException? = null
        var lastResult: HttpResponseWithHeaders? = null
        for (attempt in 0..MAX_RETRIES) {
            try {
                val res = executeRequestOnce(urlStr, method, token, body, extraHeaders)
                lastResult = res
                if (res.code !in 500..599 || attempt == MAX_RETRIES) {
                    return res
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                lastError = e
                if (attempt == MAX_RETRIES) throw e
            }
            delay(BASE_BACKOFF_MS shl attempt)
        }
        lastResult?.let { return it }
        throw lastError ?: IOException("VPS request failed after retries")
    }

    private fun executeRequestOnce(
        urlStr: String,
        method: String,
        token: String,
        body: String?,
        extraHeaders: Map<String, String> = emptyMap()
    ): HttpResponseWithHeaders {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "NetSentinelOS/$CLIENT_VERSION")
            if (token.isNotBlank()) {
                setRequestProperty("Authorization", "Bearer ${token.trim()}")
            }
            extraHeaders.forEach { (k, v) ->
                if (k.isNotBlank() && v.isNotBlank()) {
                    setRequestProperty(k, v)
                }
            }
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val code = conn.responseCode
            val etagHdr = conn.getHeaderField("ETag").orEmpty().trim()
            if (code == 304) {
                return HttpResponseWithHeaders(code = 304, body = "", etag = etagHdr)
            }
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val out = ByteArrayOutputStream()
            stream?.use { inp ->
                val buf = ByteArray(4096)
                var total = 0
                while (true) {
                    val r = inp.read(buf)
                    if (r <= 0) break
                    total += r
                    if (total > MAX_RESPONSE_BYTES) throw IllegalStateException("Phản hồi VPS vượt 256 KB")
                    out.write(buf, 0, r)
                }
            }
            return HttpResponseWithHeaders(code = code, body = out.toString("UTF-8"), etag = etagHdr)
        } finally {
            conn.disconnect()
        }
    }
}
