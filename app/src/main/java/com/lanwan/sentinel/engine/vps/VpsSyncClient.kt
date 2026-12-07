package com.lanwan.sentinel.engine.vps

import com.lanwan.sentinel.data.SecurityConfigValidator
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

/**
 * Hardened HTTPS Cloud / VPS Fleet Sync Client (pre-configured for https://soc.tuannguyenminh.com).
 * - Strictly enforces HTTPS (no userinfo/query/fragment)
 * - Uses Bearer token stored encrypted inside Android Keystore (vps-sync.enc) ONLY on authenticated endpoints
 * - Bounded exponential backoff (2 retries on IOException / 5xx) with CancellationException preservation
 * - Pushes ONLY password-redacted LAN/WAN/SOC snapshots strictly bounded < 480 KB UTF-8
 * - Pulls centralized company Firewall blocklist policies from VPS.
 */
object VpsSyncClient {

    private const val CLIENT_VERSION = "2.6.1"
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
        val arr = root["rules"]?.jsonArray ?: return emptyList()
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
        var lastError: IOException? = null
        var lastResult: Pair<Int, String>? = null
        for (attempt in 0..MAX_RETRIES) {
            try {
                val res = executeRequestOnce(urlStr, method, token, body)
                lastResult = res
                if (res.first !in 500..599 || attempt == MAX_RETRIES) {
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
        body: String?
    ): Pair<Int, String> {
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
            return code to out.toString("UTF-8")
        } finally {
            conn.disconnect()
        }
    }
}
