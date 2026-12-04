package com.lanwan.sentinel.engine.vps

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Hardened HTTPS Cloud / VPS Fleet Sync Client (pre-configured for https://tuannguyenminh.com).
 * - Strictly enforces HTTPS (no userinfo/query/fragment)
 * - Uses Bearer token stored encrypted inside Android Keystore (vps-sync.enc)
 * - Pushes ONLY password-redacted LAN/WAN/SOC snapshots (never pushes Router/SSH/AI secrets!)
 * - Pulls centralized company Firewall blocklist policies from VPS.
 */
object VpsSyncClient {

    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val MAX_RESPONSE_BYTES = 256 * 1024

    data class VpsCallResult(
        val ok: Boolean,
        val message: String,
        val latencyMs: Long = 0L,
        val pulledRules: List<AiSuggestedRule> = emptyList()
    )

    suspend fun testHealth(config: VpsSyncConfig): VpsCallResult = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(config.baseUrl, "URL VPS Sync")
        if (!check.ok) return@withContext VpsCallResult(false, check.error)
        val tokCheck = SecurityConfigValidator.validateVpsToken(config.apiToken)
        if (!tokCheck.ok) return@withContext VpsCallResult(false, tokCheck.error)
        val base = SecurityConfigValidator.normalizeBaseUrl(config.baseUrl)
        val t0 = System.nanoTime()
        try {
            val (code, body) = executeRequest("$base/api/v1/sentinel/health", "GET", config.apiToken, null)
            val rtt = (System.nanoTime() - t0) / 1_000_000L
            if (code in 200..299) {
                VpsCallResult(true, "VPS $base sẵn sàng (HTTP $code • ${rtt}ms)", rtt)
            } else if (code == 404) {
                VpsCallResult(false, "Đã nối tới $base (${rtt}ms) nhưng chưa triển khai endpoint /api/v1/sentinel/health (HTTP 404). Hãy deploy gói vps-server/ lên VPS.", rtt)
            } else {
                VpsCallResult(false, "VPS trả HTTP $code (${body.take(120)})", rtt)
            }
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
        wifiScan: WifiScanSnapshot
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
            wifiScan = wifiScan
        )

        val t0 = System.nanoTime()
        try {
            val (code, body) = executeRequest("$base/api/v1/sentinel/snapshots", "POST", config.apiToken, payload)
            val rtt = (System.nanoTime() - t0) / 1_000_000L
            if (code in 200..299) {
                VpsCallResult(true, "Đã đồng bộ snapshot lên $base (${rtt}ms • ${devices.size} thiết bị, ${alerts.size} cảnh báo)", rtt)
            } else {
                VpsCallResult(false, "Đồng bộ thất bại HTTP $code: ${body.take(140)}", rtt)
            }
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
            val (code, body) = executeRequest("$base/api/v1/sentinel/policy", "GET", config.apiToken, null)
            val rtt = (System.nanoTime() - t0) / 1_000_000L
            if (code !in 200..299) {
                return@withContext VpsCallResult(false, "Không tải được chính sách tường lửa (HTTP $code)", rtt)
            }
            val rules = parsePolicyRules(body)
            VpsCallResult(true, "Đã tải ${rules.size} luật bảo mật từ VPS (${rtt}ms)", rtt, rules)
        } catch (e: Exception) {
            VpsCallResult(false, "Lỗi kéo chính sách từ VPS: ${e.message}")
        }
    }

    fun buildRedactedTelemetryJson(
        agentName: String,
        siteName: String,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        correlation: CorrelationReport,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        wifiScan: WifiScanSnapshot
    ): String = buildJsonObject {
        put("schema", "netsentinel-v1.2")
        put("timestampMs", System.currentTimeMillis())
        put("agentName", agentName.ifBlank { "Android-SOC-Admin" })
        put("siteName", siteName.ifBlank { "Default Site" })
        put("healthScore", correlation.healthScore)
        put("threatLevel", correlation.threatLevelLabel)
        putJsonObject("lan") {
            put("transport", localNet.transportType)
            put("localIp", localNet.localIp)
            put("subnetCidr", localNet.subnetCidr)
            put("gatewayIp", localNet.gatewayIp)
            put("gatewayMac", localNet.gatewayMac)
            put("ssid", localNet.wifiSsid)
        }
        putJsonObject("wan") {
            put("publicIp", wan.publicIp)
            put("isp", wan.isp)
            put("asn", wan.asn)
            put("dnsIntegrityOk", wan.dnsIntegrityOk)
            put("downloadMbps", wan.downloadMbps)
            put("uploadMbps", wan.uploadMbps)
        }
        put("wifiApCount", wifiScan.accessPoints.size)
        put("recommended24Ch", wifiScan.recommended24Channel)
        put("recommended5Ch", wifiScan.recommended5Channel)
        putJsonArray("devices") {
            devices.take(150).forEach { d ->
                addJsonObject {
                    put("ip", d.ip)
                    put("mac", d.mac)
                    put("name", d.displayName)
                    put("vendor", d.vendor)
                    put("category", d.category.name)
                    put("online", d.isOnline)
                    put("trusted", d.isTrusted)
                    put("risk", d.riskLevel.name)
                    put("openPorts", d.openPorts.joinToString(",") { "${it.port}/${it.service}" })
                }
            }
        }
        putJsonArray("correlatedFindings") {
            correlation.findings.take(30).forEach { f ->
                addJsonObject {
                    put("severity", f.severity.name)
                    put("title", f.title)
                    put("detail", f.detail)
                }
            }
        }
        putJsonArray("alerts") {
            alerts.take(50).forEach { a ->
                addJsonObject {
                    put("timestampMs", a.timestampMs)
                    put("severity", a.severity.name)
                    put("category", a.category.name)
                    put("title", a.title)
                    put("detail", a.detail)
                    put("sourceIp", a.sourceIp)
                }
            }
        }
    }.toString()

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

    private fun executeRequest(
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
            setRequestProperty("User-Agent", "NetSentinelOS/1.2")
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
