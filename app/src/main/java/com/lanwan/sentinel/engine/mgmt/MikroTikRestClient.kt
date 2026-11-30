package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.model.DhcpLeaseEntry
import com.lanwan.sentinel.model.MikroTikRestSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * RouterOS v7+ HTTPS REST API Client (/rest/...).
 * Supports both full telemetry audit AND human-in-the-loop safe configuration actions
 * (IP address-list blocking, disabling cleartext services, DNS hardening, firewall filter rules).
 *
 * Security hardening:
 * - Strict HTTPS-only URL validation (no userinfo/query/fragment)
 * - Disables HTTP redirects to prevent Basic Auth credential leakage
 * - Strict timeouts & 128 KB response cap
 * - Hard-blocks destructive endpoints (/system/reset-configuration, /system/reboot, /system/shutdown, /user)
 */
object MikroTikRestClient {

    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000
    private const val MAX_RESPONSE_BYTES = 128 * 1024

    private val blockedWritePaths = listOf(
        "/rest/system/reset",
        "/rest/system/reboot",
        "/rest/system/shutdown",
        "/rest/user",
        "/rest/file/remove"
    )

    suspend fun fetchRouterSnapshot(
        baseUrl: String,
        username: String,
        password: String,
        allowSelfSignedLan: Boolean = false
    ): MikroTikRestSnapshot = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) {
            return@withContext MikroTikRestSnapshot(url = baseUrl, error = check.error)
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val authHeader = buildBasicAuth(username, password)

        try {
            val identityJson = runCatching { requestJson("GET", "$cleanBase/rest/system/identity", authHeader, null, allowSelfSignedLan) }.getOrNull()
            val resourceJson = requestJson("GET", "$cleanBase/rest/system/resource", authHeader, null, allowSelfSignedLan)
            val ifacesJson = runCatching { requestJson("GET", "$cleanBase/rest/interface", authHeader, null, allowSelfSignedLan) }.getOrNull()
            val leasesJson = runCatching { requestJson("GET", "$cleanBase/rest/ip/dhcp-server/lease", authHeader, null, allowSelfSignedLan) }.getOrNull()
            val wifiJson = runCatching { requestJson("GET", "$cleanBase/rest/interface/wifi/registration-table", authHeader, null, allowSelfSignedLan) }
                .recoverCatching { requestJson("GET", "$cleanBase/rest/interface/wireless/registration-table", authHeader, null, allowSelfSignedLan) }
                .getOrNull()
            val ipServicesJson = runCatching { requestJson("GET", "$cleanBase/rest/ip/service", authHeader, null, allowSelfSignedLan) }.getOrNull()
            val fwFilterJson = runCatching { requestJson("GET", "$cleanBase/rest/ip/firewall/filter", authHeader, null, allowSelfSignedLan) }.getOrNull()
            val logsJson = runCatching { requestJson("GET", "$cleanBase/rest/log", authHeader, null, allowSelfSignedLan) }.getOrNull()

            val idObj = identityJson?.let { parseFirstObject(it) }
            val resObj = parseFirstObject(resourceJson)
            val ifaceArr = ifacesJson?.let { JSONArray(it) } ?: JSONArray()
            val leaseArr = leasesJson?.let { JSONArray(it) } ?: JSONArray()
            val wifiArr = wifiJson?.let { JSONArray(it) } ?: JSONArray()
            val svcArr = ipServicesJson?.let { JSONArray(it) } ?: JSONArray()
            val fwArr = fwFilterJson?.let { JSONArray(it) } ?: JSONArray()
            val logArr = logsJson?.let { JSONArray(it) } ?: JSONArray()

            val ifacesList = mutableListOf<String>()
            for (i in 0 until minOf(ifaceArr.length(), 25)) {
                val o = ifaceArr.optJSONObject(i) ?: continue
                val running = if (o.optString("running") == "true") "UP" else "DOWN"
                ifacesList += "[$running] ${o.optString("name")} (${o.optString("type")}) RX:${o.optString("rx-byte", "0")} TX:${o.optString("tx-byte", "0")}"
            }

            val leaseList = mutableListOf<String>()
            val leaseEntries = mutableListOf<DhcpLeaseEntry>()
            for (i in 0 until minOf(leaseArr.length(), 100)) {
                val o = leaseArr.optJSONObject(i) ?: continue
                val addr = o.optString("address")
                val mac = o.optString("mac-address")
                val host = o.optString("host-name", "")
                val st = o.optString("status")
                if (addr.isNotBlank()) {
                    leaseEntries += DhcpLeaseEntry(addr, mac, host, st)
                }
                if (i < 45) {
                    leaseList += "$addr • $mac • ${host.ifBlank { "—" }} ($st)"
                }
            }

            val wifiList = mutableListOf<String>()
            for (i in 0 until minOf(wifiArr.length(), 30)) {
                val o = wifiArr.optJSONObject(i) ?: continue
                wifiList += "${o.optString("mac-address")} @ ${o.optString("interface")} signal=${o.optString("signal", o.optString("signal-strength"))}dBm"
            }

            val servicesList = mutableListOf<String>()
            val insecureEnabled = mutableListOf<String>()
            val riskyNames = setOf("telnet", "ftp", "www", "api")
            for (i in 0 until minOf(svcArr.length(), 20)) {
                val o = svcArr.optJSONObject(i) ?: continue
                val name = o.optString("name")
                val port = o.optString("port")
                val disabled = o.optString("disabled") == "true"
                val addrLimit = o.optString("address", "").ifBlank { "ANY" }
                servicesList += "$name:$port (${if (disabled) "DISABLED" else "ENABLED"}, allow=$addrLimit)"
                if (!disabled && name.lowercase() in riskyNames) {
                    insecureEnabled += "$name:$port"
                }
            }

            val logsList = mutableListOf<String>()
            val startLog = (logArr.length() - 30).coerceAtLeast(0)
            for (i in logArr.length() - 1 downTo startLog) {
                val o = logArr.optJSONObject(i) ?: continue
                logsList += "[${o.optString("time")}] (${o.optString("topics")}) ${o.optString("message")}"
            }

            MikroTikRestSnapshot(
                url = cleanBase,
                identity = idObj?.optString("name").orEmpty(),
                version = resObj.optString("version"),
                boardName = resObj.optString("board-name"),
                uptime = resObj.optString("uptime"),
                cpuLoad = resObj.optString("cpu-load", "0"),
                freeMemory = resObj.optString("free-memory", "0"),
                totalMemory = resObj.optString("total-memory", "0"),
                interfacesCount = ifaceArr.length(),
                interfacesSummary = ifacesList,
                dhcpLeasesCount = leaseArr.length(),
                dhcpLeasesSummary = leaseList,
                dhcpLeaseEntries = leaseEntries,
                wifiClientsSummary = wifiList,
                ipServicesSummary = servicesList,
                enabledInsecureServices = insecureEnabled,
                firewallFilterCount = fwArr.length(),
                recentLogs = logsList
            )
        } catch (e: Exception) {
            MikroTikRestSnapshot(url = cleanBase, error = e.message ?: "Lỗi kết nối MikroTik REST HTTPS")
        }
    }

    suspend fun blockIpAddressList(
        baseUrl: String,
        username: String,
        password: String,
        targetIp: String,
        listName: String = "NetSentinel_Block",
        comment: String = "AI-SOC Blocked",
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("list", listName)
            put("address", targetIp.trim())
            put("comment", comment)
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/address-list", body, allowSelfSignedLan)
            .map { "Đã chặn $targetIp trong address-list '$listName' qua RouterOS REST HTTPS" }
    }

    suspend fun disableIpService(
        baseUrl: String,
        username: String,
        password: String,
        serviceName: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        val cleanSvc = serviceName.trim().lowercase()
        if (cleanSvc !in setOf("telnet", "ftp", "www", "api", "winbox", "ssh", "www-ssl", "api-ssl")) {
            return@withContext Result.failure(IllegalArgumentException("Tên dịch vụ RouterOS không hợp lệ: $serviceName"))
        }
        runCatching {
            val svcJson = requestJson("GET", "$cleanBase/rest/ip/service", auth, null, allowSelfSignedLan)
            val arr = JSONArray(svcJson)
            var foundId: String? = null
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                if (o.optString("name").equals(cleanSvc, ignoreCase = true)) {
                    foundId = o.optString(".id")
                    break
                }
            }
            val targetId = foundId?.takeIf { it.isNotBlank() }
                ?: throw IllegalStateException("Không tìm thấy dịch vụ '$cleanSvc' trên RouterOS")
            val patchBody = JSONObject().apply { put("disabled", "true") }.toString()
            requestJson("PATCH", "$cleanBase/rest/ip/service/$targetId", auth, patchBody, allowSelfSignedLan)
            "Đã tắt dịch vụ '$cleanSvc' (.id=$targetId) thành công trên MikroTik REST!"
        }
    }

    suspend fun configureSecureDns(
        baseUrl: String,
        username: String,
        password: String,
        serversCsv: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("servers", serversCsv.trim())
            put("allow-remote-requests", "yes")
        }.toString()
        executeRestWrite(baseUrl, username, password, "POST", "/rest/ip/dns/set", body, allowSelfSignedLan)
            .map { "Đã cập nhật DNS an toàn ($serversCsv) trên MikroTik REST!" }
    }

    suspend fun addFirewallDropPort(
        baseUrl: String,
        username: String,
        password: String,
        chain: String,
        protocol: String,
        dstPort: String,
        comment: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val safeChain = chain.lowercase().takeIf { it in setOf("input", "forward", "output") } ?: "input"
        val safeProto = protocol.lowercase().takeIf { it in setOf("tcp", "udp") } ?: "tcp"
        val body = JSONObject().apply {
            put("chain", safeChain)
            put("protocol", safeProto)
            put("dst-port", dstPort.trim())
            put("action", "drop")
            put("comment", comment.ifBlank { "NetSentinel-AI Drop $safeProto/$dstPort" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/filter", body, allowSelfSignedLan)
            .map { "Đã thêm rule DROP $safeProto/$dstPort (chain=$safeChain) trên MikroTik Firewall!" }
    }

    suspend fun executeRestWrite(
        baseUrl: String,
        username: String,
        password: String,
        method: String,
        restPath: String,
        jsonBody: String?,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val normMethod = method.trim().uppercase()
        if (normMethod !in setOf("POST", "PUT", "PATCH", "DELETE")) {
            return@withContext Result.failure(IllegalArgumentException("HTTP Method không được phép: $normMethod"))
        }
        val cleanPath = if (restPath.startsWith("/")) restPath.trim() else "/${restPath.trim()}"
        if (!cleanPath.startsWith("/rest/")) {
            return@withContext Result.failure(IllegalArgumentException("Đường dẫn RouterOS REST phải bắt đầu bằng /rest/"))
        }
        if (blockedWritePaths.any { cleanPath.lowercase().startsWith(it) }) {
            return@withContext Result.failure(SecurityException("Chặn bảo vệ: không cho phép gọi endpoint phá hủy '$cleanPath'"))
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        runCatching {
            val resp = requestJson(normMethod, "$cleanBase$cleanPath", auth, jsonBody, allowSelfSignedLan)
            if (resp.isBlank()) "OK ($normMethod $cleanPath)" else resp.take(260)
        }
    }

    private fun buildBasicAuth(username: String, password: String): String =
        "Basic " + Base64.getEncoder().encodeToString("$username:$password".toByteArray(Charsets.UTF_8))

    private fun requestJson(
        method: String,
        urlStr: String,
        authHeader: String,
        jsonBody: String?,
        allowSelfSignedLan: Boolean
    ): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            setRequestProperty("Authorization", authHeader)
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "NetSentinelOS/1.6")
            if (jsonBody != null && method in setOf("POST", "PUT", "PATCH")) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        if (conn is HttpsURLConnection && allowSelfSignedLan) {
            val tm = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
            conn.sslSocketFactory = ctx.socketFactory
            conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
        }
        try {
            if (jsonBody != null && method in setOf("POST", "PUT", "PATCH")) {
                conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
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
                    if (total > MAX_RESPONSE_BYTES) {
                        throw IllegalStateException("Phản hồi RouterOS vượt giới hạn 128 KB")
                    }
                    out.write(buf, 0, r)
                }
            }
            val body = out.toString("UTF-8")
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code từ RouterOS REST (${body.take(140)})")
            }
            return body
        } finally {
            conn.disconnect()
        }
    }

    private fun parseFirstObject(raw: String): JSONObject {
        val t = raw.trim()
        return if (t.startsWith("[")) {
            JSONArray(t).optJSONObject(0) ?: JSONObject()
        } else {
            JSONObject(t)
        }
    }
}
