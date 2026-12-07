package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.AiAppCommandTarget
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
        "/rest/file"
    )

    private val SAFE_REST_PATH_REGEX = Regex("^/rest/[a-zA-Z0-9/_.*-]+$")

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
            val setBody = JSONObject().apply {
                put(".id", targetId)
                put("disabled", "true")
            }.toString()
            runCatching {
                requestJson("POST", "$cleanBase/rest/ip/service/set", auth, setBody, allowSelfSignedLan)
            }.recoverCatching {
                val patchBody = JSONObject().apply { put("disabled", "true") }.toString()
                requestJson("PATCH", "$cleanBase/rest/ip/service/$targetId", auth, patchBody, allowSelfSignedLan)
            }.getOrThrow()
            "Đã tắt dịch vụ '$cleanSvc' (.id=$targetId) thành công trên MikroTik REST!"
        }
    }

    suspend fun fetchDnsServers(
        baseUrl: String,
        username: String,
        password: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        runCatching {
            val dnsJson = requestJson("GET", "$cleanBase/rest/ip/dns", auth, null, allowSelfSignedLan)
            val obj = parseFirstObject(dnsJson)
            obj.optString("servers", "").trim()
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

    suspend fun isolateHostFromWan(
        baseUrl: String,
        username: String,
        password: String,
        srcAddress: String,
        comment: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("chain", "forward")
            put("src-address", srcAddress.trim())
            put("dst-address-type", "!local")
            put("action", "drop")
            put("comment", comment.ifBlank { "NetSentinel-AI Isolate WAN $srcAddress" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/filter", body, allowSelfSignedLan)
            .map { "Đã cô lập chiều ra Internet cho $srcAddress trên MikroTik (vẫn truy cập LAN bình thường)!" }
    }

    suspend fun setSimpleQueueLimit(
        baseUrl: String,
        username: String,
        password: String,
        targetIp: String,
        maxLimit: String,
        comment: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("name", "NetSentinel_QoS_${targetIp.replace(".", "_").replace("/", "_")}")
            put("target", targetIp.trim())
            put("max-limit", maxLimit.trim())
            put("comment", comment.ifBlank { "NetSentinel-AI QoS Limit" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/queue/simple", body, allowSelfSignedLan)
            .map { "Đã giới hạn băng thông $targetIp ở mức $maxLimit trên MikroTik!" }
    }

    suspend fun addNatPortForward(
        baseUrl: String,
        username: String,
        password: String,
        protocol: String,
        wanPort: String,
        lanIp: String,
        lanPort: String,
        comment: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val safeProto = protocol.lowercase().takeIf { it in setOf("tcp", "udp") } ?: "tcp"
        val body = JSONObject().apply {
            put("chain", "dstnat")
            put("protocol", safeProto)
            put("dst-port", wanPort.trim())
            put("action", "dst-nat")
            put("to-addresses", lanIp.trim())
            put("to-ports", lanPort.trim())
            put("comment", comment.ifBlank { "NetSentinel-AI PortForward $safeProto/$wanPort -> $lanIp:$lanPort" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/nat", body, allowSelfSignedLan)
            .map { "Đã mở NAT Port Forward $safeProto:$wanPort -> $lanIp:$lanPort trên MikroTik!" }
    }

    suspend fun addStaticDhcpLease(
        baseUrl: String,
        username: String,
        password: String,
        ip: String,
        mac: String,
        comment: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("address", ip.trim())
            put("mac-address", mac.trim().uppercase())
            put("comment", comment.ifBlank { "NetSentinel-AI Static Lease" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/dhcp-server/lease", body, allowSelfSignedLan)
            .map { "Đã cố định IP $ip cho MAC $mac trên DHCP Server MikroTik!" }
    }

    suspend fun configureWifiBasic(
        baseUrl: String,
        username: String,
        password: String,
        ifaceName: String,
        ssid: String,
        channelFreq: String,
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val patch = JSONObject().apply {
            if (ssid.isNotBlank()) put("ssid", ssid.trim())
            if (channelFreq.isNotBlank() && !channelFreq.equals("auto", true)) put("frequency", channelFreq.trim())
        }.toString()
        val path = "/rest/interface/wireless/${ifaceName.trim()}"
        executeRestWrite(baseUrl, username, password, "PATCH", path, patch, allowSelfSignedLan)
            .recoverCatching {
                executeRestWrite(baseUrl, username, password, "PATCH", "/rest/interface/wifi/${ifaceName.trim()}", patch, allowSelfSignedLan).getOrThrow()
            }
            .map { "Đã cập nhật Wi-Fi '$ifaceName' (SSID=${ssid.ifBlank { "giữ nguyên" }}, kênh/tần số=${channelFreq.ifBlank { "auto" }}) trên MikroTik!" }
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
        val rawPath = if (restPath.startsWith("/")) restPath.trim() else "/${restPath.trim()}"
        val cleanPath = rawPath.replace(Regex("/+"), "/")
        val lowerPath = cleanPath.lowercase()
        if (!SAFE_REST_PATH_REGEX.matches(cleanPath) || cleanPath.contains("..")) {
            return@withContext Result.failure(IllegalArgumentException("Đường dẫn RouterOS REST không hợp lệ (chỉ chấp nhận /rest/... không chứa '..', '%', '?', '#', khoảng trắng)"))
        }
        if (blockedWritePaths.any { lowerPath == it || lowerPath.startsWith("$it/") }) {
            return@withContext Result.failure(SecurityException("Chặn bảo vệ: không cho phép gọi endpoint phá hủy '$cleanPath'"))
        }
        if (!RouterAutomationEngine.isAllowlistedMikroTikRestWrite(cleanPath)) {
            return@withContext Result.failure(SecurityException("Chặn bảo vệ: đường dẫn RouterOS REST '$cleanPath' không nằm trong danh sách quản trị phòng thủ được phép"))
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        runCatching {
            val resp = requestJson(normMethod, "$cleanBase$cleanPath", auth, jsonBody, allowSelfSignedLan)
            if (resp.isBlank()) "OK ($normMethod $cleanPath)" else resp.take(260)
        }
    }

    /**
     * Executes explicitly user-confirmed high-risk RouterOS REST operations
     * (`ROUTER_REBOOT`, `ROUTER_FACTORY_RESET`, `ROUTER_WIFI_PASSWORD_CHANGE`).
     * Never reachable from `executeRestWrite` (which keeps `blockedWritePaths` locked down).
     */
    suspend fun executeConfirmedHighRiskAction(
        baseUrl: String,
        username: String,
        password: String,
        actionType: AiAppCommandTarget,
        payload: String = "",
        allowSelfSignedLan: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)

        when (actionType) {
            AiAppCommandTarget.ROUTER_REBOOT -> runCatching {
                requestJson("POST", "$cleanBase/rest/system/reboot", auth, "{}", allowSelfSignedLan)
                "Đã gửi lệnh khởi động lại RouterOS (/rest/system/reboot) theo xác nhận của bạn."
            }

            AiAppCommandTarget.ROUTER_FACTORY_RESET -> runCatching {
                val body = JSONObject().apply {
                    put("no-defaults", "yes")
                }.toString()
                requestJson("POST", "$cleanBase/rest/system/reset-configuration", auth, body, allowSelfSignedLan)
                "Đã gửi lệnh khôi phục cài đặt gốc RouterOS (/rest/system/reset-configuration) theo xác nhận của bạn."
            }

            AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> runCatching {
                val hasScope = payload.contains("::")
                val targetName = if (hasScope) payload.substringBefore("::").trim() else ""
                val newPass = (if (hasScope) payload.substringAfter("::") else payload).trim()
                require(newPass.length in 8..63) {
                    "Mật khẩu Wi-Fi WPA2/WPA3 phải dài từ 8 đến 63 ký tự"
                }
                require(!newPass.any { it == '\r' || it == '\n' }) {
                    "Mật khẩu Wi-Fi không được chứa ký tự xuống dòng"
                }

                // Try RouterOS v7 Wi-Fi Wave2/CAPsMAN (/rest/interface/wifi/security) first, fallback to legacy wireless security-profiles
                val wave2Result = runCatching {
                    val secJson = requestJson("GET", "$cleanBase/rest/interface/wifi/security", auth, null, allowSelfSignedLan)
                    val arr = JSONArray(secJson)
                    var id: String? = null
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val nm = o.optString("name")
                        if (targetName.isNotBlank() && nm.equals(targetName, ignoreCase = true)) {
                            id = o.optString(".id")
                            break
                        }
                        if (id == null) id = o.optString(".id")
                    }
                    val targetId = id?.takeIf { it.isNotBlank() } ?: throw IllegalStateException("No wifi security profile")
                    val patch = JSONObject().apply { put("passphrase", newPass) }.toString()
                    requestJson("PATCH", "$cleanBase/rest/interface/wifi/security/$targetId", auth, patch, allowSelfSignedLan)
                    "Đã đổi mật khẩu Wi-Fi (Wave2 security .id=$targetId) thành công trên MikroTik REST!"
                }
                wave2Result.getOrElse {
                    val legacyJson = requestJson("GET", "$cleanBase/rest/interface/wireless/security-profiles", auth, null, allowSelfSignedLan)
                    val arr = JSONArray(legacyJson)
                    var id: String? = null
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val nm = o.optString("name")
                        if ((targetName.isNotBlank() && nm.equals(targetName, ignoreCase = true)) ||
                            (targetName.isBlank() && nm.equals("default", ignoreCase = true))
                        ) {
                            id = o.optString(".id")
                            break
                        }
                        if (id == null) id = o.optString(".id")
                    }
                    val targetId = id?.takeIf { it.isNotBlank() }
                        ?: throw IllegalStateException("Không tìm thấy security-profile Wi-Fi trên RouterOS")
                    val patch = JSONObject().apply {
                        put("wpa2-pre-shared-key", newPass)
                        put("wpa-pre-shared-key", newPass)
                    }.toString()
                    requestJson("PATCH", "$cleanBase/rest/interface/wireless/security-profiles/$targetId", auth, patch, allowSelfSignedLan)
                    "Đã đổi mật khẩu Wi-Fi (security-profile .id=$targetId) thành công trên MikroTik REST!"
                }
            }

            else -> Result.failure(
                IllegalArgumentException("Thao tác '${actionType.name}' không thuộc nhóm lệnh RouterOS rủi ro cao được hỗ trợ")
            )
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
            setRequestProperty("User-Agent", "NetSentinelOS/2.6")
            if (jsonBody != null && method in setOf("POST", "PUT", "PATCH")) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        val parsedUrl = URL(urlStr)
        if (conn is HttpsURLConnection && allowSelfSignedLan && PacketCodec.isPrivateOrLanIp(parsedUrl.host)) {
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
