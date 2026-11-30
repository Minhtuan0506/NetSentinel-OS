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
 * Security hardening:
 * - Strict HTTPS-only URL validation (no userinfo/query/fragment)
 * - Disables HTTP redirects to prevent Basic Auth credential leakage
 * - Strict 8s connect / 12s read timeout & 128 KB response cap
 * - Verifies TLS certificates strictly by default (self-signed LAN cert requires explicit user opt-in)
 */
object MikroTikRestClient {

    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000
    private const val MAX_RESPONSE_BYTES = 128 * 1024 // 128 KB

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
        val authHeader = "Basic " + Base64.getEncoder()
            .encodeToString("$username:$password".toByteArray(Charsets.UTF_8))

        try {
            val identityJson = runCatching { getJson("$cleanBase/rest/system/identity", authHeader, allowSelfSignedLan) }.getOrNull()
            val resourceJson = getJson("$cleanBase/rest/system/resource", authHeader, allowSelfSignedLan)
            val ifacesJson = runCatching { getJson("$cleanBase/rest/interface", authHeader, allowSelfSignedLan) }.getOrNull()
            val leasesJson = runCatching { getJson("$cleanBase/rest/ip/dhcp-server/lease", authHeader, allowSelfSignedLan) }.getOrNull()
            val wifiJson = runCatching { getJson("$cleanBase/rest/interface/wifi/registration-table", authHeader, allowSelfSignedLan) }
                .recoverCatching { getJson("$cleanBase/rest/interface/wireless/registration-table", authHeader, allowSelfSignedLan) }
                .getOrNull()
            val logsJson = runCatching { getJson("$cleanBase/rest/log", authHeader, allowSelfSignedLan) }.getOrNull()

            val idObj = identityJson?.let { parseFirstObject(it) }
            val resObj = parseFirstObject(resourceJson)
            val ifaceArr = ifacesJson?.let { JSONArray(it) } ?: JSONArray()
            val leaseArr = leasesJson?.let { JSONArray(it) } ?: JSONArray()
            val wifiArr = wifiJson?.let { JSONArray(it) } ?: JSONArray()
            val logArr = logsJson?.let { JSONArray(it) } ?: JSONArray()

            val ifacesList = mutableListOf<String>()
            for (i in 0 until minOf(ifaceArr.length(), 25)) {
                val o = ifaceArr.optJSONObject(i) ?: continue
                val running = if (o.optString("running") == "true") "UP" else "DOWN"
                ifacesList += "[$running] ${o.optString("name")} (${o.optString("type")}) RX:${o.optString("rx-byte", "0")} TX:${o.optString("tx-byte", "0")}"
            }

            val leaseList = mutableListOf<String>()
            val leaseEntries = mutableListOf<DhcpLeaseEntry>()
            for (i in 0 until minOf(leaseArr.length(), 80)) {
                val o = leaseArr.optJSONObject(i) ?: continue
                val addr = o.optString("address")
                val mac = o.optString("mac-address")
                val host = o.optString("host-name", "")
                val st = o.optString("status")
                if (addr.isNotBlank()) {
                    leaseEntries += DhcpLeaseEntry(addr, mac, host, st)
                }
                if (i < 40) {
                    leaseList += "$addr • $mac • ${host.ifBlank { "—" }} ($st)"
                }
            }

            val wifiList = mutableListOf<String>()
            for (i in 0 until minOf(wifiArr.length(), 30)) {
                val o = wifiArr.optJSONObject(i) ?: continue
                wifiList += "${o.optString("mac-address")} @ ${o.optString("interface")} signal=${o.optString("signal", o.optString("signal-strength"))}dBm"
            }

            val logsList = mutableListOf<String>()
            val startLog = (logArr.length() - 25).coerceAtLeast(0)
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
                recentLogs = logsList
            )
        } catch (e: Exception) {
            MikroTikRestSnapshot(url = cleanBase, error = e.message ?: "Lỗi kết nối MikroTik REST HTTPS")
        }
    }

    private fun getJson(urlStr: String, authHeader: String, allowSelfSignedLan: Boolean): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            instanceFollowRedirects = false
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            setRequestProperty("Authorization", authHeader)
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "NetSentinelOS/1.1")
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
                throw IllegalStateException("HTTP $code từ RouterOS REST (${body.take(120)})")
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
