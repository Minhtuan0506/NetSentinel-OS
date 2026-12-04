package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.DhcpLeaseEntry
import com.lanwan.sentinel.model.EnterpriseConnectorSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Multi-Vendor Enterprise Network Infrastructure Connectors:
 *  - UniFi OS (UDM/CloudKey Gen2+) & Classic UniFi Controller HTTPS REST API
 *  - OpenWrt ubus / uci / DHCP leases SSH Connector
 *  - Aruba / Ruijie / Cisco / Omada SSH diagnostic connector
 */
object EnterpriseConnectors {

    private const val MAX_BYTES = 256 * 1024

    suspend fun fetchUniFiSnapshot(
        baseUrl: String,
        username: String,
        password: String,
        allowSelfSignedLan: Boolean = false
    ): Pair<EnterpriseConnectorSnapshot, List<DhcpLeaseEntry>> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL UniFi Controller")
        if (!check.ok) {
            return@withContext EnterpriseConnectorSnapshot("UniFi", baseUrl, "", error = check.error) to emptyList()
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val loginPayload = buildJsonObject {
            put("username", username)
            put("password", password)
        }.toString()

        try {
            // Try UniFi OS (/api/auth/login) first, then classic Controller (/api/login)
            var isUnifiOs = true
            var cookie = tryLogin("$cleanBase/api/auth/login", loginPayload, allowSelfSignedLan)
            if (cookie == null) {
                isUnifiOs = false
                cookie = tryLogin("$cleanBase/api/login", loginPayload, allowSelfSignedLan)
            }
            if (cookie == null) {
                return@withContext EnterpriseConnectorSnapshot(
                    "UniFi",
                    cleanBase,
                    "",
                    error = "Đăng nhập UniFi thất bại (kiểm tra tài khoản Local Admin / chứng chỉ LAN)"
                ) to emptyList()
            }

            val prefix = if (isUnifiOs) "$cleanBase/proxy/network" else cleanBase
            val devJson = getAuthedJson("$prefix/api/s/default/stat/device", cookie, allowSelfSignedLan)
            val staJson = runCatching { getAuthedJson("$prefix/api/s/default/stat/sta", cookie, allowSelfSignedLan) }.getOrNull()

            val devArr = Json.parseToJsonElement(devJson).jsonObject["data"]?.jsonArray ?: JsonArray(emptyList())
            val staArr = staJson?.let { Json.parseToJsonElement(it).jsonObject["data"]?.jsonArray } ?: JsonArray(emptyList())

            val lines = mutableListOf<String>()
            val leases = mutableListOf<DhcpLeaseEntry>()

            for (el in devArr.take(25)) {
                val o = el.jsonObject
                val name = o["name"]?.jsonPrimitive?.contentOrNull ?: o["model"]?.jsonPrimitive?.contentOrNull ?: "UniFi"
                val ip = o["ip"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val mac = o["mac"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val ver = o["version"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val isOnlineState = (o["state"]?.jsonPrimitive?.intOrNull ?: 0) == 1
                val state = if (isOnlineState) "ONLINE" else "OFFLINE"
                lines += "[$state] AP/SW $name • $ip • $mac • fw $ver"
                if (ip.isNotBlank()) leases += DhcpLeaseEntry(ip, mac, name, if (isOnlineState) "unifi-online" else "offline")
            }

            for (el in staArr.take(40)) {
                val o = el.jsonObject
                val host = o["hostname"]?.jsonPrimitive?.contentOrNull ?: o["name"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val ip = o["ip"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val mac = o["mac"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val rssi = o["rssi"]?.jsonPrimitive?.contentOrNull ?: o["signal"]?.jsonPrimitive?.contentOrNull.orEmpty()
                if (ip.isNotBlank()) {
                    leases += DhcpLeaseEntry(ip, mac, host, "unifi-client")
                    lines += "CLIENT ${host.ifBlank { ip }} • $ip • $mac • RSSI $rssi"
                }
            }

            EnterpriseConnectorSnapshot(
                vendorLabel = if (isUnifiOs) "UniFi OS" else "UniFi Controller",
                host = cleanBase,
                summary = "Đã kết nối UniFi: ${devArr.size} thiết bị mạng (AP/Switch/GW) • ${staArr.size} client đang hoạt động",
                metrics = listOf(
                    "Thiết bị UniFi" to devArr.size.toString(),
                    "Client online" to staArr.size.toString()
                ),
                devicesOrClients = lines
            ) to leases
        } catch (e: Exception) {
            EnterpriseConnectorSnapshot("UniFi", cleanBase, "", error = e.message ?: "Lỗi kết nối UniFi") to emptyList()
        }
    }

    suspend fun fetchOpenWrtSnapshot(
        host: String,
        port: Int = 22,
        username: String = "root",
        password: String
    ): Pair<EnterpriseConnectorSnapshot, List<DhcpLeaseEntry>> = withContext(Dispatchers.IO) {
        val cmd = "cat /etc/openwrt_release 2>/dev/null | head -n 4; echo '===MEM==='; free -m | head -n 3; echo '===LEASES==='; cat /tmp/dhcp.leases 2>/dev/null; echo '===WIFI==='; iwinfo 2>/dev/null | head -n 25"
        val res = SshClientManager.executeCommand(host, port, username, password, cmd)
        res.fold(
            onSuccess = { out ->
                val leases = parseOpenWrtDhcpLeases(out)
                val summaryLines = out.lines().filter { it.isNotBlank() }.take(35)
                EnterpriseConnectorSnapshot(
                    vendorLabel = "OpenWrt",
                    host = host,
                    summary = "OpenWrt SSH OK • Đọc được ${leases.size} DHCP leases & trạng thái Wi-Fi/RAM",
                    metrics = listOf("DHCP Leases" to leases.size.toString()),
                    devicesOrClients = leases.map { "${it.ip} • ${it.mac} • ${it.hostname}" },
                    rawOutput = summaryLines.joinToString("\n")
                ) to leases
            },
            onFailure = { err ->
                EnterpriseConnectorSnapshot("OpenWrt", host, "", error = err.message ?: "Lỗi SSH OpenWrt") to emptyList()
            }
        )
    }

    fun parseOpenWrtDhcpLeases(rawOutput: String): List<DhcpLeaseEntry> {
        val leases = mutableListOf<DhcpLeaseEntry>()
        val idx = rawOutput.indexOf("===LEASES===")
        val section = if (idx >= 0) rawOutput.substring(idx).substringBefore("===WIFI===") else rawOutput
        for (line in section.lines()) {
            // Format: <expiry> <mac> <ip> <hostname> <clientid>
            val cols = line.trim().split(Regex("\\s+"))
            if (cols.size >= 4 && cols[2].count { it == '.' } == 3 && cols[1].contains(":")) {
                val host = if (cols[3] == "*") "" else cols[3]
                leases += DhcpLeaseEntry(ip = cols[2], mac = cols[1].uppercase(), hostname = host, status = "bound")
            }
        }
        return leases
    }

    private fun tryLogin(urlStr: String, jsonBody: String, allowSelfSigned: Boolean): String? {
        return runCatching {
            val conn = openConn(urlStr, "POST", allowSelfSigned)
            try {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
                val code = conn.responseCode
                val cookies = conn.headerFields.entries
                    .firstOrNull { it.key.equals("Set-Cookie", ignoreCase = true) }
                    ?.value
                if (code in 200..299 && !cookies.isNullOrEmpty()) {
                    cookies.joinToString("; ") { it.substringBefore(";") }
                } else null
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    private fun getAuthedJson(urlStr: String, cookie: String, allowSelfSigned: Boolean): String {
        val conn = openConn(urlStr, "GET", allowSelfSigned)
        conn.setRequestProperty("Cookie", cookie)
        conn.setRequestProperty("Accept", "application/json")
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
                    if (total > MAX_BYTES) throw IllegalStateException("Phản hồi vượt 256 KB")
                    out.write(buf, 0, r)
                }
            }
            if (code !in 200..299) throw IllegalStateException("UniFi HTTP $code")
            return out.toString("UTF-8")
        } finally {
            conn.disconnect()
        }
    }

    private fun openConn(urlStr: String, method: String, allowSelfSigned: Boolean): HttpURLConnection {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = 8000
            readTimeout = 12000
            setRequestProperty("User-Agent", "NetSentinelOS/1.2")
        }
        val parsedUrl = URL(urlStr)
        if (conn is HttpsURLConnection && allowSelfSigned && PacketCodec.isPrivateOrLanIp(parsedUrl.host)) {
            val tm = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
            conn.sslSocketFactory = ctx.socketFactory
            conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
        }
        return conn
    }
}
