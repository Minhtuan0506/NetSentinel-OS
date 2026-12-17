package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.DhcpLeaseEntry
import com.lanwan.sentinel.model.EnterpriseConnectorSnapshot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import javax.net.ssl.HttpsURLConnection

/**
 * Multi-Vendor Enterprise Network Infrastructure Connectors:
 *  - UniFi OS (UDM/CloudKey Gen2+) & Classic UniFi Controller HTTPS REST API
 *  - OpenWrt ubus / uci / DHCP leases SSH Connector
 *  - Aruba / Ruijie / Cisco / Omada SSH diagnostic connector
 */
object EnterpriseConnectors {

    private const val MAX_BYTES = 2 * 1024 * 1024
    private val VALID_SITE_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")
    private val STRICT_MAC_REGEX = Regex("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

    fun lastObservedCertSha256(host: String): String? = LanTlsPinning.lastObservedCertSha256(host)
    fun lastObservedCertSha256(
        host: String,
        port: Int,
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): String? = LanTlsPinning.lastObservedCertSha256(host, port, networkProfileId, pinStore)

    suspend fun fetchUniFiSnapshot(
        baseUrl: String,
        username: String,
        password: String,
        allowSelfSignedLan: Boolean = false,
        site: String = "default",
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Pair<EnterpriseConnectorSnapshot, List<DhcpLeaseEntry>> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL UniFi Controller")
        if (!check.ok) {
            return@withContext EnterpriseConnectorSnapshot("UniFi", baseUrl, "", error = check.error) to emptyList()
        }
        val cleanSite = site.trim().ifBlank { "default" }
        if (!VALID_SITE_REGEX.matches(cleanSite)) {
            return@withContext EnterpriseConnectorSnapshot("UniFi", baseUrl, "", error = "Tên UniFi site không hợp lệ: $site") to emptyList()
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val loginPayload = buildJsonObject {
            put("username", username)
            put("password", password)
        }.toString()

        var cookie: String? = null
        var isUnifiOs = true
        try {
            // Try UniFi OS (/api/auth/login) first; abort immediately on HTTP 401/403 so wrong credentials
            // on a confirmed UniFi OS controller NEVER double-hit classic `/api/login` and trigger account lockout!
            when (val osLogin = tryLoginDetailed("$cleanBase/api/auth/login", loginPayload, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)) {
                is UniFiLoginOutcome.Success -> cookie = osLogin.cookie
                is UniFiLoginOutcome.AuthRejected -> {
                    return@withContext EnterpriseConnectorSnapshot(
                        "UniFi OS",
                        cleanBase,
                        "",
                        error = "Sai thông tin đăng nhập UniFi OS (HTTP ${osLogin.httpCode}) — đã dừng để tránh khóa tài khoản"
                    ) to emptyList()
                }
                is UniFiLoginOutcome.Unavailable -> {
                    isUnifiOs = false
                    when (val classicLogin = tryLoginDetailed("$cleanBase/api/login", loginPayload, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)) {
                        is UniFiLoginOutcome.Success -> cookie = classicLogin.cookie
                        is UniFiLoginOutcome.AuthRejected -> {
                            return@withContext EnterpriseConnectorSnapshot(
                                "UniFi Controller",
                                cleanBase,
                                "",
                                error = "Sai thông tin đăng nhập UniFi Controller (HTTP ${classicLogin.httpCode})"
                            ) to emptyList()
                        }
                        is UniFiLoginOutcome.Unavailable -> Unit
                    }
                }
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
            val devJson = getAuthedJson("$prefix/api/s/$cleanSite/stat/device", cookie, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            val staJson = try {
                getAuthedJson("$prefix/api/s/$cleanSite/stat/sta", cookie, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }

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
                summary = "Đã kết nối UniFi ($cleanSite): ${devArr.size} thiết bị mạng (AP/Switch/GW) • ${staArr.size} client đang hoạt động",
                metrics = listOf(
                    "Thiết bị UniFi" to devArr.size.toString(),
                    "Client online" to staArr.size.toString()
                ),
                devicesOrClients = lines
            ) to leases
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            EnterpriseConnectorSnapshot("UniFi", cleanBase, "", error = e.message ?: "Lỗi kết nối UniFi") to emptyList()
        } finally {
            // Best-effort session logout to avoid leaking controller sessions
            val activeCookie = cookie
            if (activeCookie != null) {
                val logoutUrl = if (isUnifiOs) "$cleanBase/api/auth/logout" else "$cleanBase/api/logout"
                bestEffortLogout(logoutUrl, activeCookie, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            }
        }
    }

    suspend fun fetchOpenWrtSnapshot(
        host: String,
        port: Int = 22,
        username: String = "root",
        password: String,
        networkProfileId: String = "default",
        pinStore: TofuPinStore = SshClientManager.defaultPinStore
    ): Pair<EnterpriseConnectorSnapshot, List<DhcpLeaseEntry>> = withContext(Dispatchers.IO) {
        val sentinel = UUID.randomUUID().toString().replace("-", "")
        val memMark = "===MEM_$sentinel==="
        val leasesMark = "===LEASES_$sentinel==="
        val wifiMark = "===WIFI_$sentinel==="
        val cmd = "cat /etc/openwrt_release 2>/dev/null | head -n 4; echo '$memMark'; free -m | head -n 3; echo '$leasesMark'; cat /tmp/dhcp.leases 2>/dev/null; echo '$wifiMark'; iwinfo 2>/dev/null | head -n 25"
        val res = SshClientManager.executeCommand(
            host = host,
            port = port,
            username = username,
            password = password,
            command = cmd,
            networkProfileId = networkProfileId,
            pinStore = pinStore
        )
        res.fold(
            onSuccess = { out ->
                val leases = parseOpenWrtDhcpLeases(out, leasesMarker = leasesMark, endMarker = wifiMark)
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

    fun parseOpenWrtDhcpLeases(
        rawOutput: String,
        leasesMarker: String = "===LEASES===",
        endMarker: String = "===WIFI==="
    ): List<DhcpLeaseEntry> {
        val leases = mutableListOf<DhcpLeaseEntry>()
        val idx = rawOutput.indexOf(leasesMarker)
        val section = if (idx >= 0) {
            rawOutput.substring(idx + leasesMarker.length).substringBefore(endMarker)
        } else {
            rawOutput
        }
        for (line in section.lines()) {
            // Format: <expiry> <mac> <ip> <hostname> <clientid>
            val cols = line.trim().split(Regex("\\s+"))
            if (cols.size >= 4) {
                val macRaw = cols[1].trim()
                val ipRaw = cols[2].trim()
                if (STRICT_MAC_REGEX.matches(macRaw) && PacketCodec.parseIpv4Bytes(ipRaw) != null) {
                    val host = if (cols[3] == "*") "" else cols[3]
                    leases += DhcpLeaseEntry(ip = ipRaw, mac = macRaw.uppercase(), hostname = host, status = "bound")
                }
            }
        }
        return leases
    }

    private sealed class UniFiLoginOutcome {
        data class Success(val cookie: String) : UniFiLoginOutcome()
        data class AuthRejected(val httpCode: Int) : UniFiLoginOutcome()
        data class Unavailable(val httpCode: Int?, val reason: String) : UniFiLoginOutcome()
    }

    private fun tryLoginDetailed(
        urlStr: String,
        jsonBody: String,
        allowSelfSigned: Boolean,
        pinnedCertSha256: String,
        networkProfileId: String,
        pinStore: TofuPinStore
    ): UniFiLoginOutcome {
        return try {
            val conn = openConn(urlStr, "POST", allowSelfSigned, pinnedCertSha256, networkProfileId, pinStore)
            try {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
                val code = conn.responseCode
                if (code == 401 || code == 403) {
                    runCatching { conn.errorStream?.close() }
                    return UniFiLoginOutcome.AuthRejected(code)
                }
                val cookies = conn.headerFields.entries
                    .firstOrNull { it.key.equals("Set-Cookie", ignoreCase = true) }
                    ?.value
                if (code in 200..299 && !cookies.isNullOrEmpty()) {
                    UniFiLoginOutcome.Success(cookies.joinToString("; ") { it.substringBefore(";") })
                } else {
                    UniFiLoginOutcome.Unavailable(code, "HTTP $code")
                }
            } finally {
                conn.disconnect()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            UniFiLoginOutcome.Unavailable(null, e.message ?: "connect failed")
        }
    }

    private fun bestEffortLogout(
        urlStr: String,
        cookie: String,
        allowSelfSigned: Boolean,
        pinnedCertSha256: String,
        networkProfileId: String,
        pinStore: TofuPinStore
    ) {
        runCatching {
            val conn = openConn(urlStr, "POST", allowSelfSigned, pinnedCertSha256, networkProfileId, pinStore)
            conn.connectTimeout = 2000
            conn.readTimeout = 2000
            conn.setRequestProperty("Cookie", cookie)
            try {
                conn.responseCode
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun getAuthedJson(
        urlStr: String,
        cookie: String,
        allowSelfSigned: Boolean,
        pinnedCertSha256: String,
        networkProfileId: String,
        pinStore: TofuPinStore
    ): String {
        val conn = openConn(urlStr, "GET", allowSelfSigned, pinnedCertSha256, networkProfileId, pinStore)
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
                    if (total > MAX_BYTES) throw IllegalStateException("Phản hồi vượt 2 MB")
                    out.write(buf, 0, r)
                }
            }
            if (code !in 200..299) throw IllegalStateException("UniFi HTTP $code")
            return out.toString("UTF-8")
        } finally {
            conn.disconnect()
        }
    }

    private fun openConn(
        urlStr: String,
        method: String,
        allowSelfSigned: Boolean,
        pinnedCertSha256: String,
        networkProfileId: String,
        pinStore: TofuPinStore
    ): HttpURLConnection {
        val parsedUrl = URL(urlStr)
        val conn = (parsedUrl.openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = 8000
            readTimeout = 12000
            setRequestProperty("User-Agent", "NetSentinelOS/2.6.1")
        }
        if (conn is HttpsURLConnection) {
            val effectivePort = if (parsedUrl.port > 0) parsedUrl.port else parsedUrl.defaultPort.takeIf { it > 0 } ?: 443
            val sslInfo = LanTlsPinning.createSslContextIfNeeded(
                host = parsedUrl.host,
                allowSelfSignedLan = allowSelfSigned,
                pinnedCertSha256 = pinnedCertSha256,
                port = effectivePort,
                networkProfileId = networkProfileId,
                pinStore = pinStore
            )
            if (sslInfo != null) {
                conn.sslSocketFactory = sslInfo.first.socketFactory
                if (sslInfo.second) {
                    conn.hostnameVerifier = LanTlsPinning.createPinnedOrDefaultHostnameVerifier(
                        expectedHost = parsedUrl.host,
                        expectedPinSha256 = pinnedCertSha256,
                        port = effectivePort,
                        networkProfileId = networkProfileId,
                        pinStore = pinStore
                    )
                }
            }
        }
        return conn
    }
}
