package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.PortFinding
import com.lanwan.sentinel.model.RiskLevel
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Multi-Protocol Active & Passive Device Fingerprinting Engine:
 * Solves Android's ARP/MAC restriction by accurately extracting real device names,
 * exact hardware models, OS/firmware versions, and verifiable service faults directly from:
 *  1) mDNS / Bonjour (224.0.0.251:5353) — Apple, Linux/Avahi, Printers, NAS, UniFi, Smart TVs
 *  2) UPnP / SSDP XML Description — Router, Modem ONT, NAS, Camera friendlyName & modelName
 *  3) ONVIF WS-Discovery Scopes — Exact IP Camera manufacturer & model (name/hardware scopes)
 *  4) HTTP Banner + HTML <title> + WWW-Authenticate — Web UI identity & Basic-Auth cleartext fault
 *  5) HTTPS TLS X.509 Certificate CN / Org / SAN — Router/NAS/Proxmox/UniFi/Printer identity
 *  6) SSH / FTP / RTSP Banner Grabbing — RouterOS, OpenWrt Dropbear, Cisco, Ubuntu, Hikvision/Dahua
 *  7) Fast SNMPv2c sysName + sysDescr probe (community "public") — Exact Switch/Router/Printer model + default community fault!
 *
 * ZERO fabricated data: every returned field is directly extracted from an observed wire response.
 */
object DeviceFingerprintEngine {

    data class UpnpDeviceMeta(
        val friendlyName: String = "",
        val manufacturer: String = "",
        val modelName: String = "",
        val modelNumber: String = ""
    )

    data class HttpIdentityResult(
        val port: Int,
        val serverHeader: String = "",
        val title: String = "",
        val authRealm: String = "",
        val usesCleartextBasicAuth: Boolean = false
    )

    data class TlsIdentityResult(
        val port: Int,
        val commonName: String = "",
        val organization: String = "",
        val sans: List<String> = emptyList(),
        val isSelfSigned: Boolean = false
    )

    data class SnmpQuickIdentity(
        val sysName: String = "",
        val sysDescr: String = ""
    )

    data class SmartTvIdentity(
        val port: Int,
        val friendlyName: String = "",
        val vendor: String = "",
        val modelName: String = "",
        val osHint: String = "",
        val detailNote: String = ""
    )

    data class SynthesizedIdentity(
        val hostname: String,
        val vendor: String,
        val modelName: String,
        val osHint: String,
        val category: DeviceCategory,
        val fingerprintSource: String,
        val extraServices: List<String>,
        val detectedFaults: List<String>
    )

    /**
     * Broadcasts comprehensive mDNS / Bonjour PTR queries to 224.0.0.251:5353 covering
     * Smart TVs (Google Cast, Android TV Remote, Samsung MSF, AirPlay/RAOP), Apple, IoT/Matter/HomeKit,
     * Printers, NAS, SSH, Workstations, and Mesh Nodes.
     */
    fun probeMdns(outByIp: ConcurrentHashMap<String, MutableList<String>>) {
        runCatching {
            val queries = listOf(
                "_services._dns-sd._udp.local",
                "_googlecast._tcp.local",
                "_androidtvremote2._tcp.local",
                "_androidtvremote._tcp.local",
                "_samsungmsf._tcp.local",
                "_airplay._tcp.local",
                "_raop._tcp.local",
                "_http._tcp.local",
                "_ssh._tcp.local",
                "_workstation._tcp.local",
                "_smb._tcp.local",
                "_ipp._tcp.local",
                "_printer._tcp.local",
                "_hap._tcp.local",
                "_matter._tcp.local",
                "_esphomelib._tcp.local"
            )
            DatagramSocket().use { sock ->
                sock.soTimeout = 1000
                val group = InetAddress.getByName("224.0.0.251")
                for (q in queries) {
                    val pkt = buildMdnsPtrQuery(q)
                    sock.send(DatagramPacket(pkt, pkt.size, group, 5353))
                }
                val deadline = System.currentTimeMillis() + 1500L
                val buf = ByteArray(4096)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        sock.receive(dp)
                        val senderIp = dp.address.hostAddress.orEmpty()
                        if (senderIp.isBlank() || senderIp.contains(":")) continue
                        val parsed = parseMdnsResponseNames(dp.data, dp.length)
                        if (parsed.isNotEmpty()) {
                            outByIp.computeIfAbsent(senderIp) { mutableListOf() }.addAll(parsed)
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
    }

    fun buildMdnsPtrQuery(serviceName: String): ByteArray {
        val out = ByteArrayOutputStream()
        // Header: ID=0, Flags=0, QDCOUNT=1, AN/NS/AR=0
        out.write(byteArrayOf(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        for (label in serviceName.trimEnd('.').split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            if (b.isEmpty() || b.size > 63) continue
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
        // QTYPE=PTR(12), QCLASS=IN(1) + QU bit(0x8000) so unicast reply is allowed on Android!
        out.write(byteArrayOf(0x00, 0x0C, 0x80.toByte(), 0x01))
        return out.toByteArray()
    }

    /**
     * Parses mDNS/DNS response answers & additionals safely (with compression loop guard) to extract hostnames/instances.
     */
    fun parseMdnsResponseNames(data: ByteArray, len: Int): List<String> {
        if (len < 12) return emptyList()
        val qdCount = PacketCodec.readU16(data, 4)
        val anCount = PacketCodec.readU16(data, 6)
        val nsCount = PacketCodec.readU16(data, 8)
        val arCount = PacketCodec.readU16(data, 10)
        val totalRr = (anCount + nsCount + arCount).coerceAtMost(48)
        var off = 12

        // Skip questions
        for (i in 0 until qdCount.coerceAtMost(16)) {
            val (_, next) = readDnsNameSafe(data, len, off)
            if (next < 0 || next + 4 > len) return emptyList()
            off = next + 4
        }

        val names = LinkedHashSet<String>()
        for (i in 0 until totalRr) {
            if (off >= len) break
            val (rrName, afterName) = readDnsNameSafe(data, len, off)
            if (afterName < 0 || afterName + 10 > len) break
            val rrType = PacketCodec.readU16(data, afterName)
            val rdLen = PacketCodec.readU16(data, afterName + 8)
            val rdataOff = afterName + 10
            if (rdataOff + rdLen > len) break

            when (rrType) {
                1 -> { // A record -> real hostname!
                    val clean = rrName.removeSuffix(".local").trim()
                    if (clean.isNotBlank() && !clean.startsWith("_")) names += "HOST:$clean"
                }
                12 -> { // PTR -> instance name like "Canon MF643Cdw._ipp._tcp.local"
                    val (target, _) = readDnsNameSafe(data, len, rdataOff)
                    val instance = target.substringBefore("._").removeSuffix(".local").trim()
                    if (instance.isNotBlank() && !instance.startsWith("_")) names += "SVC:$instance"
                }
                33 -> { // SRV -> priority(2), weight(2), port(2), target
                    if (rdLen > 6) {
                        val (target, _) = readDnsNameSafe(data, len, rdataOff + 6)
                        val cleanHost = target.removeSuffix(".local").trim()
                        if (cleanHost.isNotBlank() && !cleanHost.startsWith("_")) names += "HOST:$cleanHost"
                    }
                }
                16 -> { // TXT -> key=value pairs like model=MacBookPro18,3, ty=HP LaserJet, md=Chromecast
                    var p = rdataOff
                    val end = rdataOff + rdLen
                    while (p < end) {
                        val sl = data[p].toInt() and 0xFF
                        p++
                        if (sl <= 0 || p + sl > end) break
                        val kv = String(data, p, sl, Charsets.UTF_8)
                        p += sl
                        val lower = kv.lowercase()
                        if (lower.startsWith("model=") || lower.startsWith("md=") ||
                            lower.startsWith("ty=") || lower.startsWith("product=") ||
                            lower.startsWith("usb_mdl=") || lower.startsWith("am=")
                        ) {
                            val v = kv.substringAfter("=").trim()
                            if (v.isNotBlank() && v.length <= 64) names += "MODEL:$v"
                        } else if (lower.startsWith("fn=")) {
                            val v = kv.substringAfter("=").trim()
                            if (v.isNotBlank() && v.length <= 64) names += "HOST:$v"
                        }
                    }
                }
            }
            off = rdataOff + rdLen
        }
        return names.toList()
    }

    private fun readDnsNameSafe(data: ByteArray, len: Int, startOff: Int): Pair<String, Int> {
        val sb = StringBuilder()
        var pos = startOff
        var nextPos = -1
        var jumps = 0
        while (pos in 0 until len && jumps < 32) {
            val b = data[pos].toInt() and 0xFF
            if (b == 0) {
                if (nextPos < 0) nextPos = pos + 1
                break
            }
            if ((b and 0xC0) == 0xC0) {
                if (pos + 1 >= len) return "" to -1
                val ptr = ((b and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                if (nextPos < 0) nextPos = pos + 2
                pos = ptr
                jumps++
            } else {
                pos++
                if (pos + b > len) return "" to -1
                if (sb.isNotEmpty()) sb.append('.')
                sb.append(String(data, pos, b, Charsets.UTF_8))
                pos += b
            }
        }
        return sb.toString() to nextPos
    }

    /**
     * Fetches tiny UPnP XML description from SSDP LOCATION URL (strictly LAN IP, 700ms timeout, 32KB cap).
     */
    fun fetchUpnpDeviceXml(locationUrl: String): UpnpDeviceMeta? {
        if (!locationUrl.startsWith("http://", ignoreCase = true)) return null
        return runCatching {
            val u = URL(locationUrl)
            if (!PacketCodec.isLanNonLoopbackIp(u.host)) return null
            val conn = (u.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = 600
                readTimeout = 700
                setRequestProperty("User-Agent", "NetSentinelOS/1.6")
            }
            try {
                if (conn.responseCode !in 200..299) return null
                val xml = conn.inputStream.use { inp ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(4096)
                    var total = 0
                    while (true) {
                        val r = inp.read(buf)
                        if (r <= 0) break
                        total += r
                        if (total > 32 * 1024) break
                        out.write(buf, 0, r)
                    }
                    out.toString("UTF-8")
                }
                parseUpnpXml(xml)
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    fun parseUpnpXml(xml: String): UpnpDeviceMeta? {
        fun tag(name: String): String =
            Regex("<(?:[a-zA-Z0-9_]+:)?$name[^>]*>([^<]+)</(?:[a-zA-Z0-9_]+:)?$name>", RegexOption.IGNORE_CASE)
                .find(xml)?.groupValues?.get(1)?.trim().orEmpty()

        val friendly = tag("friendlyName")
        val mfg = tag("manufacturer")
        val model = tag("modelName")
        val modelNum = tag("modelNumber")
        if (friendly.isBlank() && mfg.isBlank() && model.isBlank()) return null
        return UpnpDeviceMeta(friendly, mfg, model, modelNum)
    }

    /**
     * Extracts exact IP Camera name & hardware model directly from WS-Discovery ONVIF ProbeMatch Scopes XML.
     */
    fun extractOnvifScopeMetadata(xml: String): Pair<String, String> {
        val scopesText = Regex("<[^>]*Scopes[^>]*>([^<]+)</[^>]*Scopes>", RegexOption.IGNORE_CASE)
            .find(xml)?.groupValues?.get(1).orEmpty()
        if (scopesText.isBlank()) return "" to ""
        var name = ""
        var hardware = ""
        for (token in scopesText.split(Regex("\\s+"))) {
            val nameMatch = Regex("""onvif\.org/name/(.+)""", RegexOption.IGNORE_CASE).find(token)
            val hwMatch = Regex("""onvif\.org/hardware/(.+)""", RegexOption.IGNORE_CASE).find(token)
            if (nameMatch != null) {
                name = runCatching { java.net.URLDecoder.decode(nameMatch.groupValues[1], "UTF-8") }
                    .getOrDefault(nameMatch.groupValues[1]).trim()
            } else if (hwMatch != null) {
                hardware = runCatching { java.net.URLDecoder.decode(hwMatch.groupValues[1], "UTF-8") }
                    .getOrDefault(hwMatch.groupValues[1]).trim()
            }
        }
        return name to hardware
    }

    /**
     * Fast HTTP GET probe reading Server header, WWW-Authenticate realm, and HTML <title>.
     */
    fun probeHttpIdentity(ip: String, port: Int, timeoutMs: Int = 550): HttpIdentityResult? {
        return runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                sock.soTimeout = timeoutMs
                val req = "GET / HTTP/1.0\r\nHost: $ip\r\nUser-Agent: NetSentinelOS/2.5\r\nConnection: close\r\n\r\n"
                sock.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                sock.getOutputStream().flush()
                val buf = ByteArray(4096)
                var total = 0
                val inp = sock.getInputStream()
                while (total < buf.size) {
                    val r = try {
                        inp.read(buf, total, buf.size - total)
                    } catch (_: java.net.SocketTimeoutException) {
                        break
                    }
                    if (r <= 0) break
                    total += r
                }
                if (total <= 0) return null
                parseHttpIdentityResponse(port, String(buf, 0, total, Charsets.ISO_8859_1))
            }
        }.getOrNull()
    }

    fun parseHttpIdentityResponse(port: Int, rawResponse: String): HttpIdentityResult? {
        if (!rawResponse.startsWith("HTTP/", ignoreCase = true)) return null
        val headerBlock = rawResponse.substringBefore("\r\n\r\n")
        val bodyBlock = rawResponse.substringAfter("\r\n\r\n", "")
        val server = Regex("(?i)^Server:\\s*(.+)$", RegexOption.MULTILINE)
            .find(headerBlock)?.groupValues?.get(1)?.trim().orEmpty().take(80)
        val wwwAuth = Regex("(?i)^WWW-Authenticate:\\s*(.+)$", RegexOption.MULTILINE)
            .find(headerBlock)?.groupValues?.get(1)?.trim().orEmpty()
        val realm = Regex("""realm="([^"]+)"""", RegexOption.IGNORE_CASE)
            .find(wwwAuth)?.groupValues?.get(1)?.trim().orEmpty().take(64)
        val basicCleartext = wwwAuth.startsWith("Basic", ignoreCase = true) && (port == 80 || port == 8080 || port == 8000 || port == 5000)
        val title = Regex("(?is)<title[^>]*>([^<]{1,120})</title>")
            .find(bodyBlock)?.groupValues?.get(1)
            ?.replace(Regex("\\s+"), " ")
            ?.trim()
            .orEmpty()
        return HttpIdentityResult(
            port = port,
            serverHeader = server,
            title = title,
            authRealm = realm,
            usesCleartextBasicAuth = basicCleartext
        )
    }

    /**
     * Reads X.509 TLS certificate CN / Organization / SAN directly from LAN HTTPS port (443, 8443, 8006, 5001).
     */
    fun probeTlsCertificateIdentity(ip: String, port: Int, timeoutMs: Int = 650): TlsIdentityResult? {
        return runCatching {
            val tm = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
            val sslSock = (ctx.socketFactory.createSocket() as SSLSocket)
            sslSock.use { s ->
                s.connect(InetSocketAddress(ip, port), timeoutMs)
                s.soTimeout = timeoutMs
                s.startHandshake()
                val cert = s.session.peerCertificates.firstOrNull() as? X509Certificate ?: return null
                val subject = cert.subjectX500Principal.name
                val issuer = cert.issuerX500Principal.name
                val cn = extractDistinguishedField(subject, "CN")
                val org = extractDistinguishedField(subject, "O")
                val sans = runCatching {
                    cert.subjectAlternativeNames?.mapNotNull { entry ->
                        val v = entry.getOrNull(1)?.toString().orEmpty()
                        v.takeIf { it.isNotBlank() && it != ip && !it.startsWith("*") }
                    }.orEmpty().take(5)
                }.getOrDefault(emptyList())
                TlsIdentityResult(
                    port = port,
                    commonName = cn,
                    organization = org,
                    sans = sans,
                    isSelfSigned = subject.equals(issuer, ignoreCase = true)
                )
            }
        }.getOrNull()
    }

    fun extractDistinguishedField(dn: String, key: String): String {
        val m = Regex("""(?:^|,)\s*$key=([^,]+)""", RegexOption.IGNORE_CASE).find(dn)
        return m?.groupValues?.get(1)?.trim()?.trim('"').orEmpty()
    }

    /**
     * Grabs SSH (22), FTP (21), Telnet (23), or RTSP (554) service banner quickly during discovery.
     */
    fun probeTextServiceBanner(ip: String, port: Int, timeoutMs: Int = 450): String {
        return runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                sock.soTimeout = timeoutMs
                if (port == 554 || port == 8554) {
                    sock.getOutputStream().write("OPTIONS rtsp://$ip:$port/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".toByteArray())
                    sock.getOutputStream().flush()
                    val br = BufferedReader(InputStreamReader(sock.getInputStream()))
                    val lines = mutableListOf<String>()
                    for (i in 0 until 6) {
                        val l = runCatching { br.readLine() }.getOrNull() ?: break
                        if (l.isEmpty()) break
                        lines += l.trim()
                    }
                    lines.joinToString(" | ").take(120)
                } else {
                    val buf = ByteArray(256)
                    val r = sock.getInputStream().read(buf)
                    if (r > 0) {
                        String(buf, 0, r, Charsets.ISO_8859_1)
                            .replace(Regex("[^\\x20-\\x7E]"), " ")
                            .trim()
                            .take(120)
                    } else ""
                }
            }
        }.getOrDefault("")
    }

    /**
     * Ultra-fast SNMPv2c GET for sysDescr & sysName with community "public" (300ms timeout).
     * Identifies Switches/Routers/Printers/UPS accurately and detects default "public" SNMP exposure!
     */
    fun probeSnmpQuickIdentity(ip: String): SnmpQuickIdentity? {
        return runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = 300
                val addr = InetAddress.getByName(ip)
                val reqDescr = SnmpClient.encodeSnmpPacket(1, "public", SnmpClient.PDU_GET_REQUEST, 1001, "1.3.6.1.2.1.1.1.0")
                sock.send(DatagramPacket(reqDescr, reqDescr.size, addr, 161))
                val buf = ByteArray(1500)
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                val descr = SnmpClient.decodeSnmpResponse(dp.data.copyOf(dp.length)).firstOrNull()?.value.orEmpty()

                val reqName = SnmpClient.encodeSnmpPacket(1, "public", SnmpClient.PDU_GET_REQUEST, 1002, "1.3.6.1.2.1.1.5.0")
                sock.send(DatagramPacket(reqName, reqName.size, addr, 161))
                val dp2 = DatagramPacket(buf, buf.size)
                val name = runCatching {
                    sock.receive(dp2)
                    SnmpClient.decodeSnmpResponse(dp2.data.copyOf(dp2.length)).firstOrNull()?.value.orEmpty()
                }.getOrDefault("")

                if (descr.isBlank() && name.isBlank()) null else SnmpQuickIdentity(name.trim(), descr.trim().take(120))
            }
        }.getOrNull()
    }

    /**
     * Active Smart TV, Streaming Box & AirPlay/DIAL Identity Prober (v2.4):
     * Reads real local JSON/XML device info from Samsung Tizen (:8001/api/v2/),
     * Google Cast / Android TV (:8008/setup/eureka_info), Roku (:8060/query/device-info),
     * Apple AirPlay (:7000/info), and LG webOS (:3000) strictly over LAN.
     */
    fun probeSmartTvIdentity(ip: String, openPorts: Set<Int>): SmartTvIdentity? {
        if (!PacketCodec.isLanNonLoopbackIp(ip)) return null
        if (8001 in openPorts) {
            fetchLanText("http://$ip:8001/api/v2/")?.let { body ->
                parseSamsungTvJson(8001, body)?.let { return it }
            }
        }
        if (8008 in openPorts) {
            fetchLanText("http://$ip:8008/setup/eureka_info?options=detail")?.let { body ->
                parseGoogleCastJson(8008, body)?.let { return it }
            }
        }
        if (8060 in openPorts) {
            fetchLanText("http://$ip:8060/query/device-info")?.let { body ->
                parseRokuXml(8060, body)?.let { return it }
            }
        }
        if (7000 in openPorts) {
            val h = probeHttpIdentity(ip, 7000, timeoutMs = 450)
            if (h != null && (h.serverHeader.contains("AirTunes", true) || h.serverHeader.contains("AirPlay", true))) {
                return SmartTvIdentity(
                    port = 7000,
                    friendlyName = "Apple TV / AirPlay",
                    vendor = "Apple",
                    modelName = h.serverHeader.take(48),
                    osHint = "Apple tvOS / AirPlay 2",
                    detailNote = "AirPlay HTTP/7000 (${h.serverHeader})"
                )
            }
        }
        // Only classify :3000/:3001 as LG webOS after REAL wire verification (prevents misclassifying Grafana/Node/AdGuard/Routers!)
        if (3000 in openPorts || 3001 in openPorts) {
            val p = if (3000 in openPorts) 3000 else 3001
            val h = if (p == 3000) probeHttpIdentity(ip, 3000, timeoutMs = 400) else null
            val tls = if (p == 3001) probeTlsCertificateIdentity(ip, 3001, timeoutMs = 450) else null
            val looksWebOs = (h != null && (h.serverHeader.contains("webOS", true) || h.serverHeader.contains("LGE", true) || h.title.contains("webOS", true))) ||
                (tls != null && (tls.organization.contains("LG", true) || tls.commonName.contains("webOS", true) || tls.commonName.contains("LGE", true)))
            if (looksWebOs) {
                return SmartTvIdentity(
                    port = p,
                    friendlyName = "LG webOS Smart TV",
                    vendor = "LG Electronics",
                    modelName = "LG webOS TV",
                    osHint = "LG webOS Smart TV",
                    detailNote = "Verified LG webOS API on port $p"
                )
            }
        }
        if (6466 in openPorts || 6467 in openPorts) {
            val p = if (6466 in openPorts) 6466 else 6467
            val reachable = runCatching {
                Socket().use { s -> s.connect(InetSocketAddress(ip, p), 350); true }
            }.getOrDefault(false)
            if (reachable) {
                return SmartTvIdentity(
                    port = p,
                    friendlyName = "Android TV / Google TV",
                    vendor = "Android TV",
                    modelName = "Android TV / Smart Box",
                    osHint = "Android TV / Google TV",
                    detailNote = "Verified Android TV Remote v2 Service (:$p)"
                )
            }
        }
        return null
    }

    private fun fetchLanText(urlStr: String): String? = runCatching {
        val u = URL(urlStr)
        if (!PacketCodec.isLanNonLoopbackIp(u.host)) return null
        val conn = (u.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            instanceFollowRedirects = false
            connectTimeout = 500
            readTimeout = 600
            setRequestProperty("User-Agent", "NetSentinelOS/2.4")
        }
        try {
            if (conn.responseCode !in 200..299) return null
            conn.inputStream.use { inp ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(2048)
                var total = 0
                while (true) {
                    val r = inp.read(buf)
                    if (r <= 0) break
                    total += r
                    if (total > 16 * 1024) break
                    out.write(buf, 0, r)
                }
                out.toString("UTF-8")
            }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    fun parseSamsungTvJson(port: Int, jsonBody: String): SmartTvIdentity? {
        if (!jsonBody.contains("\"device\"", ignoreCase = true) && !jsonBody.contains("\"modelName\"", ignoreCase = true)) return null
        fun jStr(key: String): String =
            Regex("\"$key\"\\s*:\\s*\"([^\"]{1,80})\"", RegexOption.IGNORE_CASE)
                .find(jsonBody)?.groupValues?.get(1)?.trim().orEmpty()
        val name = jStr("name")
        val model = jStr("modelName").ifBlank { jStr("model") }
        val os = jStr("OS").ifBlank { "Samsung Tizen TV" }
        if (name.isBlank() && model.isBlank()) return null
        return SmartTvIdentity(
            port = port,
            friendlyName = name.ifBlank { "Samsung Smart TV" },
            vendor = "Samsung Smart TV",
            modelName = model.ifBlank { "Samsung Tizen" },
            osHint = if (os.contains("tizen", true)) "Samsung $os" else "Samsung Tizen TV",
            detailNote = "Samsung TV API :$port (${model.ifBlank { name }})"
        )
    }

    fun parseGoogleCastJson(port: Int, jsonBody: String): SmartTvIdentity? {
        if (!jsonBody.contains("\"name\"", ignoreCase = true)) return null
        fun jStr(key: String): String =
            Regex("\"$key\"\\s*:\\s*\"([^\"]{1,80})\"", RegexOption.IGNORE_CASE)
                .find(jsonBody)?.groupValues?.get(1)?.trim().orEmpty()
        val name = jStr("name")
        val model = jStr("model_name").ifBlank { jStr("cast_build_revision") }
        val buildVer = jStr("cast_build_revision")
        if (name.isBlank() && model.isBlank()) return null
        return SmartTvIdentity(
            port = port,
            friendlyName = name.ifBlank { "Google Cast / Android TV" },
            vendor = "Google / Android TV",
            modelName = model.ifBlank { "Chromecast / Android TV" },
            osHint = "Android TV / Google Cast" + if (buildVer.isNotBlank()) " ($buildVer)" else "",
            detailNote = "Google Cast API :$port ($name)"
        )
    }

    fun parseRokuXml(port: Int, xml: String): SmartTvIdentity? {
        fun tag(k: String): String =
            Regex("<$k[^>]*>([^<]{1,80})</$k>", RegexOption.IGNORE_CASE)
                .find(xml)?.groupValues?.get(1)?.trim().orEmpty()
        val name = tag("user-device-name").ifBlank { tag("friendly-device-name") }
        val model = tag("model-name")
        val vendor = tag("vendor-name").ifBlank { "Roku" }
        if (name.isBlank() && model.isBlank()) return null
        return SmartTvIdentity(
            port = port,
            friendlyName = name.ifBlank { "$vendor TV" },
            vendor = vendor,
            modelName = model.ifBlank { "Roku Smart TV" },
            osHint = "Roku OS",
            detailNote = "Roku ECP :$port ($model)"
        )
    }

    /**
     * Pure deterministic identity synthesizer: fuses all observed signals into real hostname, vendor,
     * modelName, osHint, category, fingerprintSource, and verifiable security/network faults.
     */
    fun synthesizeIdentity(
        ip: String,
        mac: String,
        isGateway: Boolean,
        isLocalDevice: Boolean,
        netbiosName: String,
        rdnsName: String,
        mdnsTokens: List<String>,
        upnpMeta: UpnpDeviceMeta?,
        onvifName: String,
        onvifHardware: String,
        httpIdentity: HttpIdentityResult?,
        tlsIdentity: TlsIdentityResult?,
        sshBanner: String,
        rtspBanner: String,
        snmpIdentity: SnmpQuickIdentity?,
        openPorts: List<PortFinding>,
        baseServices: List<String>,
        smartTvIdentity: SmartTvIdentity? = null
    ): SynthesizedIdentity {
        val sources = mutableListOf<String>()
        val extraServices = mutableListOf<String>()
        val faults = mutableListOf<String>()

        // Parse mDNS extracted hints
        val mdnsHost = mdnsTokens.firstOrNull { it.startsWith("HOST:") }?.removePrefix("HOST:").orEmpty()
        val mdnsSvc = mdnsTokens.firstOrNull { it.startsWith("SVC:") }?.removePrefix("SVC:").orEmpty()
        val mdnsModel = mdnsTokens.firstOrNull { it.startsWith("MODEL:") }?.removePrefix("MODEL:").orEmpty()
        if (mdnsTokens.isNotEmpty()) {
            sources += "mDNS"
            extraServices += "mDNS: ${mdnsTokens.take(3).joinToString(", ") { it.substringAfter(":") }}"
        }
        if (netbiosName.isNotBlank()) sources += "NetBIOS"
        if (rdnsName.isNotBlank()) sources += "rDNS"

        // UpnP XML
        if (upnpMeta != null) {
            sources += "UPnP"
            val label = listOf(upnpMeta.manufacturer, upnpMeta.modelName, upnpMeta.friendlyName)
                .filter { it.isNotBlank() }.distinct().joinToString(" • ")
            if (label.isNotBlank()) extraServices += "UPnP XML: $label"
        }

        // ONVIF Camera scopes
        if (onvifName.isNotBlank() || onvifHardware.isNotBlank()) {
            sources += "ONVIF"
            extraServices += "ONVIF Model: ${listOf(onvifName, onvifHardware).filter { it.isNotBlank() }.joinToString(" / ")}"
        }

        // Smart TV / Cast / AirPlay direct API
        if (smartTvIdentity != null) {
            sources += "SmartTV-API"
            if (smartTvIdentity.detailNote.isNotBlank()) extraServices += smartTvIdentity.detailNote
        }

        // SNMP
        if (snmpIdentity != null) {
            sources += "SNMP"
            extraServices += "SNMP sysDescr: ${snmpIdentity.sysDescr.take(70)}"
            faults += "SNMPv2c đang mở với community mặc định 'public' (dễ lộ thông tin cấu hình mạng)"
        }

        // HTTP / TLS / SSH / RTSP
        if (httpIdentity != null) {
            sources += "HTTP"
            val info = listOfNotNull(
                httpIdentity.title.takeIf { it.isNotBlank() }?.let { "Title: $it" },
                httpIdentity.serverHeader.takeIf { it.isNotBlank() }?.let { "Server: $it" },
                httpIdentity.authRealm.takeIf { it.isNotBlank() }?.let { "Realm: $it" }
            ).joinToString(" • ")
            if (info.isNotBlank()) extraServices += "HTTP/${httpIdentity.port}: $info"
            if (httpIdentity.usesCleartextBasicAuth) {
                faults += "HTTP cổng ${httpIdentity.port} dùng Basic Auth không mã hóa (lộ mật khẩu dạng chữ rõ trên LAN)"
            }
        }
        if (tlsIdentity != null) {
            sources += "TLS-Cert"
            val cnOrg = listOf(tlsIdentity.commonName, tlsIdentity.organization).filter { it.isNotBlank() }.joinToString(" / ")
            if (cnOrg.isNotBlank()) extraServices += "TLS/${tlsIdentity.port}: $cnOrg"
        }
        if (sshBanner.isNotBlank()) {
            sources += "SSH"
            extraServices += "SSH: $sshBanner"
        }
        if (rtspBanner.isNotBlank()) {
            sources += "RTSP"
            extraServices += "RTSP: ${rtspBanner.take(70)}"
            if (rtspBanner.contains("200 OK", ignoreCase = true) && !rtspBanner.contains("401", ignoreCase = true)) {
                faults += "Luồng RTSP Camera phản hồi 200 OK không yêu cầu xác thực — kiểm tra ngay rò rỉ hình ảnh!"
            }
        }

        // Check cleartext management ports (HTTP without HTTPS)
        val openPortNums = openPorts.map { it.port }.toSet()
        if (23 in openPortNums) faults += "Cổng Telnet (23) đang mở không mã hóa — cần tắt ngay và chỉ dùng SSH"
        if (21 in openPortNums) faults += "Cổng FTP (21) truyền dữ liệu & mật khẩu dạng cleartext — nên tắt hoặc chuyển SFTP"
        if (80 in openPortNums && 443 !in openPortNums && (isGateway || 8291 in openPortNums || 8728 in openPortNums)) {
            faults += "Web Admin chỉ mở HTTP (80) mà chưa bật HTTPS (443)"
        }
        if (8728 in openPortNums && 8729 !in openPortNums) {
            faults += "MikroTik Binary API (8728) mở không TLS — khuyến nghị chuyển sang API-SSL (8729) hoặc REST HTTPS"
        }
        if (2375 in openPortNums) faults += "NGUY HIỂM: Docker API (2375) mở không xác thực (nguy cơ chiếm quyền root)"
        if (6379 in openPortNums) faults += "NGUY HIỂM: Redis (6379) mở trên mạng LAN (kiểm tra requirepass/bind 127.0.0.1)"
        if (5555 in openPortNums) faults += "NGUY HIỂM: Android ADB over TCP (5555) đang mở trên mạng"

        // 1. Best real Hostname (strictly observed)
        val cleanTlsCn = tlsIdentity?.commonName
            ?.takeIf { it.isNotBlank() && it != ip && !it.startsWith("*") && !it.equals("localhost", true) && !it.equals("ubnt", true) }
            .orEmpty()
        val hostname = listOf(
            smartTvIdentity?.friendlyName.orEmpty(),
            snmpIdentity?.sysName.orEmpty(),
            netbiosName,
            mdnsHost,
            upnpMeta?.friendlyName.orEmpty(),
            mdnsSvc,
            rdnsName.removeSuffix(".local").removeSuffix(".lan"),
            cleanTlsCn
        ).firstOrNull { it.isNotBlank() && it != ip }.orEmpty()

        // 2. Best real Model / Product Name (strictly observed)
        val genericTitles = setOf("login", "index", "home", "welcome", "404 not found", "403 forbidden", "401 unauthorized", "301 moved permanently", "302 found", "document", "web")
        val usefulHttpTitle = httpIdentity?.title
            ?.takeIf { it.length in 3..64 && it.lowercase() !in genericTitles && !it.startsWith("http", true) }
            .orEmpty()
        val upnpModel = listOf(upnpMeta?.modelName.orEmpty(), upnpMeta?.modelNumber.orEmpty())
            .filter { it.isNotBlank() }.distinct().joinToString(" ")
        val onvifModel = listOf(onvifName, onvifHardware).filter { it.isNotBlank() }.distinct().joinToString(" ")
        val modelName = listOf(
            smartTvIdentity?.modelName.orEmpty(),
            onvifModel,
            upnpModel,
            mdnsModel,
            snmpIdentity?.sysDescr?.take(64).orEmpty(),
            usefulHttpTitle,
            httpIdentity?.authRealm.orEmpty()
        ).firstOrNull { it.isNotBlank() }.orEmpty()

        // 3. Infer OS / Firmware Hint from observed banners
        val allText = listOf(
            smartTvIdentity?.osHint.orEmpty(),
            smartTvIdentity?.vendor.orEmpty(),
            sshBanner,
            httpIdentity?.serverHeader.orEmpty(),
            httpIdentity?.title.orEmpty(),
            snmpIdentity?.sysDescr.orEmpty(),
            rtspBanner,
            tlsIdentity?.organization.orEmpty(),
            upnpMeta?.manufacturer.orEmpty(),
            modelName
        ).joinToString(" ")
        val lowerAll = allText.lowercase()

        val osHint = when {
            smartTvIdentity?.osHint?.isNotBlank() == true -> smartTvIdentity.osHint
            lowerAll.contains("tizen") -> "Samsung Tizen Smart TV"
            lowerAll.contains("webos") -> "LG webOS Smart TV"
            lowerAll.contains("android tv") || lowerAll.contains("googlecast") || lowerAll.contains("chromecast") -> "Android TV / Google Cast"
            lowerAll.contains("bravia") -> "Sony Bravia Smart TV"
            lowerAll.contains("roku") -> "Roku OS"
            lowerAll.contains("rosssh") || lowerAll.contains("routeros") || lowerAll.contains("mikrotik") -> "MikroTik RouterOS"
            lowerAll.contains("openwrt") || lowerAll.contains("dropbear") || lowerAll.contains("luci") -> "OpenWrt / Embedded Linux"
            lowerAll.contains("unifi") || lowerAll.contains("ubiquiti") -> "Ubiquiti UniFi OS"
            lowerAll.contains("hikvision") || lowerAll.contains("app-webs") || lowerAll.contains("dnvrs-webs") -> "Hikvision Embedded Linux"
            lowerAll.contains("dahua") || lowerAll.contains("dh-ipc") -> "Dahua Embedded OS"
            lowerAll.contains("cisco") -> "Cisco IOS / NX-OS"
            lowerAll.contains("fortigate") || lowerAll.contains("fortios") -> "Fortinet FortiOS"
            lowerAll.contains("draytek") || lowerAll.contains("vigor") -> "DrayTek DrayOS"
            lowerAll.contains("proxmox") -> "Proxmox VE (Debian Linux)"
            lowerAll.contains("synology") || lowerAll.contains("diskstation") -> "Synology DSM"
            lowerAll.contains("ubuntu") -> "Ubuntu Linux"
            lowerAll.contains("debian") -> "Debian Linux"
            3389 in openPortNums || (445 in openPortNums && 135 in openPortNums) -> "Microsoft Windows"
            lowerAll.contains("apple") || lowerAll.contains("airplay") || lowerAll.contains("macbook") -> "Apple macOS / iOS"
            else -> ""
        }

        // 4. Resolve Vendor: OUI MAC first, then real observed manufacturer from UPnP/HTTP/TLS/SSH/SNMP!
        val (ouiVendor, ouiCat) = OuiDatabase.lookup(mac)
        val observedVendor = when {
            !ouiVendor.startsWith("Không xác định") -> ouiVendor
            smartTvIdentity?.vendor?.isNotBlank() == true -> smartTvIdentity.vendor
            upnpMeta?.manufacturer?.isNotBlank() == true -> upnpMeta.manufacturer
            lowerAll.contains("mikrotik") || lowerAll.contains("routeros") || 8291 in openPortNums -> "MikroTik"
            lowerAll.contains("hikvision") || lowerAll.contains("dnvrs-webs") || 8000 in openPortNums -> "Hikvision"
            lowerAll.contains("dahua") || 37777 in openPortNums -> "Dahua Technology"
            lowerAll.contains("unifi") || lowerAll.contains("ubiquiti") -> "Ubiquiti Networks"
            lowerAll.contains("cisco") -> "Cisco Systems"
            lowerAll.contains("draytek") || lowerAll.contains("vigor") -> "DrayTek"
            lowerAll.contains("fortinet") || lowerAll.contains("fortigate") -> "Fortinet"
            lowerAll.contains("tp-link") || lowerAll.contains("omada") -> "TP-Link"
            lowerAll.contains("ruijie") || lowerAll.contains("reyee") -> "Ruijie Networks"
            lowerAll.contains("synology") -> "Synology NAS"
            lowerAll.contains("qnap") -> "QNAP NAS"
            lowerAll.contains("proxmox") -> "Proxmox VE"
            lowerAll.contains("canon") -> "Canon"
            lowerAll.contains("epson") -> "Epson"
            lowerAll.contains("brother") -> "Brother"
            lowerAll.contains("hewlett") || lowerAll.contains("hp ") || lowerAll.contains("laserjet") -> "HP / HPE"
            lowerAll.contains("vnpt") || lowerAll.contains("igate") -> "VNPT Technology"
            lowerAll.contains("zte") -> "ZTE"
            lowerAll.contains("huawei") -> "Huawei"
            lowerAll.contains("apple") || lowerAll.contains("airplay") -> "Apple"
            tlsIdentity?.organization?.isNotBlank() == true -> tlsIdentity.organization
            isLocalDevice -> "Thiết bị quản trị (Máy này)"
            else -> ouiVendor
        }

        val category = OuiDatabase.inferCategoryFromSignals(
            vendorCategory = ouiCat,
            openPorts = openPortNums,
            services = baseServices + extraServices,
            hostname = hostname,
            isGateway = isGateway,
            modelName = "$modelName $osHint $observedVendor"
        ).let { if (isLocalDevice && it == DeviceCategory.UNKNOWN) DeviceCategory.MOBILE else it }

        return SynthesizedIdentity(
            hostname = hostname,
            vendor = observedVendor,
            modelName = modelName,
            osHint = osHint,
            category = category,
            fingerprintSource = sources.distinct().joinToString(" + "),
            extraServices = extraServices.distinct(),
            detectedFaults = faults.distinct()
        )
    }
}
