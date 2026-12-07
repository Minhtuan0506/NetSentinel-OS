package com.lanwan.sentinel.engine.wan

import android.content.Context
import com.lanwan.sentinel.engine.dpi.DpiInspector
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.SecurityAlert
import com.lanwan.sentinel.model.WanTelemetry
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.random.Random

/**
 * Specialized IT Pro Network Utilities:
 * - RFC 1035 Raw DNS Dig client (A, AAAA, MX, NS, TXT, CNAME, PTR, SOA, SRV)
 * - Raw TCP 43 WHOIS client with automatic IANA referral following (SSRF-guarded)
 * - IPv4 CIDR / Subnet / VLSM Calculator
 * - Raw TCP / UDP Socket Payload Crafter & Inspector
 * - Enterprise Security Audit Report Exporter (Markdown/CSV)
 */
object DnsWhoisSubnetTools {

    data class DnsAnswerRecord(
        val name: String,
        val type: String,
        val ttl: Long,
        val value: String
    )

    data class DnsDigResult(
        val domain: String,
        val recordType: String,
        val server: String,
        val rttMs: Long,
        val rcode: String,
        val answers: List<DnsAnswerRecord>,
        val error: String? = null
    )

    data class SubnetCalculation(
        val inputCidr: String,
        val networkAddress: String,
        val broadcastAddress: String,
        val subnetMask: String,
        val wildcardMask: String,
        val firstHost: String,
        val lastHost: String,
        val totalAddresses: Long,
        val usableHosts: Long,
        val addressClass: String,
        val binaryMask: String,
        val splitHalves: List<String>
    )

    private val recordTypeMap = mapOf(
        "A" to 1,
        "NS" to 2,
        "CNAME" to 5,
        "SOA" to 6,
        "PTR" to 12,
        "MX" to 15,
        "TXT" to 16,
        "AAAA" to 28,
        "SRV" to 33
    )

    private val SAFE_WHOIS_HOST_REGEX = Regex("^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

    fun buildDnsQueryPacket(domain: String, qType: Int, txId: Int = Random.nextInt(1, 65535)): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // RD = 1 (Recursion Desired)
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        val labels = domain.trim().removeSuffix(".").split(".").filter { it.isNotEmpty() }
        require(labels.isNotEmpty()) { "Tên miền DNS không hợp lệ" }
        for (lbl in labels) {
            val bytes = lbl.toByteArray(Charsets.US_ASCII)
            require(bytes.size in 1..63) { "Nhãn tên miền DNS vượt quá 63 byte: '$lbl'" }
            out.write(bytes.size and 0xFF)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qType ushr 8) and 0xFF)
        out.write(qType and 0xFF)
        out.write(0x00); out.write(0x01) // QCLASS = IN
        return out.toByteArray()
    }

    suspend fun dnsDig(
        domain: String,
        recordType: String = "A",
        dnsServer: String = "1.1.1.1",
        timeoutMs: Int = 3000
    ): DnsDigResult = withContext(Dispatchers.IO) {
        val stripped = domain.trim()
            .replace(Regex("^https?://", RegexOption.IGNORE_CASE), "")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
            .let { hostPort ->
                if (hostPort.startsWith("[")) hostPort.substringAfter("[").substringBefore("]")
                else hostPort.substringBefore(":")
            }
            .trim()
        val upperType = recordType.trim().uppercase()
        val qType = recordTypeMap[upperType] ?: 1
        val safeTimeout = timeoutMs.coerceIn(100, 15_000)

        try {
            val txId = Random.nextInt(1, 65535)
            val query = buildDnsQueryPacket(stripped, qType, txId)
            val serverAddr = InetAddress.getByName(dnsServer.trim())
            val t0 = System.nanoTime()

            val respBytes = DatagramSocket().use { sock ->
                sock.send(DatagramPacket(query, query.size, serverAddr, 53))
                val buf = ByteArray(4096)
                val deadlineNs = System.nanoTime() + safeTimeout.toLong() * 1_000_000L
                while (System.nanoTime() < deadlineNs) {
                    val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt().coerceAtLeast(1)
                    sock.soTimeout = remainingMs
                    val dp = DatagramPacket(buf, buf.size)
                    sock.receive(dp)
                    if (dp.address != serverAddr || dp.length < 12) continue
                    val respTxId = PacketCodec.readU16(buf, 0)
                    if (respTxId != txId) continue
                    return@use buf.copyOf(dp.length)
                }
                throw SocketTimeoutException("Hết thời gian chờ phản hồi DNS từ $dnsServer")
            }
            val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            parseDnsDigResponse(stripped, upperType, dnsServer, rtt, respBytes)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            DnsDigResult(stripped, upperType, dnsServer, -1, "TIMEOUT/ERR", emptyList(), e.message ?: "Lỗi truy vấn DNS")
        }
    }

    fun parseDnsDigResponse(
        domain: String,
        recordType: String,
        server: String,
        rttMs: Long,
        data: ByteArray
    ): DnsDigResult {
        if (data.size < 12) return DnsDigResult(domain, recordType, server, rttMs, "MALFORMED", emptyList(), "Gói DNS quá ngắn")
        val flags = PacketCodec.readU16(data, 2)
        val rcodeInt = flags and 0x0F
        val rcode = when (rcodeInt) {
            0 -> "NOERROR"
            1 -> "FORMERR"
            2 -> "SERVFAIL"
            3 -> "NXDOMAIN"
            5 -> "REFUSED"
            else -> "RCODE($rcodeInt)"
        }
        val qdCount = PacketCodec.readU16(data, 4)
        val anCount = PacketCodec.readU16(data, 6)

        var pos = 12
        for (i in 0 until qdCount.coerceAtMost(32)) {
            if (pos >= data.size) return DnsDigResult(domain, recordType, server, rttMs, rcode, emptyList())
            val n = DpiInspector.readDnsName(data, pos) ?: return DnsDigResult(domain, recordType, server, rttMs, rcode, emptyList())
            pos = n.second + 4
            if (pos > data.size) return DnsDigResult(domain, recordType, server, rttMs, rcode, emptyList())
        }

        val answers = mutableListOf<DnsAnswerRecord>()
        for (i in 0 until anCount.coerceAtMost(128)) {
            if (pos >= data.size) break
            val namePair = DpiInspector.readDnsName(data, pos) ?: break
            pos = namePair.second
            if (pos + 10 > data.size) break
            val rType = PacketCodec.readU16(data, pos)
            val ttl = PacketCodec.readU32(data, pos + 4)
            val rdLen = PacketCodec.readU16(data, pos + 8)
            pos += 10
            if (pos + rdLen > data.size) break

            val value = when (rType) {
                1 -> if (rdLen == 4) PacketCodec.formatIpv4(data.copyOfRange(pos, pos + 4)) else ""
                28 -> if (rdLen == 16) InetAddress.getByAddress(data.copyOfRange(pos, pos + 16)).hostAddress.orEmpty() else ""
                2, 5, 12 -> DpiInspector.readDnsName(data, pos)?.first.orEmpty()
                6 -> {
                    val mname = DpiInspector.readDnsName(data, pos)
                    val rname = mname?.let { DpiInspector.readDnsName(data, it.second) }
                    if (mname != null && rname != null && rname.second + 20 <= pos + rdLen) {
                        val p = rname.second
                        val serial = PacketCodec.readU32(data, p)
                        val refresh = PacketCodec.readU32(data, p + 4)
                        val retry = PacketCodec.readU32(data, p + 8)
                        val expire = PacketCodec.readU32(data, p + 12)
                        val minTtl = PacketCodec.readU32(data, p + 16)
                        "${mname.first} ${rname.first} (serial=$serial refresh=$refresh retry=$retry expire=$expire min=$minTtl)"
                    } else {
                        "${mname?.first.orEmpty()} ${rname?.first.orEmpty()}".trim()
                    }
                }
                15 -> if (rdLen >= 2) {
                    val pref = PacketCodec.readU16(data, pos)
                    val exch = DpiInspector.readDnsName(data, pos + 2)?.first.orEmpty()
                    "$pref $exch"
                } else ""
                16 -> {
                    // RFC 7208 §3.3: concatenate multiple character-strings in a TXT RR with ZERO separator!
                    val sb = StringBuilder()
                    var p = pos
                    val end = pos + rdLen
                    while (p < end) {
                        val l = data[p++].toInt() and 0xFF
                        if (p + l > end) break
                        sb.append(String(data, p, l, Charsets.UTF_8))
                        p += l
                    }
                    sb.toString()
                }
                33 -> if (rdLen >= 6) {
                    val prio = PacketCodec.readU16(data, pos)
                    val weight = PacketCodec.readU16(data, pos + 2)
                    val port = PacketCodec.readU16(data, pos + 4)
                    val target = DpiInspector.readDnsName(data, pos + 6)?.first.orEmpty()
                    "$prio $weight $port $target"
                } else ""
                else -> data.copyOfRange(pos, pos + rdLen).joinToString(" ") { "%02X".format(it) }.take(80)
            }
            answers += DnsAnswerRecord(namePair.first, DpiInspector.dnsTypeName(rType), ttl, value)
            pos += rdLen
        }

        return DnsDigResult(domain, recordType, server, rttMs, rcode, answers)
    }

    fun isSafeWhoisReferHost(host: String): Boolean {
        val clean = host.trim().trim('[', ']').removeSuffix(".").lowercase(Locale.ROOT)
        if (clean.isEmpty() || clean.length > 253) return false
        if (clean == "localhost" || clean.endsWith(".localhost") || clean.endsWith(".local") ||
            clean.endsWith(".lan") || clean.endsWith(".internal") || clean.endsWith(".home.arpa")
        ) return false
        // Reject raw IPv6 literals targeting loopback/link-local/ULA/multicast/unspecified
        if (clean.contains(':')) {
            if (clean == "::" || clean == "::1" || clean.startsWith("fe80:") ||
                clean.startsWith("fc") || clean.startsWith("fd") || clean.startsWith("ff")
            ) return false
            return false // WHOIS referrals should be public hostnames, not raw IPv6 literals
        }
        val ipv4 = PacketCodec.parseIpv4Bytes(clean)
        if (ipv4 != null) {
            val a = ipv4[0].toInt() and 0xFF
            val b = ipv4[1].toInt() and 0xFF
            if (PacketCodec.isPrivateOrLanIp(clean) || (a == 100 && b in 64..127)) return false
            return true
        }
        return SAFE_WHOIS_HOST_REGEX.matches(clean) && clean.contains('.')
    }

    private fun isPublicRoutableAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return false
        if (addr is Inet4Address) {
            val host = addr.hostAddress.orEmpty()
            val b = PacketCodec.parseIpv4Bytes(host) ?: return false
            val first = b[0].toInt() and 0xFF
            val second = b[1].toInt() and 0xFF
            if (PacketCodec.isPrivateOrLanIp(host) || (first == 100 && second in 64..127)) return false
        } else if (addr is Inet6Address) {
            val firstByte = addr.address.firstOrNull()?.toInt()?.and(0xFF) ?: return false
            if ((firstByte and 0xFE) == 0xFC) return false // ULA fc00::/7
        }
        return true
    }

    fun normalizeWhoisQuery(query: String): String {
        val stripped = query.trim()
            .replace(Regex("^https?://", RegexOption.IGNORE_CASE), "")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
            .trim()
        if (stripped.startsWith("[")) {
            val closeIdx = stripped.indexOf(']')
            if (closeIdx > 1) return stripped.substring(1, closeIdx).trim()
        }
        // Preserve bare IPv6 literals (2+ colons, e.g. 2001:4860:4860::8888); strip :port only on single-colon host:port
        if (stripped.count { it == ':' } >= 2) return stripped
        return stripped.substringBefore(":").trim()
    }

    suspend fun whoisLookup(query: String): Result<String> = withContext(Dispatchers.IO) {
        try {
            val clean = normalizeWhoisQuery(query)
            val ianaText = queryWhoisServer("whois.iana.org", clean)
            val refer = Regex("(?i)^refer:\\s*(\\S+)", RegexOption.MULTILINE).find(ianaText)?.groupValues?.get(1)?.trim()
            if (!refer.isNullOrBlank() && isSafeWhoisReferHost(refer)) {
                val authText = queryWhoisServer(refer, clean)
                Result.success("=== WHOIS ($refer) ===\n$authText")
            } else {
                Result.success("=== WHOIS (whois.iana.org) ===\n$ianaText")
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private const val MAX_WHOIS_BYTES = 128 * 1024

    private fun queryWhoisServer(server: String, query: String): String {
        val safeQuery = query.replace(Regex("[\\r\\n]+"), "").trim()
        require(safeQuery.isNotEmpty() && safeQuery.length <= 253) { "Truy vấn WHOIS không hợp lệ" }
        require(isSafeWhoisReferHost(server)) { "Máy chủ WHOIS không hợp lệ hoặc thuộc mạng nội bộ: $server" }
        val resolved = InetAddress.getAllByName(server)
        require(resolved.isNotEmpty() && resolved.all { isPublicRoutableAddress(it) }) {
            "Máy chủ WHOIS phân giải ra địa chỉ nội bộ/loopback bị chặn: $server"
        }
        Socket().use { s ->
            s.connect(InetSocketAddress(resolved.first(), 43), 5000)
            s.soTimeout = 6000
            s.getOutputStream().write("$safeQuery\r\n".toByteArray(Charsets.US_ASCII))
            s.getOutputStream().flush()
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            val inp = s.getInputStream()
            var total = 0
            while (true) {
                val r = inp.read(buf)
                if (r <= 0) break
                val take = minOf(r, MAX_WHOIS_BYTES - total)
                if (take > 0) {
                    baos.write(buf, 0, take)
                    total += take
                }
                if (total >= MAX_WHOIS_BYTES) break
            }
            return baos.toString("UTF-8")
        }
    }

    fun calculateSubnet(cidrInput: String): Result<SubnetCalculation> = runCatching {
        val clean = cidrInput.trim()
        val parts = clean.split("/")
        val ipStr = parts[0].trim()
        val prefix = if (parts.size >= 2) parts[1].trim().toInt() else 24
        require(prefix in 0..32) { "Prefix CIDR phải nằm trong 0..32" }

        val bytes = PacketCodec.parseIpv4Bytes(ipStr) ?: throw IllegalArgumentException("Địa chỉ IPv4 không hợp lệ: $ipStr")
        val ipLong = ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)

        val maskLong = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val wildcardLong = maskLong.inv() and 0xFFFFFFFFL
        val networkLong = ipLong and maskLong
        val broadcastLong = networkLong or wildcardLong
        val total = 1L shl (32 - prefix)
        val usable = when (prefix) {
            32 -> 1L
            31 -> 2L
            else -> (total - 2L).coerceAtLeast(0L)
        }
        val firstHost = if (prefix >= 31) networkLong else networkLong + 1L
        val lastHost = if (prefix >= 31) broadcastLong else broadcastLong - 1L

        val firstOctet = bytes[0].toInt() and 0xFF
        val secondOctet = bytes[1].toInt() and 0xFF
        val ipClass = when {
            firstOctet == 127 -> "Loopback (127.0.0.0/8)"
            firstOctet == 0 -> "Reserved (0.0.0.0/8)"
            firstOctet == 100 && secondOctet in 64..127 -> "CGNAT (RFC 6598 100.64.0.0/10)"
            PacketCodec.isLanNonLoopbackIp(ipStr) -> "Private LAN (RFC 1918 / Link-Local)"
            firstOctet in 1..126 -> "Public Class A"
            firstOctet in 128..191 -> "Public Class B"
            firstOctet in 192..223 -> "Public Class C"
            firstOctet in 224..239 -> "Multicast Class D"
            else -> "Reserved Class E"
        }

        val binaryMask = listOf(24, 16, 8, 0).joinToString(".") { shift ->
            ((maskLong ushr shift) and 0xFF).toString(2).padStart(8, '0')
        }

        val splits = if (prefix < 31) {
            val nextPrefix = prefix + 1
            val halfSize = total / 2L
            val halfUsable = if (nextPrefix == 31) 2L else (halfSize - 2L).coerceAtLeast(0L)
            listOf(
                "${longToIpv4(networkLong)}/$nextPrefix ($halfUsable hosts)",
                "${longToIpv4(networkLong + halfSize)}/$nextPrefix ($halfUsable hosts)"
            )
        } else emptyList()

        SubnetCalculation(
            inputCidr = "${longToIpv4(networkLong)}/$prefix",
            networkAddress = longToIpv4(networkLong),
            broadcastAddress = longToIpv4(broadcastLong),
            subnetMask = longToIpv4(maskLong),
            wildcardMask = longToIpv4(wildcardLong),
            firstHost = longToIpv4(firstHost),
            lastHost = longToIpv4(lastHost),
            totalAddresses = total,
            usableHosts = usable,
            addressClass = ipClass,
            binaryMask = binaryMask,
            splitHalves = splits
        )
    }

    suspend fun sendRawSocketPayload(
        host: String,
        port: Int,
        isUdp: Boolean,
        payloadText: String,
        isHex: Boolean
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            val bytes = if (isHex) {
                val hex = payloadText.replace(Regex("[^0-9A-Fa-f]"), "")
                require(hex.length % 2 == 0) { "Chuỗi HEX phải có độ dài chẵn" }
                ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            } else {
                payloadText.replace("\\r", "\r").replace("\\n", "\n").toByteArray(Charsets.UTF_8)
            }

            val t0 = System.nanoTime()
            val outText = if (isUdp) {
                DatagramSocket().use { sock ->
                    sock.soTimeout = 3000
                    sock.send(DatagramPacket(bytes, bytes.size, InetAddress.getByName(host), port))
                    val buf = ByteArray(4096)
                    val dp = DatagramPacket(buf, buf.size)
                    val resp = runCatching {
                        sock.receive(dp)
                        buf.copyOf(dp.length)
                    }.getOrNull()
                    val rtt = (System.nanoTime() - t0) / 1_000_000L
                    if (resp != null) {
                        "UDP gửi ${bytes.size}B -> Nhận ${resp.size}B (${rtt}ms)\n\nASCII:\n${String(resp, Charsets.ISO_8859_1)}\n\nHEX:\n${PacketCodec.formatHexDump(resp, maxBytes = 128)}"
                    } else {
                        "UDP đã gửi ${bytes.size}B tới $host:$port (${rtt}ms) — Không có phản hồi trong 3s."
                    }
                }
            } else {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(host, port), 4000)
                    sock.soTimeout = 3000
                    if (bytes.isNotEmpty()) {
                        sock.getOutputStream().write(bytes)
                        sock.getOutputStream().flush()
                    }
                    val buf = ByteArray(4096)
                    val read = runCatching { sock.getInputStream().read(buf) }.getOrDefault(-1)
                    val rtt = (System.nanoTime() - t0) / 1_000_000L
                    if (read > 0) {
                        val resp = buf.copyOf(read)
                        "TCP kết nối thành công (${rtt}ms) • Nhận ${resp.size}B\n\nASCII:\n${String(resp, Charsets.ISO_8859_1)}\n\nHEX:\n${PacketCodec.formatHexDump(resp, maxBytes = 128)}"
                    } else {
                        "TCP kết nối thành công tới $host:$port (${rtt}ms) • Đã gửi ${bytes.size}B (server đóng/không trả banner)."
                    }
                }
            }
            Result.success(outText)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun escapeMarkdownCell(value: String): String =
        value.replace("\r\n", " ")
            .replace("\r", " ")
            .replace("\n", " ")
            .replace("|", "\\|")
            .trim()

    fun buildSecurityAuditMarkdown(
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>
    ): String = buildString {
        appendLine("# BÁO CÁO KIỂM TOÁN MẠNG LAN / WAN — NetSentinel OS")
        appendLine("Thời gian xuất: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}")
        appendLine()
        appendLine("## 1. Thông số LAN & WAN")
        appendLine("- Giao diện: ${localNet.transportType} (${localNet.interfaceName}) • Subnet: ${localNet.subnetCidr}")
        appendLine("- IP nội bộ: ${localNet.localIp} • Gateway: ${localNet.gatewayIp} (MAC: ${localNet.gatewayMac.ifBlank { "N/A" }})")
        appendLine("- DNS Servers: ${localNet.dnsServers.joinToString()}")
        appendLine("- Public WAN IP: ${wan.publicIp} • ISP: ${wan.isp} (${wan.asn}) • ${wan.city}, ${wan.country}")
        appendLine("- Toàn vẹn DNS: ${wan.dnsIntegrityNote}")
        appendLine()
        appendLine("## 2. Kiểm kê Thiết bị (${devices.size} thiết bị, ${devices.count { !it.isTrusted }} chưa tin cậy)")
        appendLine("| IP | MAC | Tên / Hãng | Loại | Trạng thái | Rủi ro | Cổng mở |")
        appendLine("|---|---|---|---|---|---|---|")
        for (d in devices) {
            val ports = d.openPorts.joinToString(",") { "${it.port}/${it.service}" }.ifBlank { "—" }
            val trust = if (d.isTrusted) "Tin cậy" else "LẠ!"
            val statusCell = "${if (d.isOnline) "Online" else "Offline"} ($trust)"
            appendLine(
                "| ${escapeMarkdownCell(d.ip)} | ${escapeMarkdownCell(d.mac.ifBlank { "—" })} | ${escapeMarkdownCell(d.displayName)} | " +
                    "${escapeMarkdownCell(d.category.labelVi)} | ${escapeMarkdownCell(statusCell)} | " +
                    "${escapeMarkdownCell(d.riskLevel.labelVi)} | ${escapeMarkdownCell(ports)} |"
            )
        }
        appendLine()
        appendLine("## 3. Cảnh báo An ninh & Xâm nhập (${alerts.size})")
        for (a in alerts.take(80)) {
            val ts = SimpleDateFormat("HH:mm:ss dd/MM", Locale.US).format(Date(a.timestampMs))
            appendLine("- [$ts] **[${a.severity.labelVi}] [${a.category.labelVi}]** ${a.title} — ${a.detail}")
        }
    }

    fun exportSecurityAuditReport(
        context: Context,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>
    ): File {
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val dir = File(context.filesDir, "exports").apply { mkdirs() }
        val file = File(dir, "NetSentinel_Audit_$stamp.md")
        file.writeText(buildSecurityAuditMarkdown(localNet, wan, devices, alerts))
        return file
    }

    private fun longToIpv4(v: Long): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"
}
