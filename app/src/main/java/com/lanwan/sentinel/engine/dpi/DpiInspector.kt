package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.model.PacketProtocol
import com.lanwan.sentinel.model.RiskLevel
import java.util.Locale
import kotlin.math.ln

/**
 * Pure-Kotlin Layer-7 Deep Packet Inspection (DPI) & Threat Heuristic Engine.
 * Extracts TLS SNI / ALPN, HTTP Host / Method / Credential leaks, RFC 1035 DNS Queries + Tunneling Entropy,
 * and flags C2/backdoor ports and cleartext data exfiltration.
 */
object DpiInspector {

    data class TlsInspection(
        val sni: String,
        val tlsVersion: String,
        val cipherCount: Int,
        val alpn: String = ""
    )

    data class HttpInspection(
        val method: String,
        val uri: String,
        val host: String,
        val userAgent: String = "",
        val hasCleartextAuth: Boolean = false
    )

    data class DnsInspection(
        val transactionId: Int,
        val isResponse: Boolean,
        val qName: String,
        val qType: Int,
        val qTypeName: String,
        val answerIps: List<String>,
        val subdomainEntropy: Double,
        val suspectedTunneling: Boolean
    )

    const val REDACTED_HEX_PREVIEW = "[REDACTED - chứa thông tin nhạy cảm]"
    const val MAX_TCP_DPI_BUFFER_BYTES = 8192

    data class DpiVerdict(
        val protocol: PacketProtocol,
        val hostOrSni: String = "",
        val summary: String = "",
        val risk: RiskLevel = RiskLevel.SAFE,
        val threatReason: String = "",
        val containsSensitiveData: Boolean = false,
        val hexPreview: String = ""
    )

    private val highRiskPorts = mapOf(
        23 to "Telnet không mã hóa (nguy cơ lộ mật khẩu quản trị)",
        4444 to "Cổng mặc định Metasploit / Reverse Shell",
        1337 to "Cổng C2 / Backdoor thường gặp",
        31337 to "Cổng Backdoor (31337)",
        6667 to "Cổng IRC Botnet C2",
        9050 to "Cổng Tor SOCKS Proxy trái phép",
        9051 to "Cổng Tor Control",
        5555 to "ADB Over Network mở trái phép"
    )

    private val mediumRiskWanPorts = mapOf(
        445 to "SMB ra WAN (nguy cơ mã độc/rò rỉ file nội bộ)",
        3389 to "RDP kết nối ra WAN",
        21 to "FTP truyền dữ liệu không mã hóa",
        3306 to "MySQL kết nối trực tiếp",
        5432 to "PostgreSQL kết nối trực tiếp",
        6379 to "Redis không mã hóa"
    )

    fun inspect(
        ipProto: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
        payload: ByteArray,
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size
    ): DpiVerdict {
        val slice = if (payloadOffset >= 0 && payloadLength > 0 && payloadOffset <= payload.size - payloadLength) {
            if (payloadOffset == 0 && payloadLength == payload.size) payload
            else payload.copyOfRange(payloadOffset, payloadOffset + payloadLength)
        } else {
            ByteArray(0)
        }

        // 1. DNS inspection (UDP/TCP port 53)
        if (dstPort == 53 || srcPort == 53) {
            val dnsPayload = if (ipProto == PacketCodec.PROTO_TCP && slice.size > 2) {
                slice.copyOfRange(2, slice.size)
            } else slice
            val dns = parseDnsPacket(dnsPayload)
            if (dns != null && dns.qName.isNotBlank()) {
                val risk = if (dns.suspectedTunneling) RiskLevel.HIGH else RiskLevel.SAFE
                val reason = if (dns.suspectedTunneling) {
                    "Nghi DNS Tunneling / tuồn dữ liệu (Entropy=${String.format(Locale.US, "%.2f", dns.subdomainEntropy)}, label dài)"
                } else ""
                val summary = if (dns.isResponse) {
                    "DNS Ans ${dns.qTypeName} ${dns.qName} -> ${dns.answerIps.joinToString().ifBlank { "OK" }}"
                } else {
                    "DNS Query ${dns.qTypeName} ${dns.qName}"
                }
                return DpiVerdict(
                    protocol = PacketProtocol.DNS,
                    hostOrSni = dns.qName,
                    summary = summary,
                    risk = risk,
                    threatReason = reason,
                    hexPreview = PacketCodec.formatHexDump(slice, 0, slice.size, 96)
                )
            }
        }

        // 2. TLS ClientHello SNI inspection
        if (ipProto == PacketCodec.PROTO_TCP && slice.size >= 43 && slice[0] == 0x16.toByte()) {
            val tls = extractTlsSni(slice)
            if (tls != null) {
                val portRisk = evaluatePortRisk(dstIp, dstPort)
                return DpiVerdict(
                    protocol = PacketProtocol.TLS,
                    hostOrSni = tls.sni,
                    summary = "TLS ${tls.tlsVersion} ClientHello SNI=${tls.sni}" +
                        if (tls.alpn.isNotBlank()) " [${tls.alpn}]" else "",
                    risk = portRisk.first,
                    threatReason = portRisk.second,
                    hexPreview = PacketCodec.formatHexDump(slice, 0, slice.size, 96)
                )
            }
        }

        // 3. HTTP cleartext inspection & credential / DLP secret leak detection
        if (ipProto == PacketCodec.PROTO_TCP && slice.size >= 12) {
            val http = extractHttpInfo(slice)
            if (http != null) {
                val dlpHit = if (!http.hasCleartextAuth) detectCleartextSensitivePattern(slice) else null
                val sensitive = http.hasCleartextAuth || dlpHit != null
                val risk = if (sensitive) RiskLevel.HIGH else RiskLevel.LOW
                val reason = when {
                    http.hasCleartextAuth -> "Phát hiện thông tin xác thực/mật khẩu truyền qua HTTP không mã hóa!"
                    dlpHit != null -> dlpHit
                    else -> ""
                }
                val safeUri = if (sensitive) redactSensitiveQueryParams(http.uri) else http.uri
                return DpiVerdict(
                    protocol = PacketProtocol.HTTP,
                    hostOrSni = http.host,
                    summary = "HTTP ${http.method} ${http.host}$safeUri",
                    risk = risk,
                    threatReason = reason,
                    containsSensitiveData = sensitive,
                    hexPreview = if (sensitive) REDACTED_HEX_PREVIEW else PacketCodec.formatHexDump(slice, 0, slice.size, 96)
                )
            }
        }

        // 4. Generic TCP / UDP / ICMP + Cleartext secret scan + Port threat classification
        val proto = when (ipProto) {
            PacketCodec.PROTO_TCP -> if (dstPort == 443 || srcPort == 443) PacketProtocol.TLS else PacketProtocol.TCP
            PacketCodec.PROTO_UDP -> PacketProtocol.UDP
            PacketCodec.PROTO_ICMP -> PacketProtocol.ICMP
            else -> PacketProtocol.OTHER
        }

        val (portRisk, portReason) = evaluatePortRisk(dstIp, dstPort)
        var finalRisk = portRisk
        var finalReason = portReason
        var summary = "${proto.name} $srcIp:$srcPort -> $dstIp:$dstPort (${slice.size}B)"
        var sensitive = false

        if (slice.isNotEmpty()) {
            val cleartextHit = detectCleartextSensitivePattern(slice)
            if (cleartextHit != null) {
                sensitive = true
                finalRisk = RiskLevel.HIGH
                finalReason = cleartextHit
                summary = "DLP Alert: $cleartextHit"
            }
        }

        return DpiVerdict(
            protocol = proto,
            hostOrSni = "",
            summary = summary,
            risk = finalRisk,
            threatReason = finalReason,
            containsSensitiveData = sensitive,
            hexPreview = if (sensitive) REDACTED_HEX_PREVIEW else PacketCodec.formatHexDump(slice, 0, slice.size, 96)
        )
    }

    private fun evaluatePortRisk(dstIp: String, dstPort: Int): Pair<RiskLevel, String> {
        highRiskPorts[dstPort]?.let { return RiskLevel.CRITICAL to it }
        if (!PacketCodec.isPrivateOrLanIp(dstIp)) {
            mediumRiskWanPorts[dstPort]?.let { return RiskLevel.MEDIUM to it }
        }
        return RiskLevel.SAFE to ""
    }

    /**
     * Determines whether buffered initial outbound TCP bytes are complete enough for L7 DPI inspection
     * (handles TLS 1.3 post-quantum ClientHellos and split HTTP headers spanning multiple TCP segments).
     */
    fun isTcpInitialPayloadComplete(buf: ByteArray, length: Int = buf.size): Boolean {
        val len = minOf(length, buf.size)
        if (len <= 0) return false
        if (len >= MAX_TCP_DPI_BUFFER_BYTES) return true

        // TLS Handshake record (0x16 0x03 ...): wait until full record (5 + recordLen) arrives
        if (buf[0] == 0x16.toByte()) {
            if (len < 5) return false
            if (buf[1] != 0x03.toByte()) return true
            val recordLen = PacketCodec.readU16(buf, 3)
            val needed = 5 + recordLen
            return len >= minOf(needed, MAX_TCP_DPI_BUFFER_BYTES)
        }

        // HTTP request prefix: wait until end of headers ("\r\n\r\n" or "\n\n")
        val prefixLen = minOf(len, 8)
        val prefix = String(buf, 0, prefixLen, Charsets.ISO_8859_1)
        val looksLikeHttp = HTTP_METHODS.any { m ->
            if (prefix.length <= m.length) m.startsWith(prefix)
            else prefix.startsWith("$m ")
        }
        if (looksLikeHttp) {
            for (i in 0 until len - 1) {
                if (buf[i] == '\n'.code.toByte() && buf[i + 1] == '\n'.code.toByte()) return true
                if (i + 3 < len &&
                    buf[i] == '\r'.code.toByte() &&
                    buf[i + 1] == '\n'.code.toByte() &&
                    buf[i + 2] == '\r'.code.toByte() &&
                    buf[i + 3] == '\n'.code.toByte()
                ) {
                    return true
                }
            }
            return false
        }
        return true
    }

    fun stripHostPort(rawHost: String): String {
        val trimmed = rawHost.trim()
        if (trimmed.isEmpty()) return ""
        if (trimmed.startsWith("[")) {
            val closeIdx = trimmed.indexOf(']')
            return if (closeIdx > 0) trimmed.substring(0, closeIdx + 1) else trimmed
        }
        val firstColon = trimmed.indexOf(':')
        val lastColon = trimmed.lastIndexOf(':')
        if (firstColon > 0 && firstColon == lastColon) {
            val portPart = trimmed.substring(firstColon + 1)
            if (portPart.isEmpty() || portPart.all { it in '0'..'9' }) {
                return trimmed.substring(0, firstColon).trim()
            }
        }
        return trimmed
    }

    fun extractTlsSni(data: ByteArray): TlsInspection? {
        if (data.size < 43) return null
        // TLS Record Header: 0x16 (Handshake), Major 0x03, Minor 0x00..0x04
        if (data[0] != 0x16.toByte() || data[1] != 0x03.toByte()) return null
        val recordLen = PacketCodec.readU16(data, 3)
        val recordEnd = minOf(data.size, 5 + recordLen)
        if (recordEnd < 43) return null

        // Handshake Type 0x01 = ClientHello; 24-bit Handshake length at bytes 6..8
        if (data[5] != 0x01.toByte()) return null
        val handshakeLen = ((data[6].toInt() and 0xFF) shl 16) or
            ((data[7].toInt() and 0xFF) shl 8) or
            (data[8].toInt() and 0xFF)
        if (handshakeLen < 34) return null
        val handshakeEnd = minOf(recordEnd, 9 + handshakeLen)
        if (handshakeEnd < 43) return null

        val clientMajor = data[9].toInt() and 0xFF
        val clientMinor = data[10].toInt() and 0xFF
        val tlsVer = when {
            clientMajor == 3 && clientMinor == 3 -> "1.2/1.3"
            clientMajor == 3 && clientMinor == 2 -> "1.1"
            clientMajor == 3 && clientMinor == 1 -> "1.0"
            else -> "$clientMajor.$clientMinor"
        }

        var pos = 5 + 4 + 2 + 32 // Handshake hdr(4) + version(2) + random(32)
        if (pos >= handshakeEnd) return null

        // Session ID
        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > handshakeEnd) return null

        // Cipher Suites
        val cipherLen = PacketCodec.readU16(data, pos)
        val cipherCount = cipherLen / 2
        pos += 2 + cipherLen
        if (pos + 1 > handshakeEnd) return null

        // Compression Methods
        val compLen = data[pos].toInt() and 0xFF
        pos += 1 + compLen
        if (pos + 2 > handshakeEnd) return null

        // Extensions bounded strictly to minOf(recordEnd, 9 + handshakeLen)
        val extTotalLen = PacketCodec.readU16(data, pos)
        pos += 2
        val extEnd = minOf(handshakeEnd, pos + extTotalLen)

        var sni = ""
        var alpn = ""

        while (pos + 4 <= extEnd) {
            val extType = PacketCodec.readU16(data, pos)
            val extLen = PacketCodec.readU16(data, pos + 2)
            pos += 4
            if (pos + extLen > extEnd) break

            if (extType == 0x0000 && extLen >= 5) { // server_name
                val listLen = PacketCodec.readU16(data, pos)
                var p = pos + 2
                val listEnd = minOf(pos + 2 + listLen, pos + extLen)
                while (p + 3 <= listEnd) {
                    val nameType = data[p].toInt() and 0xFF
                    val nameLen = PacketCodec.readU16(data, p + 1)
                    p += 3
                    if (nameType == 0 && p + nameLen <= listEnd) {
                        sni = String(data, p, nameLen, Charsets.US_ASCII)
                        break
                    }
                    p += nameLen
                }
            } else if (extType == 0x0010 && extLen >= 3) { // ALPN
                val alpnListLen = PacketCodec.readU16(data, pos)
                var p = pos + 2
                val listEnd = minOf(pos + 2 + alpnListLen, pos + extLen)
                val protos = mutableListOf<String>()
                while (p < listEnd) {
                    val l = data[p].toInt() and 0xFF
                    p++
                    if (l > 0 && p + l <= listEnd) {
                        protos += String(data, p, l, Charsets.US_ASCII)
                    }
                    p += l
                }
                alpn = protos.joinToString(",")
            }

            pos += extLen
        }

        return if (sni.isNotBlank()) TlsInspection(sni, tlsVer, cipherCount, alpn) else null
    }

    fun extractHttpInfo(data: ByteArray): HttpInspection? {
        val sampleLen = minOf(data.size, MAX_TCP_DPI_BUFFER_BYTES)
        val text = String(data, 0, sampleLen, Charsets.ISO_8859_1)
        val firstLineEnd = text.indexOf("\r\n").takeIf { it > 0 } ?: text.indexOf('\n')
        if (firstLineEnd <= 0) return null
        val firstLine = text.substring(0, firstLineEnd)
        val parts = firstLine.split(' ')
        if (parts.size < 3) return null
        val method = parts[0]
        if (method !in HTTP_METHODS) {
            return null
        }
        if (!parts[2].startsWith("HTTP/")) return null

        val uri = parts[1].take(120)
        var host = ""
        var ua = ""
        var cleartextAuth = false

        val lines = text.split("\r\n", "\n")
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val key = line.substring(0, colon).trim().lowercase(Locale.ROOT)
            val value = line.substring(colon + 1).trim()
            when (key) {
                "host" -> host = stripHostPort(value)
                "user-agent" -> ua = value.take(80)
                "authorization" -> cleartextAuth = true
            }
        }
        val lowerText = text.lowercase(Locale.ROOT)
        if (lowerText.contains("password=") || lowerText.contains("passwd=") || lowerText.contains("api_key=")) {
            cleartextAuth = true
        }
        return HttpInspection(method, uri, host, ua, cleartextAuth)
    }

    fun parseDnsPacket(data: ByteArray): DnsInspection? {
        if (data.size < 12) return null
        val txId = PacketCodec.readU16(data, 0)
        val flags = PacketCodec.readU16(data, 2)
        val isResponse = (flags and 0x8000) != 0
        val qdCount = PacketCodec.readU16(data, 4)
        val anCount = PacketCodec.readU16(data, 6)
        if (qdCount == 0 || qdCount > 16) return null

        val nameRes = readDnsName(data, 12) ?: return null
        val qName = nameRes.first
        var pos = nameRes.second
        if (pos + 4 > data.size) return null

        val qType = PacketCodec.readU16(data, pos)
        pos += 4
        // Skip any remaining questions (qdCount > 1) before reading Answer RRs
        for (qi in 1 until qdCount) {
            val extra = readDnsName(data, pos) ?: return null
            pos = extra.second + 4
            if (pos > data.size) return null
        }

        val answerIps = mutableListOf<String>()
        if (isResponse && anCount in 1..32) {
            for (i in 0 until anCount) {
                if (pos >= data.size) break
                val ansName = readDnsName(data, pos) ?: break
                pos = ansName.second
                if (pos + 10 > data.size) break
                val rType = PacketCodec.readU16(data, pos)
                val rdLen = PacketCodec.readU16(data, pos + 8)
                pos += 10
                if (pos + rdLen > data.size) break
                if (rType == 1 && rdLen == 4) { // A record
                    answerIps += PacketCodec.formatIpv4(data.copyOfRange(pos, pos + 4))
                }
                pos += rdLen
            }
        }

        val labels = qName.split('.')
        val leftmost = labels.firstOrNull().orEmpty()
        val entropy = shannonEntropy(leftmost)
        // Tightened single-packet DNS tunneling heuristic: avoids false positives on benign UUID,
        // DKIM/DMARC/ACME, and CDN/AWS/Firebase subdomains while catching encoded exfil vectors.
        val lowerQName = qName.lowercase(Locale.ROOT)
        val isInfraRecord = labels.any { it.startsWith("_") }
        val isUuidLabel = UUID_LABEL_REGEX.matches(leftmost)
        val isBenignCloudCdn = BENIGN_CDN_SUFFIXES.any { lowerQName == it || lowerQName.endsWith(".$it") }
        val isUnbrokenEncoded = leftmost.isNotEmpty() && !leftmost.contains('-') && !leftmost.contains('_')
        val isLongHexPayload = leftmost.length >= 32 &&
            leftmost.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' } &&
            entropy >= 3.6
        val deepEncodedLabels = labels.dropLast(2).count { lbl ->
            lbl.length >= 20 && !lbl.contains('-') && !UUID_LABEL_REGEX.matches(lbl) && shannonEntropy(lbl) >= 3.85
        }
        val suspectedTunneling = !isInfraRecord && !isUuidLabel && !isBenignCloudCdn && (
            (isUnbrokenEncoded && leftmost.length >= 34 && entropy >= 4.15) ||
                isLongHexPayload ||
                (qName.length >= 100 && deepEncodedLabels >= 2) ||
                (qType == 16 && isUnbrokenEncoded && leftmost.length >= 28 && entropy >= 4.0)
            )

        return DnsInspection(
            transactionId = txId,
            isResponse = isResponse,
            qName = qName,
            qType = qType,
            qTypeName = dnsTypeName(qType),
            answerIps = answerIps,
            subdomainEntropy = entropy,
            suspectedTunneling = suspectedTunneling
        )
    }

    fun buildDnsBlockedResponse(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        val rawQdCount = PacketCodec.readU16(query, 4)
        if (rawQdCount == 0) return null
        val qdCount = rawQdCount.coerceAtMost(16)
        var qEnd = 12
        var parsedQuestions = 0
        for (i in 0 until qdCount) {
            val nameRes = readDnsName(query, qEnd) ?: break
            val next = nameRes.second + 4
            if (next > query.size) break
            qEnd = next
            parsedQuestions++
        }
        if (parsedQuestions == 0) return null
        // Truncate trailing EDNS0 OPT/additional records cleanly so strict resolvers never reject ARCOUNT=0 with trailing bytes!
        val resp = query.copyOf(qEnd.coerceIn(12, query.size))
        // QR=1 (response), preserve RD, set RA=1, RCODE=3 (NXDOMAIN)
        val reqFlags = PacketCodec.readU16(query, 2)
        val rdBit = reqFlags and 0x0100
        val respFlags = 0x8083 or rdBit
        PacketCodec.writeU16(resp, 2, respFlags)
        PacketCodec.writeU16(resp, 4, parsedQuestions) // Actual parsed QDCOUNT
        PacketCodec.writeU16(resp, 6, 0) // ANCOUNT = 0
        PacketCodec.writeU16(resp, 8, 0) // NSCOUNT = 0
        PacketCodec.writeU16(resp, 10, 0) // ARCOUNT = 0
        return resp
    }

    fun readDnsName(data: ByteArray, startOffset: Int): Pair<String, Int>? {
        if (startOffset < 0 || startOffset >= data.size) return null
        val sb = StringBuilder()
        var pos = startOffset
        var jumped = false
        var endPos = startOffset
        var guard = 0
        val visitedPtrs = HashSet<Int>(8)
        while (pos < data.size) {
            if (guard++ >= 64) return null
            val len = data[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endPos = pos + 1
                return sb.toString() to endPos
            }
            val labelType = len and 0xC0
            if (labelType == 0xC0) {
                if (pos + 1 >= data.size) return null
                val ptr = ((len and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                if (ptr < 12 || ptr >= data.size || !visitedPtrs.add(ptr)) return null
                if (!jumped) endPos = pos + 2
                pos = ptr
                jumped = true
                continue
            }
            if (labelType != 0) return null // Reject reserved RFC 1035 label types (01 / 10)
            pos++
            if (pos + len > data.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(data, pos, len, Charsets.US_ASCII))
            pos += len
            if (!jumped) endPos = pos
        }
        // Premature EOF without terminating 0x00 root label
        return null
    }

    fun shannonEntropy(input: String): Double {
        if (input.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (c in input) counts[c] = (counts[c] ?: 0) + 1
        var entropy = 0.0
        val len = input.length.toDouble()
        for (count in counts.values) {
            val p = count / len
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy
    }

    private fun detectCleartextSensitivePattern(data: ByteArray): String? {
        val sample = String(data, 0, minOf(data.size, 1024), Charsets.ISO_8859_1)
        val upper = sample.uppercase(Locale.ROOT)
        val hasPassCmd = upper.startsWith("PASS ") || upper.contains("\nPASS ") || upper.contains("\rPASS ")
        val hasUserCmd = upper.startsWith("USER ") || upper.contains("\nUSER ") || upper.contains("\rUSER ")
        return when {
            hasPassCmd ->
                "Lộ lệnh đăng nhập cleartext FTP/POP3/Telnet (PASS [REDACTED])"
            hasUserCmd ->
                "Lộ lệnh đăng nhập cleartext FTP/POP3/Telnet (USER [REDACTED])"
            sample.contains("-----BEGIN RSA PRIVATE KEY-----") ||
                sample.contains("-----BEGIN OPENSSH PRIVATE KEY-----") ||
                sample.contains("-----BEGIN PRIVATE KEY-----") ->
                "Phát hiện Private Key truyền ra ngoài không mã hóa!"
            sample.contains("AWS_SECRET_ACCESS_KEY") || AWS_ACCESS_KEY_REGEX.containsMatchIn(sample) ->
                "Phát hiện nghi vấn rò rỉ Cloud Secret / API Key!"
            else -> null
        }
    }

    private fun redactSensitiveQueryParams(uri: String): String =
        SENSITIVE_QUERY_PARAM_REGEX.replace(uri, "$1=[REDACTED]")

    private val HTTP_METHODS = setOf("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT")
    private val AWS_ACCESS_KEY_REGEX = Regex("""\bAKIA[0-9A-Z]{16}\b""")
    private val SENSITIVE_QUERY_PARAM_REGEX = Regex("""(?i)\b(password|passwd|api_key|token|secret)=[^&\s]+""")
    private val UUID_LABEL_REGEX = Regex("""^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$""")
    private val BENIGN_CDN_SUFFIXES = listOf(
        "amazonaws.com",
        "cloudfront.net",
        "googleapis.com",
        "googlevideo.com",
        "firebaseapp.com",
        "firebaseio.com",
        "akamaiedge.net",
        "akamaihd.net",
        "fastly.net",
        "azureedge.net",
        "cloudflare.net"
    )

    fun dnsTypeName(type: Int): String = when (type) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        65 -> "HTTPS"
        255 -> "ANY"
        else -> "TYPE$type"
    }
}
