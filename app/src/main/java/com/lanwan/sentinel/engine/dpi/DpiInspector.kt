package com.lanwan.sentinel.engine.dpi

import android.annotation.SuppressLint
import com.lanwan.sentinel.model.PacketProtocol
import com.lanwan.sentinel.model.RiskLevel
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.TreeMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.ln

/**
 * Pure-Kotlin Layer-7 Deep Packet Inspection (DPI) & Threat Heuristic Engine.
 * Extracts TLS SNI / ALPN / ECH, multi-packet PQ QUIC Initial SNI, JA4 fingerprints,
 * HTTP Host / Method / Credential leaks, RFC 1035/9460 DNS (A/AAAA/CNAME/HTTPS + TCP framing),
 * and flags C2/backdoor ports and cleartext data exfiltration.
 */
object DpiInspector {

    data class TlsInspection(
        val sni: String,
        val tlsVersion: String,
        val cipherCount: Int,
        val alpn: String = "",
        val ja4Fingerprint: String = "",
        val isEch: Boolean = false
    )

    data class QuicInitialInfo(
        val sni: String,
        val alpn: String = "",
        val ja4: String = "",
        val quicVersion: Long = 0L,
        val isEch: Boolean = false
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
        val suspectedTunneling: Boolean,
        val answerCnames: List<String> = emptyList(),
        val rCode: Int = 0,
        val isTruncated: Boolean = false,
        val minTtlSeconds: Long = 0L
    )

    const val REDACTED_HEX_PREVIEW = "[REDACTED - chứa thông tin nhạy cảm]"
    const val MAX_TCP_DPI_BUFFER_BYTES = 8192
    private const val MAX_TLS_PLAINTEXT_RECORD_LEN = 16384
    private const val QUIC_V1_VERSION = 0x00000001L
    private const val QUIC_V2_VERSION = 0x6b3343cfL

    data class DpiVerdict(
        val protocol: PacketProtocol,
        val hostOrSni: String = "",
        val summary: String = "",
        val risk: RiskLevel = RiskLevel.SAFE,
        val threatReason: String = "",
        val containsSensitiveData: Boolean = false,
        val hexPreview: String = "",
        val ja4Fingerprint: String = "",
        val isEch: Boolean = false
    )

    /**
     * Bounded per-DCID QUIC Initial CRYPTO fragment reassembly cache (max 64 entries, 8 KB/entry, 500 ms TTL)
     * supporting post-quantum X25519MLKEM768 ClientHellos spanning multiple Initial UDP datagrams.
     */
    class QuicInitialReassemblyCache(
        val maxEntries: Int = 64,
        val maxEntryBytes: Int = MAX_TCP_DPI_BUFFER_BYTES,
        val ttlMs: Long = 500L
    ) {
        private class Entry(
            val segments: TreeMap<Int, ByteArray> = TreeMap(),
            var totalBytes: Int = 0,
            var updatedAtMs: Long = 0L
        )

        private val entries = object : LinkedHashMap<String, Entry>(64, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Entry>?): Boolean =
                size > maxEntries
        }

        @Synchronized
        fun addAndAssemble(
            dcidKey: String,
            newSegments: List<Pair<Int, ByteArray>>,
            nowMs: Long
        ): ByteArray? {
            if (dcidKey.isEmpty() || newSegments.isEmpty()) return null
            pruneExpiredLocked(nowMs)

            // Fast-path: if incoming segments alone start at offset 0 and already contain a complete ClientHello,
            // return directly without retaining cache state.
            if (newSegments.any { it.first == 0 }) {
                val singleTemp = TreeMap<Int, ByteArray>()
                var singleBytes = 0
                for ((off, chunk) in newSegments) {
                    if (off in 0 until maxEntryBytes && chunk.isNotEmpty() && singleBytes + chunk.size <= maxEntryBytes) {
                        singleTemp[off] = chunk
                        singleBytes += chunk.size
                    }
                }
                extractCompleteClientHello(singleTemp)?.let { complete ->
                    entries.remove(dcidKey)
                    return complete
                }
            }

            var entry = entries[dcidKey]
            if (entry == null) {
                while (entries.size >= maxEntries) {
                    val eldestKey = entries.keys.firstOrNull() ?: break
                    entries.remove(eldestKey)
                }
                entry = Entry(updatedAtMs = nowMs)
                entries[dcidKey] = entry
            }
            entry.updatedAtMs = nowMs

            for ((off, chunk) in newSegments) {
                if (off < 0 || chunk.isEmpty()) continue
                if (off + chunk.size > maxEntryBytes) {
                    entries.remove(dcidKey)
                    return null
                }
                val existing = entry.segments[off]
                if (existing != null) {
                    if (chunk.size > existing.size && entry.totalBytes - existing.size + chunk.size <= maxEntryBytes) {
                        entry.totalBytes = entry.totalBytes - existing.size + chunk.size
                        entry.segments[off] = chunk
                    }
                } else {
                    if (entry.totalBytes + chunk.size > maxEntryBytes) {
                        entries.remove(dcidKey)
                        return null
                    }
                    entry.segments[off] = chunk
                    entry.totalBytes += chunk.size
                }
            }

            val complete = extractCompleteClientHello(entry.segments)
            if (complete != null) {
                entries.remove(dcidKey)
            }
            return complete
        }

        @Synchronized
        fun remove(dcidKey: String) {
            entries.remove(dcidKey)
        }

        @Synchronized
        fun clear() {
            entries.clear()
        }

        @Synchronized
        fun size(): Int = entries.size

        @Synchronized
        fun nextExpiryAtMs(nowMs: Long): Long? {
            pruneExpiredLocked(nowMs)
            var earliest: Long? = null
            for (e in entries.values) {
                val exp = e.updatedAtMs + ttlMs
                if (earliest == null || exp < earliest) earliest = exp
            }
            return earliest
        }

        private fun pruneExpiredLocked(nowMs: Long) {
            if (entries.isEmpty()) return
            val iter = entries.entries.iterator()
            while (iter.hasNext()) {
                val e = iter.next().value
                if (nowMs - e.updatedAtMs > ttlMs || nowMs < e.updatedAtMs - ttlMs) {
                    iter.remove()
                }
            }
        }

        private fun extractCompleteClientHello(segments: TreeMap<Int, ByteArray>): ByteArray? {
            if (segments.isEmpty() || !segments.containsKey(0)) return null
            var contiguousEnd = 0
            for ((off, chunk) in segments) {
                if (off > contiguousEnd) break
                val end = off + chunk.size
                if (end > contiguousEnd) contiguousEnd = end
            }
            if (contiguousEnd < 4) return null
            val out = ByteArray(contiguousEnd)
            for ((off, chunk) in segments) {
                if (off >= contiguousEnd) break
                val copyLen = minOf(chunk.size, contiguousEnd - off)
                System.arraycopy(chunk, 0, out, off, copyLen)
            }
            if (out[0] != 0x01.toByte()) return null
            val handshakeLen = ((out[1].toInt() and 0xFF) shl 16) or
                ((out[2].toInt() and 0xFF) shl 8) or
                (out[3].toInt() and 0xFF)
            if (handshakeLen < 34 || handshakeLen > maxEntryBytes) return null
            return if (out.size >= 4 + handshakeLen) out else null
        }
    }

    private val defaultQuicCache = QuicInitialReassemblyCache()

    fun clearQuicInitialCache() {
        defaultQuicCache.clear()
    }

    private val hmacSha256Local: ThreadLocal<Mac> = ThreadLocal.withInitial { Mac.getInstance("HmacSHA256") }
    private val sha256Local: ThreadLocal<MessageDigest> = ThreadLocal.withInitial { MessageDigest.getInstance("SHA-256") }
    private val aesGcmLocal: ThreadLocal<Cipher> = ThreadLocal.withInitial { Cipher.getInstance("AES/GCM/NoPadding") }

    // RFC 9001 §5.4.3 mandates single-block AES-ECB header protection mask (never bulk encryption)
    @SuppressLint("GetInstance")
    private val aesEcbLocal: ThreadLocal<Cipher> = ThreadLocal.withInitial { Cipher.getInstance("AES/ECB/NoPadding") }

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

    @JvmOverloads
    fun inspect(
        ipProto: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
        payload: ByteArray,
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size,
        nowMs: Long = System.currentTimeMillis(),
        quicCache: QuicInitialReassemblyCache = defaultQuicCache
    ): DpiVerdict {
        val slice = if (payloadOffset >= 0 && payloadLength > 0 && payloadOffset <= payload.size - payloadLength) {
            if (payloadOffset == 0 && payloadLength == payload.size) payload
            else payload.copyOfRange(payloadOffset, payloadOffset + payloadLength)
        } else {
            ByteArray(0)
        }

        // 1. DNS inspection (UDP/53 or 2-byte length-prefixed TCP/53)
        if (dstPort == 53 || srcPort == 53) {
            val dnsPayload = if (ipProto == PacketCodec.PROTO_TCP) {
                extractDnsTcpFrame(slice)?.first
            } else {
                slice
            }
            val dns = if (dnsPayload != null) parseDnsPacket(dnsPayload) else null
            if (dns != null && dns.qName.isNotBlank()) {
                val risk = if (dns.suspectedTunneling) RiskLevel.HIGH else RiskLevel.SAFE
                val reason = if (dns.suspectedTunneling) {
                    "Nghi DNS Tunneling / tuồn dữ liệu (Entropy=${String.format(Locale.US, "%.2f", dns.subdomainEntropy)}, label dài)"
                } else ""
                val summary = if (dns.isResponse) {
                    val ansSummary = (dns.answerCnames + dns.answerIps).joinToString().ifBlank { "OK" }
                    "DNS Ans ${dns.qTypeName} ${dns.qName} -> $ansSummary"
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

        // 2. TLS ClientHello SNI, ECH & JA4 inspection (including IP-direct ClientHellos without SNI)
        if (ipProto == PacketCodec.PROTO_TCP && slice.size >= 43 && slice[0] == 0x16.toByte()) {
            val tls = extractTlsClientHello(slice)
            if (tls != null) {
                val portRisk = evaluatePortRisk(dstIp, dstPort)
                val sniLabel = if (tls.sni.isNotBlank()) "SNI=${tls.sni}" else "(no SNI)"
                val alpnTag = if (tls.alpn.isNotBlank()) " [${tls.alpn}]" else ""
                val echTag = if (tls.isEch) " [ECH]" else ""
                return DpiVerdict(
                    protocol = PacketProtocol.TLS,
                    hostOrSni = tls.sni,
                    summary = "TLS ${tls.tlsVersion} ClientHello $sniLabel$alpnTag$echTag",
                    risk = portRisk.first,
                    threatReason = portRisk.second,
                    hexPreview = PacketCodec.formatHexDump(slice, 0, slice.size, 96),
                    ja4Fingerprint = tls.ja4Fingerprint,
                    isEch = tls.isEch
                )
            }
        }

        // 2b. QUIC Initial SNI, ECH & JA4 inspection (UDP/443, RFC 9001 v1 & v2, incl. multi-packet PQ reassembly)
        if (ipProto == PacketCodec.PROTO_UDP && (dstPort == 443 || srcPort == 443) && slice.size >= 24) {
            val quic = extractQuicInitialInfo(slice, nowMs = nowMs, quicCache = quicCache)
            if (quic != null) {
                val portRisk = evaluatePortRisk(dstIp, dstPort)
                val verLabel = if (quic.quicVersion == QUIC_V2_VERSION) "2" else "1"
                val sniLabel = if (quic.sni.isNotBlank()) "SNI=${quic.sni}" else "(no SNI)"
                val alpnTag = if (quic.alpn.isNotBlank()) " [${quic.alpn}]" else ""
                val echTag = if (quic.isEch) " [ECH]" else ""
                return DpiVerdict(
                    protocol = PacketProtocol.TLS,
                    hostOrSni = quic.sni,
                    summary = "QUIC v$verLabel Initial $sniLabel$alpnTag$echTag",
                    risk = portRisk.first,
                    threatReason = portRisk.second,
                    hexPreview = PacketCodec.formatHexDump(slice, 0, slice.size, 96),
                    ja4Fingerprint = quic.ja4,
                    isEch = quic.isEch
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
     * Never stalls on 1-byte prefixes, non-HTTP lines (e.g. Redis `GET key\r\n`), or bogus TLS record lengths.
     */
    @JvmOverloads
    fun isTcpInitialPayloadComplete(buf: ByteArray, length: Int = buf.size, dstPort: Int = 0): Boolean {
        val len = minOf(length, buf.size)
        if (len <= 0) return true
        if (len >= MAX_TCP_DPI_BUFFER_BYTES) return true

        // DNS-over-TCP (RFC 1035 §4.2.2): 2-byte length prefix followed by DNS message
        if (dstPort == 53) {
            if (len < 2) return false
            val dnsMsgLen = PacketCodec.readU16(buf, 0)
            if (dnsMsgLen !in 12..(MAX_TCP_DPI_BUFFER_BYTES - 2)) return true
            return len >= 2 + dnsMsgLen
        }

        // TLS ClientHello record(s): 0x16 0x03 0x00..0x04 with sane recordLen in 1..16384
        if (buf[0] == 0x16.toByte()) {
            if (len < 5) return false
            var pos = 0
            var collectedHandshakeBytes = 0
            var expectedHandshakeTotal = -1
            while (pos < len) {
                if (pos + 5 > len) return false
                if (buf[pos] != 0x16.toByte() || buf[pos + 1] != 0x03.toByte()) {
                    return pos > 0
                }
                val minor = buf[pos + 2].toInt() and 0xFF
                if (minor !in 0..4) return true
                val recordLen = PacketCodec.readU16(buf, pos + 3)
                if (recordLen !in 1..MAX_TLS_PLAINTEXT_RECORD_LEN) return true
                if (pos == 0) {
                    if (len >= 6 && buf[5] != 0x01.toByte()) return true
                    if (len >= 9) {
                        val hsLen = ((buf[6].toInt() and 0xFF) shl 16) or
                            ((buf[7].toInt() and 0xFF) shl 8) or
                            (buf[8].toInt() and 0xFF)
                        if (hsLen < 34 || hsLen > MAX_TLS_PLAINTEXT_RECORD_LEN) return true
                        expectedHandshakeTotal = 4 + hsLen
                    }
                }
                if (pos + 5 + recordLen > len) {
                    return len >= MAX_TCP_DPI_BUFFER_BYTES
                }
                collectedHandshakeBytes += recordLen
                if (expectedHandshakeTotal in 38..MAX_TLS_PLAINTEXT_RECORD_LEN &&
                    collectedHandshakeBytes >= expectedHandshakeTotal
                ) {
                    return true
                }
                pos += 5 + recordLen
                if (pos >= len && expectedHandshakeTotal > collectedHandshakeBytes) {
                    return false
                }
            }
            return true
        }

        // Complete HTTP verb + space ONLY (never 1-byte prefixes like "G", "P", "H")
        val prefixLen = minOf(len, 10)
        val prefix = String(buf, 0, prefixLen, Charsets.ISO_8859_1)
        val matchedMethod = HTTP_METHOD_PREFIXES.firstOrNull { prefix.startsWith(it) }
        if (matchedMethod != null) {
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
            val firstLf = indexOfByte(buf, len, '\n'.code.toByte())
            if (firstLf >= 0) {
                val lineEnd = if (firstLf > 0 && buf[firstLf - 1] == '\r'.code.toByte()) firstLf - 1 else firstLf
                val firstLine = String(buf, 0, lineEnd, Charsets.ISO_8859_1)
                val parts = firstLine.split(' ')
                if (parts.size < 3 || parts[1].isEmpty() || !parts[2].startsWith("HTTP/")) {
                    return true
                }
                return false
            }
            val afterMethodOffset = matchedMethod.length
            if (afterMethodOffset < len) {
                val nextByte = buf[afterMethodOffset].toInt() and 0xFF
                val looksLikeTarget = if (matchedMethod == "CONNECT ") {
                    nextByte in 0x21..0x7E
                } else {
                    nextByte == '/'.code || nextByte == '*'.code || nextByte == 'h'.code || nextByte == 'H'.code
                }
                if (!looksLikeTarget) return true
            }
            return false
        }
        return true
    }

    private fun indexOfByte(buf: ByteArray, len: Int, target: Byte): Int {
        for (i in 0 until len) {
            if (buf[i] == target) return i
        }
        return -1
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
        val parsed = extractTlsClientHello(data) ?: return null
        return if (parsed.sni.isNotBlank()) parsed else null
    }

    /**
     * Parses a TLS ClientHello across single or multiple `0x16` handshake records and returns
     * version, ALPN, ECH flag, and JA4 fingerprint even when SNI is absent (IP-direct TLS C2).
     */
    fun extractTlsClientHello(data: ByteArray): TlsInspection? {
        if (data.size < 43) return null
        if (data[0] != 0x16.toByte() || data[1] != 0x03.toByte()) return null
        val firstRecordLen = PacketCodec.readU16(data, 3)
        if (firstRecordLen < 1 || firstRecordLen > MAX_TLS_PLAINTEXT_RECORD_LEN) return null
        val firstRecordEnd = minOf(data.size, 5 + firstRecordLen)
        if (firstRecordEnd < data.size && data[firstRecordEnd] == 0x16.toByte()) {
            val assembled = reassembleTlsHandshakeRecords(data)
            if (assembled != null && assembled.size >= 38) {
                return parseClientHelloHandshake(assembled, handshakeStart = 0, handshakeEndLimit = assembled.size, isQuic = false)
            }
        }
        if (firstRecordEnd < 43) return null
        return parseClientHelloHandshake(data, handshakeStart = 5, handshakeEndLimit = firstRecordEnd, isQuic = false)
    }

    private fun reassembleTlsHandshakeRecords(data: ByteArray): ByteArray? {
        var pos = 0
        var out: ByteArrayOutputStream? = null
        while (pos + 5 <= data.size) {
            if (data[pos] != 0x16.toByte() || data[pos + 1] != 0x03.toByte()) break
            val minor = data[pos + 2].toInt() and 0xFF
            if (minor !in 0..4) break
            val recLen = PacketCodec.readU16(data, pos + 3)
            if (recLen !in 1..MAX_TLS_PLAINTEXT_RECORD_LEN) break
            val recEnd = minOf(data.size, pos + 5 + recLen)
            val chunkLen = recEnd - (pos + 5)
            if (chunkLen <= 0) break
            if (out == null) {
                out = ByteArrayOutputStream(minOf(data.size, MAX_TLS_PLAINTEXT_RECORD_LEN))
            }
            if (out.size() + chunkLen > MAX_TLS_PLAINTEXT_RECORD_LEN * 2) break
            out.write(data, pos + 5, chunkLen)
            pos = recEnd
        }
        return out?.toByteArray()
    }

    fun computeJa4FromClientHello(clientHelloPayload: ByteArray, isQuic: Boolean = false): String {
        if (clientHelloPayload.size < 38) return ""
        val parsed = if (clientHelloPayload[0] == 0x16.toByte() &&
            clientHelloPayload.size >= 43 &&
            clientHelloPayload[1] == 0x03.toByte()
        ) {
            extractTlsClientHello(clientHelloPayload)?.let {
                if (isQuic) {
                    val recLen = PacketCodec.readU16(clientHelloPayload, 3)
                    val recEnd = minOf(clientHelloPayload.size, 5 + recLen)
                    parseClientHelloHandshake(clientHelloPayload, 5, recEnd, isQuic = true)
                } else it
            }
        } else {
            parseClientHelloHandshake(
                clientHelloPayload,
                handshakeStart = 0,
                handshakeEndLimit = clientHelloPayload.size,
                isQuic = isQuic
            )
        }
        return parsed?.ja4Fingerprint.orEmpty()
    }

    private fun parseClientHelloHandshake(
        data: ByteArray,
        handshakeStart: Int,
        handshakeEndLimit: Int,
        isQuic: Boolean
    ): TlsInspection? {
        if (handshakeStart < 0 || handshakeStart + 38 > handshakeEndLimit || handshakeEndLimit > data.size) return null
        if (data[handshakeStart] != 0x01.toByte()) return null
        val handshakeLen = ((data[handshakeStart + 1].toInt() and 0xFF) shl 16) or
            ((data[handshakeStart + 2].toInt() and 0xFF) shl 8) or
            (data[handshakeStart + 3].toInt() and 0xFF)
        if (handshakeLen < 34) return null
        val handshakeEnd = minOf(handshakeEndLimit, handshakeStart + 4 + handshakeLen)
        if (handshakeEnd < handshakeStart + 38) return null

        val clientMajor = data[handshakeStart + 4].toInt() and 0xFF
        val clientMinor = data[handshakeStart + 5].toInt() and 0xFF
        val legacyVerInt = (clientMajor shl 8) or clientMinor
        val tlsVer = when {
            clientMajor == 3 && clientMinor == 3 -> "1.2/1.3"
            clientMajor == 3 && clientMinor == 2 -> "1.1"
            clientMajor == 3 && clientMinor == 1 -> "1.0"
            else -> "$clientMajor.$clientMinor"
        }

        var pos = handshakeStart + 4 + 2 + 32 // Handshake hdr(4) + version(2) + random(32)
        if (pos >= handshakeEnd) return null

        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > handshakeEnd) return null

        val cipherLen = PacketCodec.readU16(data, pos)
        pos += 2
        if (cipherLen < 0 || (cipherLen and 1) != 0 || pos + cipherLen > handshakeEnd) return null
        val cipherCount = cipherLen / 2
        val ciphers = ArrayList<Int>(cipherCount)
        var cp = pos
        while (cp + 1 < pos + cipherLen) {
            ciphers += PacketCodec.readU16(data, cp)
            cp += 2
        }
        pos += cipherLen
        if (pos + 1 > handshakeEnd) return null

        val compLen = data[pos].toInt() and 0xFF
        pos += 1 + compLen
        if (pos + 2 > handshakeEnd) return null

        val extTotalLen = PacketCodec.readU16(data, pos)
        pos += 2
        val extEnd = minOf(handshakeEnd, pos + extTotalLen)

        var sni = ""
        var alpn = ""
        var firstAlpn = ""
        var supportedStandardVersionMax = 0
        var supportedDraftVersionMax = 0
        var isEch = false
        val extTypes = ArrayList<Int>(16)
        val sigAlgs = ArrayList<Int>(16)

        while (pos + 4 <= extEnd) {
            val extType = PacketCodec.readU16(data, pos)
            val extLen = PacketCodec.readU16(data, pos + 2)
            pos += 4
            if (pos + extLen > extEnd) break
            extTypes += extType

            when {
                extType == 0x0000 && extLen >= 5 -> { // server_name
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
                }
                extType == 0x0010 && extLen >= 3 -> { // ALPN
                    val alpnListLen = PacketCodec.readU16(data, pos)
                    var p = pos + 2
                    val listEnd = minOf(pos + 2 + alpnListLen, pos + extLen)
                    val protos = mutableListOf<String>()
                    while (p < listEnd) {
                        val l = data[p].toInt() and 0xFF
                        p++
                        if (l > 0 && p + l <= listEnd) {
                            protos += String(data, p, l, Charsets.ISO_8859_1)
                        }
                        p += l
                    }
                    firstAlpn = protos.firstOrNull().orEmpty()
                    alpn = protos.joinToString(",")
                }
                extType == 0x002B && extLen >= 3 -> { // supported_versions (prefer 0x0300..0x0304 over 0x7Fxx drafts)
                    val listLen = data[pos].toInt() and 0xFF
                    var p = pos + 1
                    val listEnd = minOf(pos + 1 + listLen, pos + extLen)
                    while (p + 1 < listEnd) {
                        val v = PacketCodec.readU16(data, p)
                        if (!isGreaseValue(v)) {
                            if (v in 0x0300..0x0304) {
                                if (v > supportedStandardVersionMax) supportedStandardVersionMax = v
                            } else if ((v and 0xFF00) == 0x7F00) {
                                if (v > supportedDraftVersionMax) supportedDraftVersionMax = v
                            }
                        }
                        p += 2
                    }
                }
                extType == 0x000D && extLen >= 4 -> { // signature_algorithms
                    val listLen = PacketCodec.readU16(data, pos)
                    var p = pos + 2
                    val listEnd = minOf(pos + 2 + listLen, pos + extLen)
                    while (p + 1 < listEnd) {
                        val sig = PacketCodec.readU16(data, p)
                        if (!isGreaseValue(sig)) sigAlgs += sig
                        p += 2
                    }
                }
                extType == 0xFE0D -> { // encrypted_client_hello (ECH)
                    isEch = true
                }
            }
            pos += extLen
        }

        val effectiveSupportedVersion = when {
            supportedStandardVersionMax > 0 -> supportedStandardVersionMax
            supportedDraftVersionMax > 0 -> 0x0304
            else -> 0
        }

        val ja4 = buildJa4String(
            isQuic = isQuic,
            effectiveVersion = if (effectiveSupportedVersion > 0) effectiveSupportedVersion else legacyVerInt,
            sni = sni,
            ciphers = ciphers,
            extTypes = extTypes,
            firstAlpn = firstAlpn,
            sigAlgs = sigAlgs
        )

        return TlsInspection(
            sni = sni,
            tlsVersion = if (effectiveSupportedVersion == 0x0304) "1.3" else tlsVer,
            cipherCount = cipherCount,
            alpn = alpn,
            ja4Fingerprint = ja4,
            isEch = isEch
        )
    }

    /**
     * Pure-Kotlin RFC 9001 §5.2 / RFC 9369 QUIC v1 & v2 Initial packet decryption to extract
     * TLS 1.3 ClientHello SNI, ALPN, and JA4 fingerprint.
     * Malformed / non-QUIC UDP/443 payloads (DTLS, WireGuard, STUN, bad lengths, bad AEAD tags)
     * fail-open returning `null` with zero uncaught exceptions.
     */
    @JvmOverloads
    fun extractQuicInitialSni(
        udpPayload: ByteArray,
        nowMs: Long = System.currentTimeMillis(),
        quicCache: QuicInitialReassemblyCache = defaultQuicCache
    ): QuicInitialInfo? = extractQuicInitialInfo(udpPayload, nowMs, quicCache)

    /**
     * Pure-Kotlin RFC 9001 §5.2 / RFC 9369 QUIC v1 & v2 Initial packet decryption with bounded per-DCID
     * multi-packet CRYPTO reassembly for post-quantum ClientHellos and JA4 emission even without SNI.
     */
    @JvmOverloads
    fun extractQuicInitialInfo(
        udpPayload: ByteArray,
        nowMs: Long = System.currentTimeMillis(),
        quicCache: QuicInitialReassemblyCache = defaultQuicCache
    ): QuicInitialInfo? {
        return try {
            if (udpPayload.size < 24) return null
            val firstByte = udpPayload[0].toInt() and 0xFF
            // Long header bit (0x80) and Fixed bit (0x40) must both be 1
            if ((firstByte and 0xC0) != 0xC0) return null

            val version = PacketCodec.readU32(udpPayload, 1)
            val isV2 = when (version) {
                QUIC_V1_VERSION -> false
                QUIC_V2_VERSION -> true
                else -> return null
            }
            val pktType = (firstByte ushr 4) and 0x03
            val expectedInitialType = if (isV2) 1 else 0
            if (pktType != expectedInitialType) return null

            val dcidLen = udpPayload[5].toInt() and 0xFF
            if (dcidLen > 20 || 6 + dcidLen >= udpPayload.size) return null
            val dcid = udpPayload.copyOfRange(6, 6 + dcidLen)

            var pos = 6 + dcidLen
            if (pos >= udpPayload.size) return null
            val scidLen = udpPayload[pos].toInt() and 0xFF
            pos++
            if (scidLen > 20 || pos + scidLen >= udpPayload.size) return null
            pos += scidLen

            val tokenLenRes = readQuicVarInt(udpPayload, pos) ?: return null
            val tokenLen = tokenLenRes.first
            pos = tokenLenRes.second
            if (tokenLen < 0L || tokenLen > 4096L || pos + tokenLen.toInt() >= udpPayload.size) return null
            pos += tokenLen.toInt()

            val lengthRes = readQuicVarInt(udpPayload, pos) ?: return null
            val payloadAndPnLen = lengthRes.first
            val pnOffset = lengthRes.second
            if (payloadAndPnLen < 20L || payloadAndPnLen > 65535L) return null
            val packetEnd = pnOffset + payloadAndPnLen.toInt()
            if (packetEnd > udpPayload.size) return null

            val sampleOffset = pnOffset + 4
            if (sampleOffset + 16 > packetEnd) return null

            // Derive Initial secrets per RFC 9001 §5.2 / RFC 9369 §5.1
            val salt = if (isV2) QUIC_V2_INITIAL_SALT else QUIC_V1_INITIAL_SALT
            val initialSecret = hkdfExtractSha256(salt, dcid)
            val clientInitialSecret = hkdfExpandLabelSha256(initialSecret, "client in", EMPTY_BYTES, 32)
            val key = hkdfExpandLabelSha256(clientInitialSecret, if (isV2) "quicv2 key" else "quic key", EMPTY_BYTES, 16)
            val iv = hkdfExpandLabelSha256(clientInitialSecret, if (isV2) "quicv2 iv" else "quic iv", EMPTY_BYTES, 12)
            val hpKey = hkdfExpandLabelSha256(clientInitialSecret, if (isV2) "quicv2 hp" else "quic hp", EMPTY_BYTES, 16)

            // Header protection removal (RFC 9001 §5.4)
            val sample = udpPayload.copyOfRange(sampleOffset, sampleOffset + 16)
            val ecb = aesEcbLocal.get()!!
            ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(hpKey, "AES"))
            val mask = ecb.doFinal(sample)

            val unprotectedFirst = firstByte xor (mask[0].toInt() and 0x0F)
            val pnLen = (unprotectedFirst and 0x03) + 1
            if (pnOffset + pnLen + 16 > packetEnd) return null

            val pnBytes = ByteArray(pnLen)
            var pnVal = 0L
            for (i in 0 until pnLen) {
                val b = (udpPayload[pnOffset + i].toInt() xor (mask[1 + i].toInt() and 0xFF)) and 0xFF
                pnBytes[i] = b.toByte()
                pnVal = (pnVal shl 8) or b.toLong()
            }

            val aad = udpPayload.copyOfRange(0, pnOffset + pnLen)
            aad[0] = unprotectedFirst.toByte()
            System.arraycopy(pnBytes, 0, aad, pnOffset, pnLen)

            val nonce = iv.copyOf()
            for (i in 0 until 8) {
                val b = ((pnVal ushr (56 - i * 8)) and 0xFF).toInt()
                nonce[4 + i] = (nonce[4 + i].toInt() xor b).toByte()
            }

            val ciphertextOffset = pnOffset + pnLen
            val ciphertextLen = packetEnd - ciphertextOffset
            val gcm = aesGcmLocal.get()!!
            gcm.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            gcm.updateAAD(aad)
            val plaintext = gcm.doFinal(udpPayload, ciphertextOffset, ciphertextLen)

            val segments = extractQuicCryptoSegments(plaintext)
            if (segments.isEmpty()) return null

            val dcidKey = if (dcid.isEmpty()) "v$version:empty" else "${version.toString(16)}:${bytesToHex(dcid)}"
            val cryptoBytes = quicCache.addAndAssemble(dcidKey, segments, nowMs)
                ?: reassembleQuicCryptoFramesFromSegments(segments)?.takeIf {
                    it.size >= 4 && it[0] == 0x01.toByte() && it.size >= 4 + (
                        ((it[1].toInt() and 0xFF) shl 16) or
                            ((it[2].toInt() and 0xFF) shl 8) or
                            (it[3].toInt() and 0xFF)
                        )
                }
                ?: return null

            val parsed = parseClientHelloHandshake(
                data = cryptoBytes,
                handshakeStart = 0,
                handshakeEndLimit = cryptoBytes.size,
                isQuic = true
            ) ?: return null

            QuicInitialInfo(
                sni = parsed.sni,
                alpn = parsed.alpn,
                ja4 = parsed.ja4Fingerprint,
                quicVersion = version,
                isEch = parsed.isEch
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun extractQuicCryptoSegments(plaintext: ByteArray): List<Pair<Int, ByteArray>> {
        val segments = ArrayList<Pair<Int, ByteArray>>(4)
        var pos = 0
        var totalCollected = 0
        while (pos < plaintext.size) {
            // Fast-skip contiguous PADDING (0x00) bytes
            if (plaintext[pos] == 0x00.toByte()) {
                pos++
                continue
            }
            val typeRes = readQuicVarInt(plaintext, pos) ?: break
            val frameType = typeRes.first
            pos = typeRes.second
            when (frameType) {
                0x00L, 0x01L -> Unit // PADDING / PING
                0x02L, 0x03L -> { // ACK / ACK_ECN
                    pos = skipQuicAckFrame(plaintext, pos, hasEcn = frameType == 0x03L) ?: break
                }
                0x06L -> { // CRYPTO
                    val offRes = readQuicVarInt(plaintext, pos) ?: break
                    val lenRes = readQuicVarInt(plaintext, offRes.second) ?: break
                    val cryptoOffset = offRes.first
                    val cryptoLen = lenRes.first
                    pos = lenRes.second
                    if (cryptoOffset < 0L || cryptoOffset > MAX_TLS_PLAINTEXT_RECORD_LEN.toLong()) break
                    if (cryptoLen < 0L || cryptoLen > (plaintext.size - pos).toLong()) break
                    if (cryptoOffset + cryptoLen > MAX_TLS_PLAINTEXT_RECORD_LEN.toLong()) break
                    val lenInt = cryptoLen.toInt()
                    if (lenInt > 0) {
                        segments.add(cryptoOffset.toInt() to plaintext.copyOfRange(pos, pos + lenInt))
                        totalCollected += lenInt
                        if (totalCollected > MAX_TLS_PLAINTEXT_RECORD_LEN * 2) break
                    }
                    pos += lenInt
                }
                else -> break
            }
        }
        return segments
    }

    private fun reassembleQuicCryptoFramesFromSegments(segmentList: List<Pair<Int, ByteArray>>): ByteArray? {
        if (segmentList.isEmpty()) return null
        val segments = TreeMap<Int, ByteArray>()
        for ((off, chunk) in segmentList) {
            val prev = segments[off]
            if (prev == null || chunk.size > prev.size) {
                segments[off] = chunk
            }
        }
        val zeroSeg = segments[0] ?: return null
        if (segments.size == 1) return zeroSeg

        var contiguousEnd = 0
        for ((off, chunk) in segments) {
            if (off > contiguousEnd) break
            val end = off + chunk.size
            if (end > contiguousEnd) contiguousEnd = end
        }
        if (contiguousEnd < 43) return null
        val out = ByteArray(contiguousEnd)
        for ((off, chunk) in segments) {
            if (off >= contiguousEnd) break
            val copyLen = minOf(chunk.size, contiguousEnd - off)
            System.arraycopy(chunk, 0, out, off, copyLen)
        }
        return out
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    private fun skipQuicAckFrame(buf: ByteArray, start: Int, hasEcn: Boolean): Int? {
        var pos = readQuicVarInt(buf, start)?.second ?: return null // Largest Acknowledged
        pos = readQuicVarInt(buf, pos)?.second ?: return null // ACK Delay
        val rangeCountRes = readQuicVarInt(buf, pos) ?: return null
        val rangeCount = rangeCountRes.first
        pos = rangeCountRes.second
        if (rangeCount < 0L || rangeCount > 64L) return null
        pos = readQuicVarInt(buf, pos)?.second ?: return null // First ACK Range
        for (i in 0 until rangeCount.toInt()) {
            pos = readQuicVarInt(buf, pos)?.second ?: return null // Gap
            pos = readQuicVarInt(buf, pos)?.second ?: return null // ACK Range Length
        }
        if (hasEcn) {
            repeat(3) { pos = readQuicVarInt(buf, pos)?.second ?: return null }
        }
        return pos
    }

    private fun readQuicVarInt(buf: ByteArray, offset: Int): Pair<Long, Int>? {
        if (offset < 0 || offset >= buf.size) return null
        val b0 = buf[offset].toInt() and 0xFF
        val len = 1 shl (b0 ushr 6)
        if (offset + len > buf.size) return null
        var value = (b0 and 0x3F).toLong()
        for (i in 1 until len) {
            value = (value shl 8) or (buf[offset + i].toLong() and 0xFFL)
        }
        return value to (offset + len)
    }

    private fun hkdfExtractSha256(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = hmacSha256Local.get()!!
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        return mac.doFinal(ikm)
    }

    private fun hkdfExpandLabelSha256(secret: ByteArray, label: String, context: ByteArray, len: Int): ByteArray {
        val fullLabel = ("tls13 $label").toByteArray(Charsets.US_ASCII)
        val info = ByteArray(4 + fullLabel.size + context.size)
        info[0] = ((len ushr 8) and 0xFF).toByte()
        info[1] = (len and 0xFF).toByte()
        info[2] = (fullLabel.size and 0xFF).toByte()
        System.arraycopy(fullLabel, 0, info, 3, fullLabel.size)
        info[3 + fullLabel.size] = (context.size and 0xFF).toByte()
        if (context.isNotEmpty()) {
            System.arraycopy(context, 0, info, 4 + fullLabel.size, context.size)
        }
        val mac = hmacSha256Local.get()!!
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        val out = ByteArray(len)
        var written = 0
        var prev = EMPTY_BYTES
        var counter = 1
        while (written < len) {
            mac.reset()
            mac.update(prev)
            mac.update(info)
            mac.update(counter.toByte())
            prev = mac.doFinal()
            val copyLen = minOf(prev.size, len - written)
            System.arraycopy(prev, 0, out, written, copyLen)
            written += copyLen
            counter++
        }
        return out
    }

    private fun isGreaseValue(v: Int): Boolean =
        (v and 0x0F0F) == 0x0A0A && ((v ushr 8) == (v and 0xFF))

    private fun isBareIpLiteral(sni: String): Boolean =
        PacketCodec.parseIpv4Bytes(sni) != null || sni.contains(':')

    private fun formatJa4AlpnTag(firstAlpn: String): String {
        if (firstAlpn.isEmpty()) return "00"
        val first = firstAlpn.first()
        val last = firstAlpn.last()
        val c1 = if (isAsciiAlphaNum(first)) first else HEX_CHARS[(first.code ushr 4) and 0x0F]
        val c2 = if (isAsciiAlphaNum(last)) last else HEX_CHARS[last.code and 0x0F]
        return "$c1$c2"
    }

    private fun isAsciiAlphaNum(c: Char): Boolean =
        c in '0'..'9' || c in 'A'..'Z' || c in 'a'..'z'

    private fun buildJa4String(
        isQuic: Boolean,
        effectiveVersion: Int,
        sni: String,
        ciphers: List<Int>,
        extTypes: List<Int>,
        firstAlpn: String,
        sigAlgs: List<Int>
    ): String {
        val protoChar = if (isQuic) 'q' else 't'
        val verStr = when (effectiveVersion) {
            0x0304 -> "13"
            0x0303 -> "12"
            0x0302 -> "11"
            0x0301 -> "10"
            0x0300 -> "s3"
            0x0002 -> "s2"
            else -> "00"
        }
        val sniChar = if (sni.isNotBlank() && !isBareIpLiteral(sni)) 'd' else 'i'
        val nonGreaseCiphers = ciphers.filterNot { isGreaseValue(it) }
        val nonGreaseExts = extTypes.filterNot { isGreaseValue(it) }
        val cipherCnt = nonGreaseCiphers.size.coerceAtMost(99).toString().padStart(2, '0')
        val extCnt = nonGreaseExts.size.coerceAtMost(99).toString().padStart(2, '0')
        val alpnTag = formatJa4AlpnTag(firstAlpn)
        val ja4a = "$protoChar$verStr$sniChar$cipherCnt$extCnt$alpnTag"

        val sortedCiphersCsv = nonGreaseCiphers
            .map { "%04x".format(Locale.ROOT, it) }
            .sorted()
            .joinToString(",")
        val ja4b = if (sortedCiphersCsv.isEmpty()) "000000000000" else sha256Hex12(sortedCiphersCsv)

        val sortedExtsCsv = nonGreaseExts
            .filter { it != 0x0000 && it != 0x0010 }
            .map { "%04x".format(Locale.ROOT, it) }
            .sorted()
            .joinToString(",")
        val sigAlgsCsv = sigAlgs
            .map { "%04x".format(Locale.ROOT, it) }
            .joinToString(",")
        val ja4cInput = when {
            sortedExtsCsv.isNotEmpty() && sigAlgsCsv.isNotEmpty() -> "${sortedExtsCsv}_$sigAlgsCsv"
            sortedExtsCsv.isNotEmpty() -> sortedExtsCsv
            sigAlgsCsv.isNotEmpty() -> "_$sigAlgsCsv"
            else -> ""
        }
        val ja4c = if (ja4cInput.isEmpty()) "000000000000" else sha256Hex12(ja4cInput)
        return "${ja4a}_${ja4b}_${ja4c}"
    }

    private fun sha256Hex12(input: String): String {
        val digest = sha256Local.get()!!.apply { reset() }.digest(input.toByteArray(Charsets.US_ASCII))
        val sb = StringBuilder(12)
        for (i in 0 until 6) {
            val b = digest[i].toInt() and 0xFF
            sb.append(HEX_CHARS[b ushr 4])
            sb.append(HEX_CHARS[b and 0x0F])
        }
        return sb.toString()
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
        if (HTTP_CLEARTEXT_CRED_REGEX.containsMatchIn(text)) {
            cleartextAuth = true
        }
        return HttpInspection(method, uri, host, ua, cleartextAuth)
    }

    /**
     * Extracts one 2-byte length-prefixed DNS-over-TCP message (RFC 1035 §4.2.2).
     * Returns `(dnsWireMessage, totalBytesConsumed)` or `null` when incomplete/invalid.
     */
    fun extractDnsTcpFrame(buf: ByteArray, offset: Int = 0, length: Int = buf.size): Pair<ByteArray, Int>? {
        if (offset < 0 || length < 14 || offset > buf.size - length) return null
        val msgLen = PacketCodec.readU16(buf, offset)
        if (msgLen < 12 || 2 + msgLen > length) return null
        return buf.copyOfRange(offset + 2, offset + 2 + msgLen) to (2 + msgLen)
    }

    fun frameDnsTcpMessage(dnsWire: ByteArray): ByteArray {
        val out = ByteArray(2 + dnsWire.size)
        PacketCodec.writeU16(out, 0, dnsWire.size)
        System.arraycopy(dnsWire, 0, out, 2, dnsWire.size)
        return out
    }

    fun parseDnsTcpMessages(data: ByteArray, offset: Int = 0, length: Int = data.size): List<DnsInspection> {
        if (offset < 0 || length < 14 || offset > data.size - length) return emptyList()
        val results = ArrayList<DnsInspection>(2)
        var pos = offset
        val end = offset + length
        while (pos + 2 < end) {
            val frame = extractDnsTcpFrame(data, pos, end - pos) ?: break
            parseDnsPacket(frame.first)?.let { results += it }
            pos += frame.second
        }
        return results
    }

    fun parseDnsPacket(data: ByteArray): DnsInspection? {
        if (data.size < 12) return null
        val txId = PacketCodec.readU16(data, 0)
        val flags = PacketCodec.readU16(data, 2)
        val isResponse = (flags and 0x8000) != 0
        val isTruncated = (flags and 0x0200) != 0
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
        val answerCnames = mutableListOf<String>()
        val rCode = flags and 0x000F
        var minTtl = Long.MAX_VALUE
        if (isResponse && anCount in 1..64) {
            for (i in 0 until anCount) {
                if (pos >= data.size) break
                val ansName = readDnsName(data, pos) ?: break
                pos = ansName.second
                if (pos + 10 > data.size) break
                val rType = PacketCodec.readU16(data, pos)
                val ttl = PacketCodec.readU32(data, pos + 4)
                val rdLen = PacketCodec.readU16(data, pos + 8)
                pos += 10
                if (pos + rdLen > data.size) break
                val rdataEnd = pos + rdLen
                when (rType) {
                    1 -> if (rdLen == 4) { // A record
                        answerIps += PacketCodec.formatIpv4(data.copyOfRange(pos, pos + 4))
                        if (ttl < minTtl) minTtl = ttl
                    }
                    28 -> if (rdLen == 16) { // AAAA record (RFC 5952 compressed IPv6)
                        answerIps += formatIpv6(data, pos)
                        if (ttl < minTtl) minTtl = ttl
                    }
                    5 -> if (rdLen >= 1) { // CNAME record
                        readDnsName(data, pos)?.first?.takeIf { it.isNotBlank() }?.let { answerCnames += it }
                        if (ttl < minTtl) minTtl = ttl
                    }
                    64, 65 -> if (rdLen >= 3) { // SVCB / HTTPS (RFC 9460)
                        val svcPriority = PacketCodec.readU16(data, pos)
                        val targetRes = readDnsName(data, pos + 2)
                        if (targetRes != null && targetRes.second <= rdataEnd) {
                            if (svcPriority == 0 && targetRes.first.isNotBlank()) {
                                answerCnames += targetRes.first
                            }
                            var p = targetRes.second
                            while (p + 4 <= rdataEnd) {
                                val paramKey = PacketCodec.readU16(data, p)
                                val paramLen = PacketCodec.readU16(data, p + 2)
                                p += 4
                                if (p + paramLen > rdataEnd) break
                                when (paramKey) {
                                    4 -> if (paramLen >= 4 && paramLen % 4 == 0) { // ipv4hint
                                        var ipOff = p
                                        while (ipOff + 4 <= p + paramLen) {
                                            answerIps += PacketCodec.formatIpv4(data.copyOfRange(ipOff, ipOff + 4))
                                            ipOff += 4
                                        }
                                    }
                                    6 -> if (paramLen >= 16 && paramLen % 16 == 0) { // ipv6hint
                                        var ipOff = p
                                        while (ipOff + 16 <= p + paramLen) {
                                            answerIps += formatIpv6(data, ipOff)
                                            ipOff += 16
                                        }
                                    }
                                }
                                p += paramLen
                            }
                        }
                        if (ttl < minTtl) minTtl = ttl
                    }
                }
                pos = rdataEnd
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
            suspectedTunneling = suspectedTunneling,
            answerCnames = answerCnames,
            rCode = rCode,
            isTruncated = isTruncated,
            minTtlSeconds = if (minTtl == Long.MAX_VALUE) 0L else minTtl
        )
    }

    fun formatIpv6(bytes: ByteArray, offset: Int = 0): String {
        if (offset < 0 || offset + 16 > bytes.size) return "::"
        val groups = IntArray(8) { i ->
            ((bytes[offset + i * 2].toInt() and 0xFF) shl 8) or
                (bytes[offset + i * 2 + 1].toInt() and 0xFF)
        }
        var bestStart = -1
        var bestLen = 1
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (curStart < 0) curStart = i
                curLen++
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        val sb = StringBuilder(39)
        var i = 0
        while (i < 8) {
            if (bestStart >= 0 && i == bestStart) {
                sb.append("::")
                i += bestLen
                continue
            }
            if (sb.isNotEmpty() && sb.last() != ':') {
                sb.append(':')
            }
            sb.append(Integer.toHexString(groups[i]))
            i++
        }
        return sb.toString()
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

    private val HEX_CHARS = "0123456789abcdef".toCharArray()
    private val HTTP_METHODS = setOf("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT")
    private val HTTP_METHOD_PREFIXES = listOf("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ")
    private val EMPTY_BYTES = ByteArray(0)
    private val HTTP_CLEARTEXT_CRED_REGEX = Regex("""(?i)(?:^|[&?;\s,"'{])(?:password|passwd|api_key)["']?\s*[:=]""")
    private val QUIC_V1_INITIAL_SALT = byteArrayOf(
        0x38, 0x76, 0x2c, 0xf7.toByte(), 0xf5.toByte(), 0x59, 0x34, 0xb3.toByte(),
        0x4d, 0x17, 0x9a.toByte(), 0xe6.toByte(), 0xa4.toByte(), 0xc8.toByte(), 0x0c, 0xad.toByte(),
        0xcc.toByte(), 0xbb.toByte(), 0x7f, 0x0a
    )
    private val QUIC_V2_INITIAL_SALT = byteArrayOf(
        0x0d, 0xed.toByte(), 0xe3.toByte(), 0xde.toByte(), 0xf7.toByte(), 0x00, 0xa6.toByte(), 0xdb.toByte(),
        0x81.toByte(), 0x93.toByte(), 0x81.toByte(), 0xbe.toByte(), 0x6e, 0x26, 0x9d.toByte(), 0xcb.toByte(),
        0xf9.toByte(), 0xbd.toByte(), 0x2e, 0xd9.toByte()
    )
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
