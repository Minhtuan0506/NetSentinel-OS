package com.lanwan.sentinel.engine.dpi

import java.net.InetAddress

/**
 * Pure-Kotlin IPv4 / TCP / UDP binary parser, builder, and RFC 1071 checksum engine.
 */
object PacketCodec {

    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10
    const val TCP_URG = 0x20

    data class Ipv4Packet(
        val ihlBytes: Int,
        val totalLength: Int,
        val identification: Int,
        val ttl: Int,
        val protocol: Int,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val srcIp: String,
        val dstIp: String,
        val payloadOffset: Int,
        val payloadLength: Int,
        val fragmentOffset: Int = 0,
        val moreFragments: Boolean = false
    )

    data class TcpSegment(
        val srcPort: Int,
        val dstPort: Int,
        val seqNum: Long,
        val ackNum: Long,
        val headerLength: Int,
        val flags: Int,
        val windowSize: Int,
        val payloadOffset: Int,
        val payloadLength: Int
    ) {
        val isSyn: Boolean get() = (flags and TCP_SYN) != 0
        val isAck: Boolean get() = (flags and TCP_ACK) != 0
        val isFin: Boolean get() = (flags and TCP_FIN) != 0
        val isRst: Boolean get() = (flags and TCP_RST) != 0
        val isPsh: Boolean get() = (flags and TCP_PSH) != 0

        fun flagsText(): String {
            val sb = StringBuilder()
            if (isSyn) sb.append("SYN ")
            if (isAck) sb.append("ACK ")
            if (isPsh) sb.append("PSH ")
            if (isFin) sb.append("FIN ")
            if (isRst) sb.append("RST ")
            if ((flags and TCP_URG) != 0) sb.append("URG ")
            return sb.toString().trim()
        }
    }

    data class UdpDatagram(
        val srcPort: Int,
        val dstPort: Int,
        val udpLength: Int,
        val payloadOffset: Int,
        val payloadLength: Int
    )

    fun parseIpv4(raw: ByteArray, length: Int = raw.size): Ipv4Packet? {
        if (length < 20 || length > raw.size) return null
        val verIhl = raw[0].toInt() and 0xFF
        val version = verIhl ushr 4
        if (version != 4) return null
        val ihlBytes = (verIhl and 0x0F) * 4
        if (ihlBytes < 20 || ihlBytes > length) return null

        val declaredTotalLen = readU16(raw, 2)
        if (declaredTotalLen < ihlBytes || declaredTotalLen > length) return null

        val id = readU16(raw, 4)
        val flagsFrag = readU16(raw, 6)
        val moreFragments = (flagsFrag and 0x2000) != 0
        val fragOff = (flagsFrag and 0x1FFF) * 8
        val ttl = raw[8].toInt() and 0xFF
        val protocol = raw[9].toInt() and 0xFF
        val srcBytes = raw.copyOfRange(12, 16)
        val dstBytes = raw.copyOfRange(16, 20)
        return Ipv4Packet(
            ihlBytes = ihlBytes,
            totalLength = declaredTotalLen,
            identification = id,
            ttl = ttl,
            protocol = protocol,
            srcIpBytes = srcBytes,
            dstIpBytes = dstBytes,
            srcIp = formatIpv4(srcBytes),
            dstIp = formatIpv4(dstBytes),
            payloadOffset = ihlBytes,
            payloadLength = declaredTotalLen - ihlBytes,
            fragmentOffset = fragOff,
            moreFragments = moreFragments
        )
    }

    fun parseTcp(raw: ByteArray, ip: Ipv4Packet): TcpSegment? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        val off = ip.payloadOffset
        if (off < 0 || ip.payloadLength < 20 || off > raw.size - ip.payloadLength) return null
        val srcPort = readU16(raw, off)
        val dstPort = readU16(raw, off + 2)
        val seq = readU32(raw, off + 4)
        val ack = readU32(raw, off + 8)
        val dataOffBytes = ((raw[off + 12].toInt() ushr 4) and 0x0F) * 4
        if (dataOffBytes < 20 || dataOffBytes > ip.payloadLength) return null
        val flags = raw[off + 13].toInt() and 0xFF
        val win = readU16(raw, off + 14)
        return TcpSegment(
            srcPort = srcPort,
            dstPort = dstPort,
            seqNum = seq,
            ackNum = ack,
            headerLength = dataOffBytes,
            flags = flags,
            windowSize = win,
            payloadOffset = off + dataOffBytes,
            payloadLength = ip.payloadLength - dataOffBytes
        )
    }

    fun parseUdp(raw: ByteArray, ip: Ipv4Packet): UdpDatagram? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        val off = ip.payloadOffset
        if (off < 0 || ip.payloadLength < 8 || off > raw.size - ip.payloadLength) return null
        val srcPort = readU16(raw, off)
        val dstPort = readU16(raw, off + 2)
        val declaredUdpLen = readU16(raw, off + 4)
        if (declaredUdpLen < 8 || declaredUdpLen > ip.payloadLength) return null
        return UdpDatagram(
            srcPort = srcPort,
            dstPort = dstPort,
            udpLength = declaredUdpLen,
            payloadOffset = off + 8,
            payloadLength = declaredUdpLen - 8
        )
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray,
        payloadLen: Int = payload.size,
        id: Int = 0
    ): ByteArray {
        require(srcIp.size >= 4 && dstIp.size >= 4) { "IPv4 addresses must be 4 bytes" }
        require(payloadLen >= 0 && payloadLen <= payload.size) { "Invalid UDP payloadLen: $payloadLen" }
        val udpLen = 8 + payloadLen
        val totalLen = 20 + udpLen
        require(totalLen <= 65535) { "IPv4 UDP packet total length exceeds 65535: $totalLen" }
        val pkt = ByteArray(totalLen)

        // IPv4 Header (20 bytes)
        pkt[0] = 0x45
        pkt[1] = 0x00
        writeU16(pkt, 2, totalLen)
        writeU16(pkt, 4, id and 0xFFFF)
        pkt[6] = 0x40 // DF
        pkt[7] = 0x00
        pkt[8] = 64 // TTL
        pkt[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        val ipCsum = computeChecksum(pkt, 0, 20)
        writeU16(pkt, 10, ipCsum)

        // UDP Header (8 bytes)
        writeU16(pkt, 20, srcPort)
        writeU16(pkt, 22, dstPort)
        writeU16(pkt, 24, udpLen)
        writeU16(pkt, 26, 0)
        if (payloadLen > 0) {
            System.arraycopy(payload, 0, pkt, 28, payloadLen)
        }
        val udpCsum = computeTransportChecksum(srcIp, dstIp, PROTO_UDP, pkt, 20, udpLen)
        writeU16(pkt, 26, if (udpCsum == 0) 0xFFFF else udpCsum)
        return pkt
    }

    fun buildIpv4TcpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLen: Int = payload.size,
        mssOption: Int? = null,
        id: Int = 0
    ): ByteArray {
        require(srcIp.size >= 4 && dstIp.size >= 4) { "IPv4 addresses must be 4 bytes" }
        require(payloadOffset >= 0 && payloadLen >= 0 && payloadOffset <= payload.size - payloadLen) {
            "Invalid TCP payload slice: offset=$payloadOffset len=$payloadLen size=${payload.size}"
        }
        val tcpHeaderLen = if (mssOption != null) 24 else 20
        val tcpLen = tcpHeaderLen + payloadLen
        val totalLen = 20 + tcpLen
        require(totalLen <= 65535) { "IPv4 TCP packet total length exceeds 65535: $totalLen" }
        val pkt = ByteArray(totalLen)

        // IPv4 Header
        pkt[0] = 0x45
        pkt[1] = 0x00
        writeU16(pkt, 2, totalLen)
        writeU16(pkt, 4, id and 0xFFFF)
        pkt[6] = 0x40
        pkt[7] = 0x00
        pkt[8] = 64
        pkt[9] = PROTO_TCP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        writeU16(pkt, 10, computeChecksum(pkt, 0, 20))

        // TCP Header
        writeU16(pkt, 20, srcPort)
        writeU16(pkt, 22, dstPort)
        writeU32(pkt, 24, seqNum)
        writeU32(pkt, 28, ackNum)
        pkt[32] = ((tcpHeaderLen / 4) shl 4).toByte()
        pkt[33] = (flags and 0xFF).toByte()
        writeU16(pkt, 34, windowSize.coerceIn(0, 65535))
        writeU16(pkt, 36, 0) // checksum placeholder
        writeU16(pkt, 38, 0) // urgent pointer

        if (mssOption != null) {
            pkt[40] = 0x02 // Kind: MSS
            pkt[41] = 0x04 // Length: 4
            writeU16(pkt, 42, mssOption)
        }

        if (payloadLen > 0) {
            System.arraycopy(payload, payloadOffset, pkt, 20 + tcpHeaderLen, payloadLen)
        }
        val tcpCsum = computeTransportChecksum(srcIp, dstIp, PROTO_TCP, pkt, 20, tcpLen)
        writeU16(pkt, 36, tcpCsum)
        return pkt
    }

    fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun computeTransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        buf: ByteArray,
        offset: Int,
        length: Int
    ): Int {
        var sum = 0L
        // Pseudo-header: srcIp (4) + dstIp (4) + proto (2) + length (2)
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += protocol and 0xFF
        sum += length and 0xFFFF

        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun readU16(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    fun readU32(buf: ByteArray, off: Int): Long =
        ((buf[off].toLong() and 0xFF) shl 24) or
            ((buf[off + 1].toLong() and 0xFF) shl 16) or
            ((buf[off + 2].toLong() and 0xFF) shl 8) or
            (buf[off + 3].toLong() and 0xFF)

    fun writeU16(buf: ByteArray, off: Int, value: Int) {
        buf[off] = ((value ushr 8) and 0xFF).toByte()
        buf[off + 1] = (value and 0xFF).toByte()
    }

    fun writeU32(buf: ByteArray, off: Int, value: Long) {
        buf[off] = ((value ushr 24) and 0xFF).toByte()
        buf[off + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[off + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[off + 3] = (value and 0xFF).toByte()
    }

    fun formatIpv4(bytes: ByteArray): String {
        if (bytes.size < 4) return "0.0.0.0"
        return "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"
    }

    fun parseIpv4Bytes(ip: String): ByteArray? {
        val parts = ip.trim().split(".")
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0..3) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            var v = 0
            for (c in part) {
                if (c !in '0'..'9') return null
                v = v * 10 + (c - '0')
            }
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    fun isPrivateOrLanIp(ip: String): Boolean {
        val b = parseIpv4Bytes(ip) ?: return false
        val a = b[0].toInt() and 0xFF
        val c = b[1].toInt() and 0xFF
        return a == 0 ||
            a == 10 ||
            (a == 172 && c in 16..31) ||
            (a == 192 && c == 168) ||
            (a == 169 && c == 254) ||
            a == 127 ||
            (a in 224..255)
    }

    /**
     * Strict LAN unicast IPv4 check for SSRF guards (SSDP/UPnP/Smart TV HTTP):
     * allows ONLY RFC1918 + RFC3927 link-local, rejecting loopback 127.0.0.0/8, 0.0.0.0/8 & multicast/broadcast.
     */
    fun isLanNonLoopbackIp(ip: String): Boolean {
        val b = parseIpv4Bytes(ip) ?: return false
        val a = b[0].toInt() and 0xFF
        val c = b[1].toInt() and 0xFF
        return a == 10 ||
            (a == 172 && c in 16..31) ||
            (a == 192 && c == 168) ||
            (a == 169 && c == 254)
    }

    fun formatHexDump(data: ByteArray, offset: Int = 0, length: Int = data.size, maxBytes: Int = 96): String {
        if (offset < 0 || offset >= data.size || length <= 0 || maxBytes <= 0) return ""
        val count = minOf(length, maxBytes, data.size - offset)
        if (count <= 0) return ""
        val sb = StringBuilder()
        var row = 0
        while (row < count) {
            val rowEnd = minOf(row + 16, count)
            sb.append(String.format("%04X  ", row))
            for (i in row until row + 16) {
                if (i < rowEnd) {
                    sb.append(String.format("%02X ", data[offset + i].toInt() and 0xFF))
                } else {
                    sb.append("   ")
                }
            }
            sb.append(" ")
            for (i in row until rowEnd) {
                val ch = data[offset + i].toInt() and 0xFF
                sb.append(if (ch in 32..126) ch.toChar() else '.')
            }
            if (rowEnd < count) sb.append('\n')
            row += 16
        }
        return sb.toString()
    }

    fun inetAddressOf(bytes: ByteArray): InetAddress = InetAddress.getByAddress(bytes)
}
