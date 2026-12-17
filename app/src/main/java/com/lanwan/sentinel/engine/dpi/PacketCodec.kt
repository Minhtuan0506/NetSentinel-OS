package com.lanwan.sentinel.engine.dpi

import java.net.InetAddress

/**
 * Pure-Kotlin IPv4 / IPv6 / TCP / UDP / ICMP binary parser, builder, fragmenter,
 * and RFC 1071 / 2460 / 8200 checksum engine.
 */
object PacketCodec {

    const val PROTO_IPV6_HOPOPT = 0
    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val PROTO_IPV6_ROUTING = 43
    const val PROTO_IPV6_FRAG = 44
    const val PROTO_IPV6_ESP = 50
    const val PROTO_IPV6_AH = 51
    const val PROTO_ICMPV6 = 58
    const val PROTO_IPV6_NO_NEXT = 59
    const val PROTO_IPV6_DSTOPTS = 60

    const val ICMPV4_ECHO_REPLY = 0
    const val ICMPV4_ECHO_REQUEST = 8
    const val ICMPV6_ECHO_REQUEST = 128
    const val ICMPV6_ECHO_REPLY = 129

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

    data class Ipv6Packet(
        val trafficClass: Int,
        val flowLabel: Int,
        val totalLength: Int,
        val nextHeader: Int,
        val hopLimit: Int,
        val srcIpBytes: ByteArray,
        val dstIpBytes: ByteArray,
        val srcIp: String,
        val dstIp: String,
        val payloadOffset: Int,
        val payloadLength: Int,
        val fragmentOffset: Int = 0,
        val moreFragments: Boolean = false,
        val fragmentId: Long = 0L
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
        val payloadLength: Int,
        val mssOption: Int? = null,
        val windowScaleOption: Int? = null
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

    data class IcmpPacket(
        val type: Int,
        val code: Int,
        val checksum: Int,
        val identifier: Int,
        val sequence: Int,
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

    fun parseIpv6Packet(buf: ByteArray, length: Int = buf.size): Ipv6Packet? {
        if (length < 40 || length > buf.size) return null
        val version = (buf[0].toInt() ushr 4) and 0x0F
        if (version != 6) return null
        val trafficClass = ((buf[0].toInt() and 0x0F) shl 4) or ((buf[1].toInt() ushr 4) and 0x0F)
        val flowLabel = ((buf[1].toInt() and 0x0F) shl 16) or readU16(buf, 2)
        val declaredPayloadLen = readU16(buf, 4)
        val totalLen = 40 + declaredPayloadLen
        if (totalLen > length) return null

        var nextHeader = buf[6].toInt() and 0xFF
        val hopLimit = buf[7].toInt() and 0xFF
        val srcBytes = buf.copyOfRange(8, 24)
        val dstBytes = buf.copyOfRange(24, 40)

        var off = 40
        var fragOffset = 0
        var moreFragments = false
        var fragId = 0L
        var sawFragHeader = false
        var extCount = 0

        while (extCount < 8 && off < totalLen) {
            when (nextHeader) {
                PROTO_IPV6_HOPOPT, PROTO_IPV6_ROUTING, PROTO_IPV6_DSTOPTS -> {
                    if (off + 2 > totalLen) return null
                    val extLen = ((buf[off + 1].toInt() and 0xFF) + 1) * 8
                    if (off + extLen > totalLen) return null
                    nextHeader = buf[off].toInt() and 0xFF
                    off += extLen
                    extCount++
                }
                PROTO_IPV6_AH -> {
                    // RFC 4302 §2.2: AH Payload Len is in 32-bit words minus 2 (min total 12 bytes)
                    if (off + 2 > totalLen) return null
                    val extLen = ((buf[off + 1].toInt() and 0xFF) + 2) * 4
                    if (extLen < 12 || off + extLen > totalLen) return null
                    nextHeader = buf[off].toInt() and 0xFF
                    off += extLen
                    extCount++
                }
                PROTO_IPV6_ESP, PROTO_IPV6_NO_NEXT -> break
                PROTO_IPV6_FRAG -> {
                    if (sawFragHeader || off + 8 > totalLen) return null
                    sawFragHeader = true
                    val fragNext = buf[off].toInt() and 0xFF
                    val offFlags = readU16(buf, off + 2)
                    fragOffset = offFlags and 0xFFF8
                    moreFragments = (offFlags and 0x0001) != 0
                    fragId = readU32(buf, off + 4)
                    nextHeader = fragNext
                    off += 8
                    extCount++
                }
                else -> break
            }
        }

        return Ipv6Packet(
            trafficClass = trafficClass,
            flowLabel = flowLabel,
            totalLength = totalLen,
            nextHeader = nextHeader,
            hopLimit = hopLimit,
            srcIpBytes = srcBytes,
            dstIpBytes = dstBytes,
            srcIp = formatIpv6(srcBytes, 0),
            dstIp = formatIpv6(dstBytes, 0),
            payloadOffset = off,
            payloadLength = (totalLen - off).coerceAtLeast(0),
            fragmentOffset = fragOffset,
            moreFragments = moreFragments,
            fragmentId = fragId
        )
    }

    fun parseTcp(raw: ByteArray, ip: Ipv4Packet): TcpSegment? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        return parseTcpSlice(raw, ip.payloadOffset, ip.payloadLength)
    }

    fun parseTcp(raw: ByteArray, ip: Ipv6Packet): TcpSegment? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        return parseTcpSlice(raw, ip.payloadOffset, ip.payloadLength)
    }

    private fun parseTcpSlice(raw: ByteArray, off: Int, payloadLength: Int): TcpSegment? {
        if (off < 0 || payloadLength < 20 || off > raw.size - payloadLength) return null
        val srcPort = readU16(raw, off)
        val dstPort = readU16(raw, off + 2)
        val seq = readU32(raw, off + 4)
        val ack = readU32(raw, off + 8)
        val dataOffBytes = ((raw[off + 12].toInt() ushr 4) and 0x0F) * 4
        if (dataOffBytes < 20 || dataOffBytes > payloadLength) return null
        val flags = raw[off + 13].toInt() and 0xFF
        val win = readU16(raw, off + 14)

        var mssOpt: Int? = null
        var wscaleOpt: Int? = null
        if (dataOffBytes > 20) {
            var optPos = off + 20
            val optEnd = off + dataOffBytes
            while (optPos < optEnd) {
                val kind = raw[optPos].toInt() and 0xFF
                if (kind == 0) break
                if (kind == 1) {
                    optPos++
                    continue
                }
                if (optPos + 1 >= optEnd) break
                val optLen = raw[optPos + 1].toInt() and 0xFF
                if (optLen < 2 || optPos + optLen > optEnd) break
                if (kind == 2 && optLen == 4) {
                    mssOpt = readU16(raw, optPos + 2)
                } else if (kind == 3 && optLen == 3) {
                    wscaleOpt = (raw[optPos + 2].toInt() and 0xFF).coerceAtMost(14)
                }
                optPos += optLen
            }
        }

        return TcpSegment(
            srcPort = srcPort,
            dstPort = dstPort,
            seqNum = seq,
            ackNum = ack,
            headerLength = dataOffBytes,
            flags = flags,
            windowSize = win,
            payloadOffset = off + dataOffBytes,
            payloadLength = payloadLength - dataOffBytes,
            mssOption = mssOpt,
            windowScaleOption = wscaleOpt
        )
    }

    fun parseUdp(raw: ByteArray, ip: Ipv4Packet): UdpDatagram? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        return parseUdpSlice(raw, ip.payloadOffset, ip.payloadLength)
    }

    fun parseUdp(raw: ByteArray, ip: Ipv6Packet): UdpDatagram? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        return parseUdpSlice(raw, ip.payloadOffset, ip.payloadLength)
    }

    private fun parseUdpSlice(raw: ByteArray, off: Int, payloadLength: Int): UdpDatagram? {
        if (off < 0 || payloadLength < 8 || off > raw.size - payloadLength) return null
        val srcPort = readU16(raw, off)
        val dstPort = readU16(raw, off + 2)
        val declaredUdpLen = readU16(raw, off + 4)
        if (declaredUdpLen < 8 || declaredUdpLen > payloadLength) return null
        return UdpDatagram(
            srcPort = srcPort,
            dstPort = dstPort,
            udpLength = declaredUdpLen,
            payloadOffset = off + 8,
            payloadLength = declaredUdpLen - 8
        )
    }

    fun parseIcmp(raw: ByteArray, ip: Ipv4Packet): IcmpPacket? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        return parseIcmpSlice(raw, ip.payloadOffset, ip.payloadLength)
    }

    fun parseIcmpv6(raw: ByteArray, ip: Ipv6Packet): IcmpPacket? {
        if (ip.fragmentOffset > 0 || ip.moreFragments) return null
        return parseIcmpSlice(raw, ip.payloadOffset, ip.payloadLength)
    }

    private fun parseIcmpSlice(raw: ByteArray, off: Int, payloadLength: Int): IcmpPacket? {
        if (off < 0 || payloadLength < 8 || off > raw.size - payloadLength) return null
        return IcmpPacket(
            type = raw[off].toInt() and 0xFF,
            code = raw[off + 1].toInt() and 0xFF,
            checksum = readU16(raw, off + 2),
            identifier = readU16(raw, off + 4),
            sequence = readU16(raw, off + 6),
            payloadOffset = off + 8,
            payloadLength = payloadLength - 8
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

        writeIpv4Header(pkt, totalLen, id, PROTO_UDP, srcIp, dstIp, dontFragment = true, fragOffsetUnits = 0, moreFragments = false)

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

    fun buildIpv6UdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray,
        payloadLen: Int = payload.size,
        hopLimit: Int = 64,
        flowLabel: Int = 0
    ): ByteArray {
        require(srcIp.size >= 16 && dstIp.size >= 16) { "IPv6 addresses must be 16 bytes" }
        require(payloadLen >= 0 && payloadLen <= payload.size) { "Invalid IPv6 UDP payloadLen: $payloadLen" }
        val udpLen = 8 + payloadLen
        require(udpLen <= 65535) { "IPv6 UDP payload length exceeds 65535: $udpLen" }
        val pkt = ByteArray(40 + udpLen)

        writeIpv6Header(pkt, udpLen, PROTO_UDP, hopLimit, flowLabel, srcIp, dstIp)

        writeU16(pkt, 40, srcPort)
        writeU16(pkt, 42, dstPort)
        writeU16(pkt, 44, udpLen)
        writeU16(pkt, 46, 0)
        if (payloadLen > 0) {
            System.arraycopy(payload, 0, pkt, 48, payloadLen)
        }
        val csum = computeIpv6TransportChecksum(srcIp, dstIp, PROTO_UDP, pkt, 40, udpLen)
        writeU16(pkt, 46, if (csum == 0) 0xFFFF else csum)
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
        id: Int = 0,
        windowScaleOption: Int? = null
    ): ByteArray {
        require(srcIp.size >= 4 && dstIp.size >= 4) { "IPv4 addresses must be 4 bytes" }
        require(payloadOffset >= 0 && payloadLen >= 0 && payloadOffset <= payload.size - payloadLen) {
            "Invalid TCP payload slice: offset=$payloadOffset len=$payloadLen size=${payload.size}"
        }
        val tcpHeaderLen = computeTcpHeaderLen(mssOption, windowScaleOption)
        val tcpLen = tcpHeaderLen + payloadLen
        val totalLen = 20 + tcpLen
        require(totalLen <= 65535) { "IPv4 TCP packet total length exceeds 65535: $totalLen" }
        val pkt = ByteArray(totalLen)

        writeIpv4Header(pkt, totalLen, id, PROTO_TCP, srcIp, dstIp, dontFragment = true, fragOffsetUnits = 0, moreFragments = false)
        writeTcpHeaderAndPayload(
            pkt, tcpOffset = 20, tcpHeaderLen = tcpHeaderLen,
            srcPort = srcPort, dstPort = dstPort, seqNum = seqNum, ackNum = ackNum,
            flags = flags, windowSize = windowSize,
            payload = payload, payloadOffset = payloadOffset, payloadLen = payloadLen,
            mssOption = mssOption, windowScaleOption = windowScaleOption
        )
        val tcpCsum = computeTransportChecksum(srcIp, dstIp, PROTO_TCP, pkt, 20, tcpLen)
        writeU16(pkt, 36, tcpCsum)
        return pkt
    }

    fun buildIpv6TcpPacket(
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
        windowScaleOption: Int? = null,
        hopLimit: Int = 64,
        flowLabel: Int = 0
    ): ByteArray {
        require(srcIp.size >= 16 && dstIp.size >= 16) { "IPv6 addresses must be 16 bytes" }
        require(payloadOffset >= 0 && payloadLen >= 0 && payloadOffset <= payload.size - payloadLen) {
            "Invalid IPv6 TCP payload slice: offset=$payloadOffset len=$payloadLen size=${payload.size}"
        }
        val tcpHeaderLen = computeTcpHeaderLen(mssOption, windowScaleOption)
        val tcpLen = tcpHeaderLen + payloadLen
        require(tcpLen <= 65535) { "IPv6 TCP length exceeds 65535: $tcpLen" }
        val pkt = ByteArray(40 + tcpLen)

        writeIpv6Header(pkt, tcpLen, PROTO_TCP, hopLimit, flowLabel, srcIp, dstIp)
        writeTcpHeaderAndPayload(
            pkt, tcpOffset = 40, tcpHeaderLen = tcpHeaderLen,
            srcPort = srcPort, dstPort = dstPort, seqNum = seqNum, ackNum = ackNum,
            flags = flags, windowSize = windowSize,
            payload = payload, payloadOffset = payloadOffset, payloadLen = payloadLen,
            mssOption = mssOption, windowScaleOption = windowScaleOption
        )
        val tcpCsum = computeIpv6TransportChecksum(srcIp, dstIp, PROTO_TCP, pkt, 40, tcpLen)
        writeU16(pkt, 56, tcpCsum)
        return pkt
    }

    fun buildIpv4IcmpEchoReply(
        srcIp: ByteArray,
        dstIp: ByteArray,
        identifier: Int,
        sequence: Int,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLen: Int = payload.size,
        id: Int = 0,
        ttl: Int = 64
    ): ByteArray {
        require(srcIp.size >= 4 && dstIp.size >= 4) { "IPv4 addresses must be 4 bytes" }
        require(payloadOffset >= 0 && payloadLen >= 0 && payloadOffset <= payload.size - payloadLen) {
            "Invalid ICMP payload slice"
        }
        val icmpLen = 8 + payloadLen
        val totalLen = 20 + icmpLen
        require(totalLen <= 65535) { "ICMPv4 total length exceeds 65535" }
        val pkt = ByteArray(totalLen)
        writeIpv4Header(pkt, totalLen, id, PROTO_ICMP, srcIp, dstIp, dontFragment = true, fragOffsetUnits = 0, moreFragments = false, ttl = ttl)
        pkt[20] = ICMPV4_ECHO_REPLY.toByte()
        pkt[21] = 0
        writeU16(pkt, 22, 0)
        writeU16(pkt, 24, identifier)
        writeU16(pkt, 26, sequence)
        if (payloadLen > 0) {
            System.arraycopy(payload, payloadOffset, pkt, 28, payloadLen)
        }
        val icmpCsum = computeChecksum(pkt, 20, icmpLen)
        writeU16(pkt, 22, icmpCsum)
        return pkt
    }

    fun buildIpv6IcmpEchoReply(
        srcIp: ByteArray,
        dstIp: ByteArray,
        identifier: Int,
        sequence: Int,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLen: Int = payload.size,
        hopLimit: Int = 64,
        flowLabel: Int = 0
    ): ByteArray {
        require(srcIp.size >= 16 && dstIp.size >= 16) { "IPv6 addresses must be 16 bytes" }
        require(payloadOffset >= 0 && payloadLen >= 0 && payloadOffset <= payload.size - payloadLen) {
            "Invalid ICMPv6 payload slice"
        }
        val icmpLen = 8 + payloadLen
        require(icmpLen <= 65535) { "ICMPv6 length exceeds 65535" }
        val pkt = ByteArray(40 + icmpLen)
        writeIpv6Header(pkt, icmpLen, PROTO_ICMPV6, hopLimit, flowLabel, srcIp, dstIp)
        pkt[40] = ICMPV6_ECHO_REPLY.toByte()
        pkt[41] = 0
        writeU16(pkt, 42, 0)
        writeU16(pkt, 44, identifier)
        writeU16(pkt, 46, sequence)
        if (payloadLen > 0) {
            System.arraycopy(payload, payloadOffset, pkt, 48, payloadLen)
        }
        val icmpCsum = computeIpv6TransportChecksum(srcIp, dstIp, PROTO_ICMPV6, pkt, 40, icmpLen)
        writeU16(pkt, 42, icmpCsum)
        return pkt
    }

    fun fragmentIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        mtu: Int = 1500,
        id: Int = 0
    ): List<ByteArray> {
        require(srcIp.size >= 4 && dstIp.size >= 4) { "IPv4 addresses must be 4 bytes" }
        require(mtu >= 68) { "IPv4 MTU must be >= 68" }
        val maxSinglePayload = mtu - 28
        if (payload.size <= maxSinglePayload) {
            return listOf(buildIpv4UdpPacket(srcIp, srcPort, dstIp, dstPort, payload, payload.size, id))
        }
        val udpLen = 8 + payload.size
        require(20 + udpLen <= 65535) { "IPv4 UDP packet exceeds max IP length" }
        val udpBytes = ByteArray(udpLen)
        writeU16(udpBytes, 0, srcPort)
        writeU16(udpBytes, 2, dstPort)
        writeU16(udpBytes, 4, udpLen)
        writeU16(udpBytes, 6, 0)
        System.arraycopy(payload, 0, udpBytes, 8, payload.size)
        val udpCsum = computeTransportChecksum(srcIp, dstIp, PROTO_UDP, udpBytes, 0, udpLen)
        writeU16(udpBytes, 6, if (udpCsum == 0) 0xFFFF else udpCsum)

        val maxFragPayload = ((mtu - 20) / 8) * 8
        require(maxFragPayload >= 8) { "MTU too small for IPv4 fragmentation" }
        val fragments = ArrayList<ByteArray>((udpLen + maxFragPayload - 1) / maxFragPayload)
        var offset = 0
        while (offset < udpLen) {
            val fragLen = minOf(maxFragPayload, udpLen - offset)
            val isLast = offset + fragLen >= udpLen
            val pkt = ByteArray(20 + fragLen)
            writeIpv4Header(
                pkt,
                totalLen = 20 + fragLen,
                id = id,
                proto = PROTO_UDP,
                srcIp = srcIp,
                dstIp = dstIp,
                dontFragment = false,
                fragOffsetUnits = offset / 8,
                moreFragments = !isLast
            )
            System.arraycopy(udpBytes, offset, pkt, 20, fragLen)
            fragments += pkt
            offset += fragLen
        }
        return fragments
    }

    fun fragmentIpv6UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        mtu: Int = 1500,
        fragId: Int = 1,
        hopLimit: Int = 64,
        flowLabel: Int = 0
    ): List<ByteArray> = fragmentIpv6UdpPacket(
        srcIp = srcIp,
        dstIp = dstIp,
        srcPort = srcPort,
        dstPort = dstPort,
        payload = payload,
        mtu = mtu,
        fragId = fragId.toLong() and 0xFFFFFFFFL,
        hopLimit = hopLimit,
        flowLabel = flowLabel
    )

    fun fragmentIpv6UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        mtu: Int,
        fragId: Long,
        hopLimit: Int = 64,
        flowLabel: Int = 0
    ): List<ByteArray> {
        require(srcIp.size >= 16 && dstIp.size >= 16) { "IPv6 addresses must be 16 bytes" }
        require(mtu >= 128) { "IPv6 MTU must be >= 128" }
        val maxSinglePayload = mtu - 48
        if (payload.size <= maxSinglePayload) {
            return listOf(buildIpv6UdpPacket(srcIp, srcPort, dstIp, dstPort, payload, payload.size, hopLimit, flowLabel))
        }
        val udpLen = 8 + payload.size
        require(udpLen <= 65535) { "IPv6 UDP payload length exceeds 65535" }
        val udpBytes = ByteArray(udpLen)
        writeU16(udpBytes, 0, srcPort)
        writeU16(udpBytes, 2, dstPort)
        writeU16(udpBytes, 4, udpLen)
        writeU16(udpBytes, 6, 0)
        System.arraycopy(payload, 0, udpBytes, 8, payload.size)
        val udpCsum = computeIpv6TransportChecksum(srcIp, dstIp, PROTO_UDP, udpBytes, 0, udpLen)
        writeU16(udpBytes, 6, if (udpCsum == 0) 0xFFFF else udpCsum)

        val maxFragPayload = ((mtu - 48) / 8) * 8
        require(maxFragPayload >= 8) { "MTU too small for IPv6 fragmentation" }
        val fragments = ArrayList<ByteArray>((udpLen + maxFragPayload - 1) / maxFragPayload)
        var offset = 0
        while (offset < udpLen) {
            val fragLen = minOf(maxFragPayload, udpLen - offset)
            val isLast = offset + fragLen >= udpLen
            val pkt = ByteArray(48 + fragLen)
            writeIpv6Header(pkt, 8 + fragLen, PROTO_IPV6_FRAG, hopLimit, flowLabel, srcIp, dstIp)
            pkt[40] = PROTO_UDP.toByte()
            pkt[41] = 0
            writeU16(pkt, 42, (offset and 0xFFF8) or (if (!isLast) 0x0001 else 0x0000))
            writeU32(pkt, 44, fragId)
            System.arraycopy(udpBytes, offset, pkt, 48, fragLen)
            fragments += pkt
            offset += fragLen
        }
        return fragments
    }

    private fun computeTcpHeaderLen(mssOption: Int?, windowScaleOption: Int?): Int = when {
        mssOption != null && windowScaleOption != null -> 28 // MSS(4) + NOP(1) + WScale(3)
        mssOption != null -> 24 // MSS(4)
        windowScaleOption != null -> 24 // NOP(1) + WScale(3)
        else -> 20
    }

    private fun writeIpv4Header(
        pkt: ByteArray,
        totalLen: Int,
        id: Int,
        proto: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        dontFragment: Boolean,
        fragOffsetUnits: Int,
        moreFragments: Boolean,
        ttl: Int = 64
    ) {
        pkt[0] = 0x45
        pkt[1] = 0x00
        writeU16(pkt, 2, totalLen)
        writeU16(pkt, 4, id and 0xFFFF)
        val flags = (if (dontFragment) 0x4000 else 0) or (if (moreFragments) 0x2000 else 0) or (fragOffsetUnits and 0x1FFF)
        writeU16(pkt, 6, flags)
        pkt[8] = (ttl and 0xFF).toByte()
        pkt[9] = (proto and 0xFF).toByte()
        writeU16(pkt, 10, 0)
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        writeU16(pkt, 10, computeChecksum(pkt, 0, 20))
    }

    private fun writeIpv6Header(
        pkt: ByteArray,
        payloadLen: Int,
        nextHeader: Int,
        hopLimit: Int,
        flowLabel: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        pkt[0] = 0x60.toByte()
        pkt[1] = ((flowLabel ushr 16) and 0x0F).toByte()
        writeU16(pkt, 2, flowLabel and 0xFFFF)
        writeU16(pkt, 4, payloadLen and 0xFFFF)
        pkt[6] = (nextHeader and 0xFF).toByte()
        pkt[7] = (hopLimit and 0xFF).toByte()
        System.arraycopy(srcIp, 0, pkt, 8, 16)
        System.arraycopy(dstIp, 0, pkt, 24, 16)
    }

    private fun writeTcpHeaderAndPayload(
        pkt: ByteArray,
        tcpOffset: Int,
        tcpHeaderLen: Int,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int,
        payload: ByteArray,
        payloadOffset: Int,
        payloadLen: Int,
        mssOption: Int?,
        windowScaleOption: Int?
    ) {
        writeU16(pkt, tcpOffset, srcPort)
        writeU16(pkt, tcpOffset + 2, dstPort)
        writeU32(pkt, tcpOffset + 4, seqNum)
        writeU32(pkt, tcpOffset + 8, ackNum)
        pkt[tcpOffset + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        pkt[tcpOffset + 13] = (flags and 0xFF).toByte()
        writeU16(pkt, tcpOffset + 14, windowSize.coerceIn(0, 65535))
        writeU16(pkt, tcpOffset + 16, 0)
        writeU16(pkt, tcpOffset + 18, 0)

        var optPos = tcpOffset + 20
        if (mssOption != null) {
            pkt[optPos] = 0x02
            pkt[optPos + 1] = 0x04
            writeU16(pkt, optPos + 2, mssOption)
            optPos += 4
        }
        if (windowScaleOption != null) {
            pkt[optPos] = 0x01 // NOP
            pkt[optPos + 1] = 0x03
            pkt[optPos + 2] = 0x03
            pkt[optPos + 3] = windowScaleOption.coerceIn(0, 14).toByte()
        }

        if (payloadLen > 0) {
            System.arraycopy(payload, payloadOffset, pkt, tcpOffset + tcpHeaderLen, payloadLen)
        }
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

        return finishTransportChecksum(sum, buf, offset, length)
    }

    fun computeIpv6TransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        nextHeader: Int,
        buf: ByteArray,
        offset: Int,
        length: Int
    ): Int {
        var sum = 0L
        var idx = 0
        while (idx < 16) {
            sum += ((srcIp[idx].toInt() and 0xFF) shl 8) or (srcIp[idx + 1].toInt() and 0xFF)
            sum += ((dstIp[idx].toInt() and 0xFF) shl 8) or (dstIp[idx + 1].toInt() and 0xFF)
            idx += 2
        }
        sum += (length ushr 16) and 0xFFFF
        sum += length and 0xFFFF
        sum += nextHeader and 0xFF
        return finishTransportChecksum(sum, buf, offset, length)
    }

    private fun finishTransportChecksum(initialSum: Long, buf: ByteArray, offset: Int, length: Int): Int {
        var sum = initialSum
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

    fun parseIpv6Bytes(rawIp: String): ByteArray? {
        var s = rawIp.trim()
        if (s.startsWith('[') && s.endsWith(']') && s.length > 2) {
            s = s.substring(1, s.length - 1)
        }
        val zoneIdx = s.indexOf('%')
        if (zoneIdx >= 0) s = s.substring(0, zoneIdx)
        if (s.isEmpty() || !s.contains(':')) return null

        val doubleColonIdx = s.indexOf("::")
        if (doubleColonIdx >= 0 && s.indexOf("::", doubleColonIdx + 2) >= 0) return null

        val leftPart: String
        val rightPart: String
        if (doubleColonIdx >= 0) {
            leftPart = s.substring(0, doubleColonIdx)
            rightPart = s.substring(doubleColonIdx + 2)
        } else {
            leftPart = s
            rightPart = ""
        }

        fun parseSide(side: String): List<Int>? {
            if (side.isEmpty()) return emptyList()
            val tokens = side.split(':')
            val out = ArrayList<Int>(tokens.size + 1)
            for (i in tokens.indices) {
                val tok = tokens[i]
                if (tok.isEmpty()) return null
                if (tok.contains('.')) {
                    if (i != tokens.lastIndex) return null
                    val v4 = parseIpv4Bytes(tok) ?: return null
                    out += ((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF)
                    out += ((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF)
                } else {
                    if (tok.length > 4) return null
                    val v = tok.toIntOrNull(16) ?: return null
                    if (v !in 0..0xFFFF) return null
                    out += v
                }
            }
            return out
        }

        val leftGroups = parseSide(leftPart) ?: return null
        val rightGroups = parseSide(rightPart) ?: return null
        if (doubleColonIdx < 0) {
            if (leftGroups.size != 8) return null
        } else {
            if (leftGroups.size + rightGroups.size >= 8) return null
        }

        val groups = IntArray(8)
        for (i in leftGroups.indices) groups[i] = leftGroups[i]
        val rightStart = 8 - rightGroups.size
        for (i in rightGroups.indices) groups[rightStart + i] = rightGroups[i]

        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = ((groups[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (groups[i] and 0xFF).toByte()
        }
        return out
    }

    fun isPrivateOrLanIp(ip: String): Boolean {
        val clean = ip.trim()
        if (clean.contains(':')) {
            val b = parseIpv6Bytes(clean) ?: return false
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            // ULA fc00::/7, link-local fe80::/10, multicast ff00::/8
            if ((b0 and 0xFE) == 0xFC) return true
            if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
            if (b0 == 0xFF) return true
            // Unspecified :: or Loopback ::1
            val first15Zero = (0..14).all { b[it] == 0.toByte() }
            if (first15Zero && (b[15] == 0.toByte() || b[15] == 1.toByte())) return true
            // IPv4-mapped ::ffff:a.b.c.d
            val isV4Mapped = (0..9).all { b[it] == 0.toByte() } && b[10] == 0xFF.toByte() && b[11] == 0xFF.toByte()
            if (isV4Mapped) {
                return isPrivateOrLanIp("${b[12].toInt() and 0xFF}.${b[13].toInt() and 0xFF}.${b[14].toInt() and 0xFF}.${b[15].toInt() and 0xFF}")
            }
            return false
        }
        val b = parseIpv4Bytes(clean) ?: return false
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

    fun isMulticastOrUnspecifiedIpv6(ipBytes: ByteArray): Boolean {
        if (ipBytes.size < 16) return false
        if ((ipBytes[0].toInt() and 0xFF) == 0xFF) return true // ff00::/8 multicast
        return ipBytes.all { it == 0.toByte() } // :: unspecified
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
