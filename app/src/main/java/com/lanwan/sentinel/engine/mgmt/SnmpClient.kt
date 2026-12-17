package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.model.SnmpVarBind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Pure-Kotlin ASN.1 BER SNMPv1 / SNMPv2c Get & Walk Client (UDP 161).
 * Works directly with routers, switches, NAS, printers, UPS, Linux/Windows SNMP agents.
 */
object SnmpClient {

    private val reqIdGen = AtomicInteger(1000)

    const val PDU_GET_REQUEST = 0xA0
    const val PDU_GET_NEXT_REQUEST = 0xA1
    const val PDU_GET_RESPONSE = 0xA2

    private const val MAX_VLQ_BYTES = 9

    enum class MibPreset(val labelVi: String, val rootOid: String) {
        SYSTEM("Hệ thống (sysDescr/Uptime/Name)", "1.3.6.1.2.1.1"),
        INTERFACES("Cổng mạng (ifTable)", "1.3.6.1.2.1.2.2.1"),
        ARP_TABLE("Bảng ARP / Neighbor (ipNetToMedia)", "1.3.6.1.2.1.4.22.1.2"),
        NEIGHBOR_DUAL_STACK("Bảng Neighbor Dual-Stack (ipNetToPhysical)", "1.3.6.1.2.1.4.35.1.4"),
        IP_ROUTES("Bảng định tuyến (ipRouteDest)", "1.3.6.1.2.1.4.21.1.1"),
        HOST_RESOURCES("CPU / RAM / Storage (hrSystem)", "1.3.6.1.2.1.25.1")
    }

    private val friendlyOids = mapOf(
        "1.3.6.1.2.1.1.1.0" to "sysDescr",
        "1.3.6.1.2.1.1.2.0" to "sysObjectID",
        "1.3.6.1.2.1.1.3.0" to "sysUpTime",
        "1.3.6.1.2.1.1.4.0" to "sysContact",
        "1.3.6.1.2.1.1.5.0" to "sysName",
        "1.3.6.1.2.1.1.6.0" to "sysLocation",
        "1.3.6.1.2.1.2.1.0" to "ifNumber"
    )

    fun compareOid(a: String, b: String): Int {
        val partsA = a.trim().removePrefix(".").split('.').filter { it.isNotEmpty() }
        val partsB = b.trim().removePrefix(".").split('.').filter { it.isNotEmpty() }
        val minLen = minOf(partsA.size, partsB.size)
        for (i in 0 until minLen) {
            val va = partsA[i].toBigIntegerOrNull() ?: return partsA[i].compareTo(partsB[i])
            val vb = partsB[i].toBigIntegerOrNull() ?: return partsA[i].compareTo(partsB[i])
            val cmp = va.compareTo(vb)
            if (cmp != 0) return cmp
        }
        return partsA.size.compareTo(partsB.size)
    }

    suspend fun snmpGet(
        host: String,
        port: Int = 161,
        community: String = "public",
        oid: String,
        version2c: Boolean = true,
        timeoutMs: Int = 2500
    ): Result<List<SnmpVarBind>> = withContext(Dispatchers.IO) {
        try {
            val safeTimeoutMs = timeoutMs.coerceAtLeast(100)
            val reqId = reqIdGen.getAndIncrement()
            val pkt = encodeSnmpPacket(
                version = if (version2c) 1 else 0,
                community = community,
                pduType = PDU_GET_REQUEST,
                requestId = reqId,
                oid = oid
            )
            DatagramSocket().use { sock ->
                val addr = InetAddress.getByName(host)
                sock.send(DatagramPacket(pkt, pkt.size, addr, port))
                val buf = ByteArray(8192)
                val deadlineNs = System.nanoTime() + safeTimeoutMs.toLong() * 1_000_000L
                while ((deadlineNs - System.nanoTime()) > 0L) {
                    val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt().coerceAtLeast(1)
                    sock.soTimeout = remainingMs
                    val dp = DatagramPacket(buf, buf.size)
                    sock.receive(dp)
                    if (dp.address != addr || dp.port != port) continue
                    val decoded = decodeSnmpResponseDetailed(
                        data = buf.copyOf(dp.length),
                        expectedReqId = reqId,
                        expectedCommunity = community
                    ) ?: continue
                    if (decoded.errStatus != 0L) {
                        throw IllegalStateException("SNMP Agent trả về mã lỗi status=${decoded.errStatus}")
                    }
                    return@withContext Result.success(decoded.varBinds)
                }
                throw SocketTimeoutException("Hết thời gian chờ phản hồi SNMP từ $host:$port")
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    suspend fun snmpWalk(
        host: String,
        port: Int = 161,
        community: String = "public",
        rootOid: String,
        maxEntries: Int = 40,
        version2c: Boolean = true,
        timeoutMs: Int = 2000
    ): Result<List<SnmpVarBind>> = withContext(Dispatchers.IO) {
        try {
            val safeTimeoutMs = timeoutMs.coerceAtLeast(100)
            val results = mutableListOf<SnmpVarBind>()
            val cleanRoot = rootOid.trim().removePrefix(".")
            var currentOid = cleanRoot
            val prefix = "$cleanRoot."

            DatagramSocket().use { sock ->
                val addr = InetAddress.getByName(host)
                val buf = ByteArray(8192)

                for (step in 0 until maxEntries) {
                    var decoded: DecodedSnmpReply? = null
                    // 1 retry per step on UDP timeout so a single dropped packet does not abort the entire walk
                    for (attempt in 0..1) {
                        val reqId = reqIdGen.getAndIncrement()
                        val pkt = encodeSnmpPacket(if (version2c) 1 else 0, community, PDU_GET_NEXT_REQUEST, reqId, currentOid)
                        sock.send(DatagramPacket(pkt, pkt.size, addr, port))
                        val deadlineNs = System.nanoTime() + safeTimeoutMs.toLong() * 1_000_000L
                        try {
                            while ((deadlineNs - System.nanoTime()) > 0L) {
                                val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt().coerceAtLeast(1)
                                sock.soTimeout = remainingMs
                                val dp = DatagramPacket(buf, buf.size)
                                sock.receive(dp)
                                if (dp.address != addr || dp.port != port) continue
                                val d = decodeSnmpResponseDetailed(
                                    data = buf.copyOf(dp.length),
                                    expectedReqId = reqId,
                                    expectedCommunity = community
                                )
                                if (d != null) {
                                    decoded = d
                                    break
                                }
                            }
                        } catch (_: SocketTimeoutException) {
                            // Retry once on attempt 0
                        }
                        if (decoded != null) break
                    }
                    val reply = decoded ?: break
                    // SNMPv1 signals end-of-MIB with errStatus=2 (noSuchName) -> stop cleanly preserving collected rows
                    if (reply.errStatus == 2L) break
                    if (reply.errStatus != 0L) {
                        throw IllegalStateException("SNMP Agent trả về mã lỗi status=${reply.errStatus}")
                    }
                    val next = reply.varBinds.firstOrNull() ?: break
                    if (next.type == "EndOfMibView" || next.type == "NoSuchObject" || next.type == "NoSuchInstance") break
                    if (next.oid != cleanRoot && !next.oid.startsWith(prefix)) break
                    if (compareOid(next.oid, currentOid) <= 0) break
                    results += next
                    currentOid = next.oid
                }
            }
            Result.success(results)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Walks both legacy IPv4 ARP table (`ipNetToMediaPhysAddress`) and RFC 4293 dual-stack
     * neighbor table (`ipNetToPhysicalPhysAddress`) cleanly, tolerating agents implementing only one.
     */
    suspend fun walkArpAndNeighborTables(
        host: String,
        port: Int = 161,
        community: String = "public",
        maxEntriesPerTable: Int = 128,
        version2c: Boolean = true,
        timeoutMs: Int = 900
    ): Result<List<SnmpVarBind>> {
        val arpRes = snmpWalk(host, port, community, MibPreset.ARP_TABLE.rootOid, maxEntriesPerTable, version2c, timeoutMs)
        val dualStackRes = snmpWalk(host, port, community, MibPreset.NEIGHBOR_DUAL_STACK.rootOid, maxEntriesPerTable, version2c, timeoutMs)
        val merged = LinkedHashMap<String, SnmpVarBind>()
        arpRes.getOrNull()?.forEach { merged[it.oid] = it }
        dualStackRes.getOrNull()?.forEach { merged[it.oid] = it }
        return if (merged.isNotEmpty() || arpRes.isSuccess || dualStackRes.isSuccess) {
            Result.success(merged.values.toList())
        } else {
            arpRes
        }
    }

    fun encodeSnmpPacket(
        version: Int,
        community: String,
        pduType: Int,
        requestId: Int,
        oid: String
    ): ByteArray {
        val oidTlv = tlv(0x06, encodeOid(oid))
        val nullTlv = byteArrayOf(0x05, 0x00)
        val varBind = tlv(0x30, oidTlv + nullTlv)
        val varBindList = tlv(0x30, varBind)

        val pduBody = ByteArrayOutputStream().apply {
            write(encodeInteger(requestId))
            write(encodeInteger(0)) // error-status
            write(encodeInteger(0)) // error-index
            write(varBindList)
        }.toByteArray()

        val pdu = tlv(pduType, pduBody)

        val msgBody = ByteArrayOutputStream().apply {
            write(encodeInteger(version))
            write(tlv(0x04, community.toByteArray(Charsets.UTF_8)))
            write(pdu)
        }.toByteArray()

        return tlv(0x30, msgBody)
    }

    private data class DecodedSnmpReply(
        val requestId: Long,
        val errStatus: Long,
        val varBinds: List<SnmpVarBind>
    )

    fun decodeSnmpResponse(data: ByteArray): List<SnmpVarBind> =
        decodeSnmpResponseDetailed(data, expectedReqId = null, expectedCommunity = null)
            ?.takeIf { it.errStatus == 0L }
            ?.varBinds
            .orEmpty()

    private fun decodeSnmpResponseDetailed(
        data: ByteArray,
        expectedReqId: Int?,
        expectedCommunity: String?
    ): DecodedSnmpReply? {
        val cursor = Cursor(data)
        val seq = readTlv(cursor) ?: return null
        if (seq.tag != 0x30) return null
        val msgCur = Cursor(seq.value)
        readTlv(msgCur) ?: return null // version
        val commTlv = readTlv(msgCur) ?: return null
        if (commTlv.tag != 0x04) return null
        if (expectedCommunity != null) {
            val actualComm = String(commTlv.value, Charsets.UTF_8)
            if (actualComm != expectedCommunity) return null
        }
        val pdu = readTlv(msgCur) ?: return null
        if (pdu.tag != PDU_GET_RESPONSE) return null

        val pduCur = Cursor(pdu.value)
        val reqIdTlv = readTlv(pduCur) ?: return null
        val reqId = decodeSignedLong(reqIdTlv.value)
        if (expectedReqId != null && reqId != expectedReqId.toLong()) return null
        val errStatus = readTlv(pduCur)?.let { decodeSignedLong(it.value) } ?: 0L
        readTlv(pduCur) ?: return null // errorIndex

        val vbList = readTlv(pduCur) ?: return DecodedSnmpReply(reqId, errStatus, emptyList())
        val listCur = Cursor(vbList.value)
        val out = mutableListOf<SnmpVarBind>()
        while (listCur.hasMore()) {
            val vb = readTlv(listCur) ?: break
            if (vb.tag != 0x30) continue
            val vbCur = Cursor(vb.value)
            val oidTlv = readTlv(vbCur) ?: continue
            val valTlv = readTlv(vbCur) ?: continue
            val oidStr = runCatching { decodeOid(oidTlv.value) }.getOrNull() ?: continue
            if (oidStr.isEmpty()) continue
            val (typeName, formattedVal) = formatValue(oidStr, valTlv)
            val friendly = friendlyOids[oidStr] ?: oidStr
            out += SnmpVarBind(oid = oidStr, name = friendly, type = typeName, value = formattedVal)
        }
        return DecodedSnmpReply(reqId, errStatus, out)
    }

    private fun formatValue(oidStr: String, tlv: BerTlv): Pair<String, String> = when (tlv.tag) {
        0x02 -> "Integer" to decodeSignedLong(tlv.value).toString()
        0x04 -> {
            // Force HexString for 6-byte hardware MAC OIDs (`ipNetToMediaPhysAddress`, `ipNetToPhysicalPhysAddress`, `ifPhysAddress`) so printable-ASCII OUIs never decode as text!
            val isMacOid = oidStr.startsWith("1.3.6.1.2.1.4.22.1.2.") ||
                oidStr.startsWith("1.3.6.1.2.1.4.35.1.4.") ||
                oidStr.startsWith("1.3.6.1.2.1.2.2.1.6.")
            if (isMacOid && tlv.value.size == 6) {
                "HexString" to tlv.value.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
            } else {
                val printable = tlv.value.all { b ->
                    val c = b.toInt() and 0xFF
                    c in 32..126 || c == 9 || c == 10 || c == 13
                }
                if (printable && tlv.value.isNotEmpty()) {
                    "OctetString" to String(tlv.value, Charsets.UTF_8)
                } else {
                    "HexString" to tlv.value.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
                }
            }
        }
        0x05 -> "Null" to "NULL"
        0x06 -> "OID" to runCatching { decodeOid(tlv.value) }.getOrDefault("")
        0x40 -> "IpAddress" to if (tlv.value.size == 4) {
            tlv.value.joinToString(".") { (it.toInt() and 0xFF).toString() }
        } else tlv.value.joinToString(":") { "%02X".format(it) }
        0x41 -> "Counter32" to decodeUnsignedLong(tlv.value).toString()
        0x42 -> "Gauge32" to decodeUnsignedLong(tlv.value).toString()
        0x43 -> {
            val ticks = decodeUnsignedLong(tlv.value)
            val secs = ticks / 100L
            val days = secs / 86400
            val hrs = (secs % 86400) / 3600
            val mins = (secs % 3600) / 60
            "TimeTicks" to "${days}d ${hrs}h ${mins}m (${ticks} ticks)"
        }
        0x46 -> "Counter64" to if (tlv.value.isEmpty()) "0" else BigInteger(1, tlv.value).toString()
        0x80 -> "NoSuchObject" to "NoSuchObject"
        0x81 -> "NoSuchInstance" to "NoSuchInstance"
        0x82 -> "EndOfMibView" to "EndOfMibView"
        else -> "Tag(0x${tlv.tag.toString(16)})" to tlv.value.joinToString(" ") { "%02X".format(it) }
    }

    private fun tlv(tag: Int, value: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        writeLength(out, value.size)
        out.write(value)
        return out.toByteArray()
    }

    private fun writeLength(out: ByteArrayOutputStream, len: Int) {
        when {
            len < 128 -> out.write(len)
            len < 256 -> {
                out.write(0x81)
                out.write(len)
            }
            else -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
    }

    private fun encodeInteger(value: Int): ByteArray {
        val bytes = mutableListOf<Byte>()
        var v = value
        do {
            bytes.add(0, (v and 0xFF).toByte())
            v = v shr 8
        } while (v != 0 && v != -1)
        if (value >= 0 && (bytes[0].toInt() and 0x80) != 0) bytes.add(0, 0x00)
        if (value < 0 && (bytes[0].toInt() and 0x80) == 0) bytes.add(0, 0xFF.toByte())
        return tlv(0x02, bytes.toByteArray())
    }

    private fun writeVlq(out: ByteArrayOutputStream, value: Long) {
        var v = value
        val stack = mutableListOf<Int>()
        stack.add((v and 0x7F).toInt())
        v = v ushr 7
        while (v > 0) {
            stack.add(((v and 0x7F) or 0x80).toInt())
            v = v ushr 7
        }
        for (j in stack.indices.reversed()) {
            out.write(stack[j])
        }
    }

    fun encodeOid(oid: String): ByteArray {
        val clean = oid.trim().removePrefix(".")
        require(clean.isNotEmpty()) { "OID không được rỗng" }
        val rawSegments = clean.split(".")
        require(rawSegments.size >= 2) { "OID không hợp lệ (cần tối thiểu 2 nhánh): $oid" }
        val parts = LongArray(rawSegments.size) { idx ->
            val seg = rawSegments[idx]
            require(seg.isNotEmpty() && seg.all { it in '0'..'9' }) {
                "OID chứa phân đoạn không phải số tự nhiên: '$seg' trong '$oid'"
            }
            val parsed = seg.toLongOrNull()
                ?: throw IllegalArgumentException("Phân đoạn OID vượt giới hạn Long: '$seg'")
            require(parsed >= 0L) { "OID không được chứa số âm: $oid" }
            parsed
        }
        val first = parts[0]
        val second = parts[1]
        require(first in 0L..2L) { "Nhánh gốc OID phải trong 0..2: $oid" }
        if (first < 2L) {
            require(second in 0L..39L) { "Nhánh thứ hai của OID với gốc $first phải trong 0..39: $oid" }
        }
        require(second <= Long.MAX_VALUE - 80L) { "Phân đoạn thứ hai OID quá lớn: $oid" }

        val out = ByteArrayOutputStream()
        writeVlq(out, first * 40L + second)
        for (i in 2 until parts.size) {
            writeVlq(out, parts[i])
        }
        return out.toByteArray()
    }

    fun decodeOid(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val out = mutableListOf<Long>()
        var idx = 0

        fun readNextVlq(): Long {
            var acc = 0L
            var count = 0
            while (idx < bytes.size) {
                val b = bytes[idx++].toInt() and 0xFF
                count++
                if (count > MAX_VLQ_BYTES) {
                    throw IllegalArgumentException("ASN.1 OID VLQ vượt quá $MAX_VLQ_BYTES byte")
                }
                acc = (acc shl 7) or (b and 0x7F).toLong()
                if ((b and 0x80) == 0) {
                    return acc
                }
            }
            throw IllegalArgumentException("ASN.1 OID VLQ bị cắt cụt (thiếu byte kết thúc)")
        }

        val firstSubId = readNextVlq()
        when {
            firstSubId < 40L -> {
                out += 0L
                out += firstSubId
            }
            firstSubId < 80L -> {
                out += 1L
                out += (firstSubId - 40L)
            }
            else -> {
                out += 2L
                out += (firstSubId - 80L)
            }
        }
        while (idx < bytes.size) {
            out += readNextVlq()
        }
        return out.joinToString(".")
    }

    private class Cursor(val data: ByteArray, var pos: Int = 0) {
        fun hasMore(): Boolean = pos < data.size
    }

    private data class BerTlv(val tag: Int, val value: ByteArray)

    private fun readTlv(c: Cursor): BerTlv? {
        if (c.pos >= c.data.size) return null
        val tag = c.data[c.pos++].toInt() and 0xFF
        if (c.pos >= c.data.size) return null
        val firstLen = c.data[c.pos++].toInt() and 0xFF
        val length = if ((firstLen and 0x80) == 0) {
            firstLen
        } else {
            val numBytes = firstLen and 0x7F
            if (numBytes == 0 || numBytes > 4 || c.pos + numBytes > c.data.size) return null
            var len = 0
            repeat(numBytes) {
                len = (len shl 8) or (c.data[c.pos++].toInt() and 0xFF)
            }
            len
        }
        if (length < 0 || c.pos + length > c.data.size) return null
        val value = c.data.copyOfRange(c.pos, c.pos + length)
        c.pos += length
        return BerTlv(tag, value)
    }

    private fun decodeSignedLong(bytes: ByteArray): Long {
        if (bytes.isEmpty()) return 0L
        var res = if ((bytes[0].toInt() and 0x80) != 0) -1L else 0L
        for (b in bytes) res = (res shl 8) or (b.toLong() and 0xFF)
        return res
    }

    private fun decodeUnsignedLong(bytes: ByteArray): Long {
        var res = 0L
        for (b in bytes) res = (res shl 8) or (b.toLong() and 0xFF)
        return res
    }
}
