package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.engine.dpi.PacketCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Sends IEEE 802.3 Wake-on-LAN (WoL) 102-byte Magic Packets (6x 0xFF + 16x MAC).
 */
object WakeOnLanSender {

    private val HEX_OCTET_REGEX = Regex("^[0-9A-F]{2}$")

    fun buildMagicPacket(mac: String): ByteArray {
        val hexParts = mac.trim().uppercase().replace("-", ":").split(":")
        require(hexParts.size == 6 && hexParts.all { HEX_OCTET_REGEX.matches(it) }) {
            "Địa chỉ MAC không hợp lệ: $mac"
        }
        val macBytes = ByteArray(6) { idx ->
            hexParts[idx].toInt(16).toByte()
        }
        val packet = ByteArray(6 + 16 * 6)
        for (i in 0 until 6) packet[i] = 0xFF.toByte()
        for (rep in 0 until 16) {
            System.arraycopy(macBytes, 0, packet, 6 + rep * 6, 6)
        }
        return packet
    }

    internal fun validateTargetAddressAndPort(broadcastIp: String, port: Int): ByteArray {
        require(port in 1..65535) { "Cổng Wake-on-LAN phải trong 1..65535 (nhận: $port)" }
        val cleanIp = broadcastIp.trim()
        val ipBytes = PacketCodec.parseIpv4Bytes(cleanIp)
            ?: throw IllegalArgumentException("Địa chỉ IP broadcast Wake-on-LAN không hợp lệ: $broadcastIp")
        val isGlobalBroadcast = cleanIp == "255.255.255.255"
        require(isGlobalBroadcast || PacketCodec.isLanNonLoopbackIp(cleanIp)) {
            "Chỉ cho phép gửi Wake-on-LAN tới broadcast 255.255.255.255 hoặc địa chỉ LAN RFC1918/RFC3927 (từ chối: $cleanIp)"
        }
        return ipBytes
    }

    /**
     * Computes directed IPv4 subnet broadcast address from [subnetCidr] (e.g., `192.168.10.5/24 -> 192.168.10.255`),
     * falling back cleanly to `255.255.255.255` when invalid or non-LAN.
     */
    fun computeSubnetBroadcast(subnetCidr: String): String {
        val parts = subnetCidr.trim().split("/")
        if (parts.size != 2) return "255.255.255.255"
        val ipBytes = PacketCodec.parseIpv4Bytes(parts[0]) ?: return "255.255.255.255"
        val prefix = parts[1].toIntOrNull() ?: return "255.255.255.255"
        if (prefix !in 1..30) return "255.255.255.255"
        val ipInt = ((ipBytes[0].toLong() and 0xFFL) shl 24) or
            ((ipBytes[1].toLong() and 0xFFL) shl 16) or
            ((ipBytes[2].toLong() and 0xFFL) shl 8) or
            (ipBytes[3].toLong() and 0xFFL)
        val mask = (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val bcast = (ipInt and mask) or (mask.inv() and 0xFFFFFFFFL)
        val cand = "${(bcast ushr 24) and 0xFF}.${(bcast ushr 16) and 0xFF}.${(bcast ushr 8) and 0xFF}.${bcast and 0xFF}"
        return if (PacketCodec.isLanNonLoopbackIp(cand)) cand else "255.255.255.255"
    }

    private suspend fun defaultVerifyReachable(ip: String): Boolean = withContext(Dispatchers.IO) {
        val clean = ip.trim()
        if (clean.isBlank()) return@withContext false
        if (runCatching { InetAddress.getByName(clean).isReachable(450) }.getOrDefault(false)) return@withContext true
        listOf(80, 443, 22, 445, 3389).any { port ->
            runCatching {
                Socket().use { s -> s.connect(InetSocketAddress(clean, port), 250); true }
            }.getOrDefault(false)
        }
    }

    /**
     * Sends Wake-on-LAN to the directed subnet broadcast computed from [subnetCidr],
     * then verifies whether [targetIp] transitions online via [verifyReachable].
     */
    suspend fun sendAndVerifyWake(
        mac: String,
        subnetCidr: String,
        targetIp: String,
        verifyReachable: suspend (String) -> Boolean = { ip -> defaultVerifyReachable(ip) }
    ): Result<String> {
        val broadcastIp = computeSubnetBroadcast(subnetCidr)
        val sendRes = send(mac = mac, broadcastIp = broadcastIp, port = 9)
        if (sendRes.isFailure) return sendRes
        val cleanTarget = targetIp.trim()
        if (cleanTarget.isBlank()) return sendRes

        var woke = false
        for (attempt in 0 until 3) {
            if (attempt > 0) delay(350L)
            if (verifyReachable(cleanTarget)) {
                woke = true
                break
            }
        }
        return if (woke) {
            Result.success("Đã gửi Wake-on-LAN tới $mac qua $broadcastIp:9 — thiết bị $cleanTarget đã phản hồi ONLINE!")
        } else {
            Result.success("Đã gửi Wake-on-LAN tới $mac qua $broadcastIp:9 — chưa thấy $cleanTarget phản hồi (có thể tắt WoL hoặc chặn ping).")
        }
    }

    suspend fun send(mac: String, broadcastIp: String = "255.255.255.255", port: Int = 9): Result<String> =
        withContext(Dispatchers.IO) {
            try {
                val payload = buildMagicPacket(mac)
                val ipBytes = validateTargetAddressAndPort(broadcastIp, port)
                DatagramSocket().use { sock ->
                    sock.broadcast = true
                    val addr = InetAddress.getByAddress(ipBytes)
                    sock.send(DatagramPacket(payload, payload.size, addr, port))
                }
                Result.success("Đã gửi gói Wake-on-LAN (102B) tới $mac qua ${broadcastIp.trim()}:$port")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Result.failure(e)
            }
        }
}
