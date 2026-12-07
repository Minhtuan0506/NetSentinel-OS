package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.engine.dpi.PacketCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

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
