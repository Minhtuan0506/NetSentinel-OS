package com.lanwan.sentinel.engine.mgmt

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

    suspend fun send(mac: String, broadcastIp: String = "255.255.255.255", port: Int = 9): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val payload = buildMagicPacket(mac)
                DatagramSocket().use { sock ->
                    sock.broadcast = true
                    val addr = InetAddress.getByName(broadcastIp)
                    sock.send(DatagramPacket(payload, payload.size, addr, port))
                }
                "Đã gửi gói Wake-on-LAN (102B) tới $mac qua $broadcastIp:$port"
            }
        }
}
