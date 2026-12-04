package com.lanwan.sentinel.engine.mgmt

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.JSch
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.util.Properties

/**
 * Multi-vendor SSHv2 remote management & configuration runner (Cisco IOS, MikroTik RouterOS,
 * OpenWrt, Linux/Ubuntu/Proxmox, pfSense/OPNsense, NAS).
 */
object SshClientManager {

    private const val MAX_OUTPUT_BYTES = 262_144

    private class BoundedSyncOutputStream(private val maxBytes: Int = MAX_OUTPUT_BYTES) : OutputStream() {
        private val baos = ByteArrayOutputStream()
        private var truncated = false

        @Synchronized
        override fun write(b: Int) {
            if (baos.size() < maxBytes) {
                baos.write(b)
            } else {
                truncated = true
            }
        }

        @Synchronized
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            val remaining = maxBytes - baos.size()
            if (remaining <= 0) {
                truncated = true
                return
            }
            val take = minOf(len, remaining)
            baos.write(b, off, take)
            if (take < len) truncated = true
        }

        @Synchronized
        fun toUtf8String(): String {
            val raw = baos.toString("UTF-8")
            return if (truncated) "$raw\n...[Đã cắt gọn ở giới hạn ${maxBytes / 1024} KB]" else raw
        }
    }

    data class SshPreset(
        val vendor: String,
        val label: String,
        val command: String
    )

    val presets = listOf(
        SshPreset("MikroTik", "System Resource & Interfaces", "/system resource print; /interface print terse"),
        SshPreset("MikroTik", "DHCP Leases & ARP Table", "/ip dhcp-server lease print terse; /ip arp print terse"),
        SshPreset("MikroTik", "Export Full Config", "/export terse"),
        SshPreset("Cisco IOS", "Show IP Interface & ARP", "show ip interface brief"),
        SshPreset("OpenWrt", "Status, ARP & Firewall", "uname -a; ip neigh; uci show network"),
        SshPreset("Linux / Server", "Ports, Connections & Load", "uptime; ss -tulpn; ip -br addr"),
        SshPreset("Linux / Server", "Firewall Rules (iptables)", "iptables -L -n -v --line-numbers || nft list ruleset"),
        SshPreset("Linux / Server", "Disk, Memory & Top Procs", "free -h; df -h; ps aux --sort=-%cpu | head -n 12")
    )

    suspend fun executeCommand(
        host: String,
        port: Int = 22,
        username: String,
        password: String,
        command: String,
        timeoutMs: Int = 10_000
    ): Result<String> = withContext(Dispatchers.IO) {
        var session: com.jcraft.jsch.Session? = null
        var channel: ChannelExec? = null
        try {
            val jsch = JSch()
            session = jsch.getSession(username, host, port)
            session.setPassword(password)
            val cfg = Properties().apply {
                put("StrictHostKeyChecking", "no")
                put("PreferredAuthentications", "password,keyboard-interactive,publickey")
            }
            session.setConfig(cfg)
            session.connect(timeoutMs)

            channel = session.openChannel("exec") as ChannelExec
            channel.setCommand(command)
            val stdout = BoundedSyncOutputStream()
            val stderr = BoundedSyncOutputStream()
            channel.outputStream = stdout
            channel.setErrStream(stderr)
            channel.connect(timeoutMs)

            val deadline = System.currentTimeMillis() + 15_000L
            while (!channel.isClosed && System.currentTimeMillis() < deadline) {
                delay(80)
            }

            val exitCode = channel.exitStatus
            runCatching { channel.disconnect() }
            channel = null

            val outText = stdout.toUtf8String()
            val errText = stderr.toUtf8String()
            val combined = buildString {
                if (outText.isNotBlank()) append(outText.trimEnd())
                if (errText.isNotBlank()) {
                    if (isNotEmpty()) append("\n--- STDERR ---\n")
                    append(errText.trimEnd())
                }
                if (isEmpty()) append("(Lệnh đã thực thi, mã thoát = $exitCode)")
            }
            Result.success(combined)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { channel?.disconnect() }
            runCatching { session?.disconnect() }
        }
    }
}
