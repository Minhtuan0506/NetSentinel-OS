package com.lanwan.sentinel.engine.mgmt

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.JSch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.util.Properties

/**
 * Multi-vendor SSHv2 remote management & configuration runner (Cisco IOS, MikroTik RouterOS,
 * OpenWrt, Linux/Ubuntu/Proxmox, pfSense/OPNsense, NAS).
 */
object SshClientManager {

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
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            channel.outputStream = stdout
            channel.setErrStream(stderr)
            channel.connect(timeoutMs)

            val deadline = System.currentTimeMillis() + 15_000L
            while (!channel.isClosed && System.currentTimeMillis() < deadline) {
                Thread.sleep(80)
            }

            val outText = stdout.toString("UTF-8")
            val errText = stderr.toString("UTF-8")
            val combined = buildString {
                if (outText.isNotBlank()) append(outText.trimEnd())
                if (errText.isNotBlank()) {
                    if (isNotEmpty()) append("\n--- STDERR ---\n")
                    append(errText.trimEnd())
                }
                if (isEmpty()) append("(Lệnh đã thực thi, mã thoát = ${channel.exitStatus})")
            }
            Result.success(combined)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { channel?.disconnect() }
            runCatching { session?.disconnect() }
        }
    }
}
