package com.lanwan.sentinel.engine.mgmt

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.UserInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.Base64
import java.util.Properties
import java.util.concurrent.ConcurrentHashMap

/**
 * Multi-vendor SSHv2 remote management & configuration runner (Cisco IOS, MikroTik RouterOS,
 * OpenWrt, Linux/Ubuntu/Proxmox, pfSense/OPNsense, NAS).
 *
 * Security hardening (v2.6.1 / D5):
 * - Enforces TOFU (Trust-On-First-Use) SSH host-key SHA-256 pinning per (host, port).
 *   Refuses authentication BEFORE sending credentials if a previously pinned host key changes,
 *   unless caller explicitly sets `allowChangedHostKey = true`.
 * - Respects caller `timeoutMs` via `System.nanoTime()` and `session.timeout`.
 * - Fails explicitly on channel timeout or non-zero command exit code with stderr/stdout snippet.
 * - Preserves `CancellationException`.
 */
object SshClientManager {

    private const val MAX_OUTPUT_BYTES = 262_144

    sealed class HostKeyCheckResult {
        data class Trusted(val firstSeen: Boolean, val fingerprintSha256: String) : HostKeyCheckResult()
        data class Mismatch(val expectedFingerprint: String, val actualFingerprint: String) : HostKeyCheckResult()
    }

    interface HostKeyVerifier {
        fun verifyAndPin(
            host: String,
            port: Int,
            fingerprintSha256: String,
            allowChangedHostKey: Boolean = false
        ): HostKeyCheckResult

        fun getPinnedFingerprint(host: String, port: Int): String?
        fun clearPins()
    }

    class InMemoryTofuHostKeyVerifier : HostKeyVerifier {
        private val pinned = ConcurrentHashMap<String, String>()

        private fun keyFor(host: String, port: Int): String =
            "${host.trim().trim('[', ']').lowercase()}:$port"

        override fun verifyAndPin(
            host: String,
            port: Int,
            fingerprintSha256: String,
            allowChangedHostKey: Boolean
        ): HostKeyCheckResult {
            val k = keyFor(host, port)
            val cleanFp = fingerprintSha256.trim()
            if (allowChangedHostKey) {
                pinned[k] = cleanFp
                return HostKeyCheckResult.Trusted(firstSeen = false, fingerprintSha256 = cleanFp)
            }
            val existing = pinned.putIfAbsent(k, cleanFp)
            if (existing == null) {
                return HostKeyCheckResult.Trusted(firstSeen = true, fingerprintSha256 = cleanFp)
            }
            return if (existing == cleanFp) {
                HostKeyCheckResult.Trusted(firstSeen = false, fingerprintSha256 = cleanFp)
            } else {
                HostKeyCheckResult.Mismatch(expectedFingerprint = existing, actualFingerprint = cleanFp)
            }
        }

        override fun getPinnedFingerprint(host: String, port: Int): String? =
            pinned[keyFor(host, port)]

        override fun clearPins() {
            pinned.clear()
        }
    }

    val defaultHostKeyVerifier: HostKeyVerifier = InMemoryTofuHostKeyVerifier()

    fun computeHostKeySha256(rawKeyBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(rawKeyBytes)
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest)
    }

    private class TofuHostKeyRepository(
        private val targetHost: String,
        private val targetPort: Int,
        private val allowChangedHostKey: Boolean,
        private val verifier: HostKeyVerifier
    ) : HostKeyRepository {
        @Volatile
        var mismatch: HostKeyCheckResult.Mismatch? = null
            private set

        override fun check(host: String?, key: ByteArray?): Int {
            if (key == null || key.isEmpty()) return HostKeyRepository.NOT_INCLUDED
            val fp = computeHostKeySha256(key)
            return when (val res = verifier.verifyAndPin(targetHost, targetPort, fp, allowChangedHostKey)) {
                is HostKeyCheckResult.Trusted -> HostKeyRepository.OK
                is HostKeyCheckResult.Mismatch -> {
                    mismatch = res
                    HostKeyRepository.CHANGED
                }
            }
        }

        override fun add(hostkey: HostKey?, ui: UserInfo?) {}
        override fun remove(host: String?, type: String?) {}
        override fun remove(host: String?, type: String?, key: ByteArray?) {}
        override fun getKnownHostsRepositoryID(): String = "NetSentinel-TOFU"
        override fun getHostKey(): Array<HostKey> = emptyArray()
        override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()
    }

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

    internal fun evaluateCommandOutcome(
        timedOut: Boolean,
        timeoutMs: Int,
        exitCode: Int,
        outText: String,
        errText: String
    ): Result<String> {
        val combined = buildString {
            if (outText.isNotBlank()) append(outText.trimEnd())
            if (errText.isNotBlank()) {
                if (isNotEmpty()) append("\n--- STDERR ---\n")
                append(errText.trimEnd())
            }
        }
        val snippet = (errText.trim().ifBlank { outText.trim() }).take(260)
        if (timedOut) {
            return Result.failure(
                SocketTimeoutException(
                    "Lệnh SSH quá thời gian (${timeoutMs}ms)" +
                        if (snippet.isNotBlank()) ": $snippet" else ""
                )
            )
        }
        if (exitCode != 0) {
            return Result.failure(
                IllegalStateException(
                    "Lệnh SSH thất bại (exitCode=$exitCode)" +
                        if (snippet.isNotBlank()) ": $snippet" else ""
                )
            )
        }
        return Result.success(
            combined.ifEmpty { "(Lệnh đã thực thi thành công, mã thoát = 0)" }
        )
    }

    suspend fun executeCommand(
        host: String,
        port: Int = 22,
        username: String,
        password: String,
        command: String,
        timeoutMs: Int = 10_000,
        allowChangedHostKey: Boolean = false,
        hostKeyVerifier: HostKeyVerifier = defaultHostKeyVerifier
    ): Result<String> = withContext(Dispatchers.IO) {
        val safeTimeoutMs = timeoutMs.coerceIn(500, 120_000)
        var session: com.jcraft.jsch.Session? = null
        var channel: ChannelExec? = null
        val tofuRepo = TofuHostKeyRepository(host, port, allowChangedHostKey, hostKeyVerifier)
        try {
            val jsch = JSch()
            jsch.hostKeyRepository = tofuRepo
            session = jsch.getSession(username, host, port)
            session.setPassword(password)
            session.timeout = safeTimeoutMs
            val cfg = Properties().apply {
                // D5: Enforce StrictHostKeyChecking=yes backed by TofuHostKeyRepository
                // (never blindly disable host key verification!)
                put("StrictHostKeyChecking", "yes")
                put("PreferredAuthentications", "password,keyboard-interactive,publickey")
            }
            session.setConfig(cfg)
            session.connect(safeTimeoutMs)

            channel = session.openChannel("exec") as ChannelExec
            channel.setCommand(command)
            val stdout = BoundedSyncOutputStream()
            val stderr = BoundedSyncOutputStream()
            channel.outputStream = stdout
            channel.setErrStream(stderr)
            channel.connect(safeTimeoutMs)

            val deadlineNs = System.nanoTime() + safeTimeoutMs.toLong() * 1_000_000L
            while (!channel.isClosed && (deadlineNs - System.nanoTime()) > 0L) {
                delay(50)
            }

            val timedOut = !channel.isClosed
            val exitCode = channel.exitStatus
            runCatching { channel.disconnect() }
            channel = null

            evaluateCommandOutcome(
                timedOut = timedOut,
                timeoutMs = safeTimeoutMs,
                exitCode = exitCode,
                outText = stdout.toUtf8String(),
                errText = stderr.toUtf8String()
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val mismatch = tofuRepo.mismatch
            if (mismatch != null) {
                Result.failure(
                    SecurityException(
                        "CẢNH BÁO MITM SSH: Host key của $host:$port đã thay đổi! " +
                            "Đã ghim=${mismatch.expectedFingerprint}, Hiện tại=${mismatch.actualFingerprint}. " +
                            "Đã hủy trước khi gửi mật khẩu."
                    )
                )
            } else {
                Result.failure(e)
            }
        } finally {
            runCatching { channel?.disconnect() }
            runCatching { session?.disconnect() }
        }
    }
}
