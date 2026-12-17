package com.lanwan.sentinel.engine.mgmt

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.UserInfo
import com.lanwan.sentinel.data.InMemoryTofuPinStore
import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.model.SshKnownHostPin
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

    class StoreBackedTofuHostKeyVerifier(
        private val pinStore: TofuPinStore,
        private val networkProfileId: String = DEFAULT_PROFILE_ID,
        private val keyType: String = ""
    ) : HostKeyVerifier {
        override fun verifyAndPin(
            host: String,
            port: Int,
            fingerprintSha256: String,
            allowChangedHostKey: Boolean
        ): HostKeyCheckResult = verifyHostKey(
            host = host,
            port = port,
            fingerprintSha256 = fingerprintSha256,
            networkProfileId = networkProfileId,
            allowChangedHostKey = allowChangedHostKey,
            pinStore = pinStore,
            keyType = keyType
        )

        internal fun verifyWithKeyType(
            host: String,
            port: Int,
            fingerprintSha256: String,
            allowChangedHostKey: Boolean,
            resolvedKeyType: String
        ): HostKeyCheckResult = verifyHostKey(
            host = host,
            port = port,
            fingerprintSha256 = fingerprintSha256,
            networkProfileId = networkProfileId,
            allowChangedHostKey = allowChangedHostKey,
            pinStore = pinStore,
            keyType = resolvedKeyType.ifBlank { keyType }
        )

        override fun getPinnedFingerprint(host: String, port: Int): String? =
            getPinnedHostKey(host, port, networkProfileId = networkProfileId, pinStore = pinStore)

        override fun clearPins() {
            val cleanProf = normalizeProfileId(networkProfileId)
            val (sshPins, _) = pinStore.listPinsForProfile(cleanProf)
            sshPins.forEach { pinStore.clearSshHostPin(cleanProf, it.targetKey) }
        }
    }

    private const val DEFAULT_PROFILE_ID = "default"
    private val defaultInMemoryPinStore = InMemoryTofuPinStore()

    @Volatile
    var defaultPinStore: TofuPinStore = defaultInMemoryPinStore
        private set

    fun configurePinStore(store: TofuPinStore) {
        defaultPinStore = store
    }

    private fun normalizeProfileId(profileId: String): String =
        profileId.trim().ifBlank { DEFAULT_PROFILE_ID }

    fun targetPinKey(host: String, port: Int): String {
        val cleanHost = host.trim().trim('[', ']').lowercase()
        val effectivePort = if (port > 0) port else 22
        return "$cleanHost:$effectivePort"
    }

    /**
     * Verifies and persists SSH host key SHA-256 fingerprint scoped strictly by `"$profileId::$host:$port"` (**C4**).
     * Never overwrites a mismatched pin unless [allowChangedHostKey] is explicitly true.
     */
    fun verifyHostKey(
        host: String,
        port: Int = 22,
        fingerprintSha256: String,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        allowChangedHostKey: Boolean = false,
        pinStore: TofuPinStore = defaultPinStore,
        keyType: String = ""
    ): HostKeyCheckResult {
        val cleanProfile = normalizeProfileId(networkProfileId)
        val targetKey = targetPinKey(host, port)
        val cleanFp = fingerprintSha256.trim()
        val now = System.currentTimeMillis()
        synchronized(pinStore) {
            val existing = pinStore.getSshHostPin(cleanProfile, targetKey)
            if (existing == null) {
                pinStore.saveSshHostPin(
                    SshKnownHostPin(
                        networkProfileId = cleanProfile,
                        targetKey = targetKey,
                        keyType = keyType,
                        sha256Fingerprint = cleanFp,
                        firstSeenMs = now,
                        lastVerifiedMs = now
                    )
                )
                return HostKeyCheckResult.Trusted(firstSeen = true, fingerprintSha256 = cleanFp)
            }
            if (existing.sha256Fingerprint == cleanFp) {
                pinStore.saveSshHostPin(
                    existing.copy(
                        keyType = keyType.ifBlank { existing.keyType },
                        lastVerifiedMs = now
                    )
                )
                return HostKeyCheckResult.Trusted(firstSeen = false, fingerprintSha256 = cleanFp)
            }
            if (allowChangedHostKey) {
                pinStore.saveSshHostPin(
                    existing.copy(
                        sha256Fingerprint = cleanFp,
                        keyType = keyType.ifBlank { existing.keyType },
                        lastVerifiedMs = now
                    )
                )
                return HostKeyCheckResult.Trusted(firstSeen = false, fingerprintSha256 = cleanFp)
            }
            return HostKeyCheckResult.Mismatch(
                expectedFingerprint = existing.sha256Fingerprint,
                actualFingerprint = cleanFp
            )
        }
    }

    fun getPinnedHostKey(
        host: String,
        port: Int = 22,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        pinStore: TofuPinStore = defaultPinStore
    ): String? = pinStore.getSshHostPin(normalizeProfileId(networkProfileId), targetPinKey(host, port))?.sha256Fingerprint

    fun clearHostKeyPin(
        host: String,
        port: Int = 22,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        pinStore: TofuPinStore = defaultPinStore
    ) {
        pinStore.clearSshHostPin(normalizeProfileId(networkProfileId), targetPinKey(host, port))
    }

    val defaultHostKeyVerifier: HostKeyVerifier = object : HostKeyVerifier {
        override fun verifyAndPin(
            host: String,
            port: Int,
            fingerprintSha256: String,
            allowChangedHostKey: Boolean
        ): HostKeyCheckResult = verifyHostKey(host, port, fingerprintSha256, DEFAULT_PROFILE_ID, allowChangedHostKey, defaultPinStore)

        override fun getPinnedFingerprint(host: String, port: Int): String? =
            getPinnedHostKey(host, port, DEFAULT_PROFILE_ID, defaultPinStore)

        override fun clearPins() {
            StoreBackedTofuHostKeyVerifier(defaultPinStore, DEFAULT_PROFILE_ID).clearPins()
        }
    }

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
            val keyType = runCatching { HostKey(targetHost, key).type.orEmpty() }.getOrDefault("")
            val res = if (verifier is StoreBackedTofuHostKeyVerifier) {
                verifier.verifyWithKeyType(targetHost, targetPort, fp, allowChangedHostKey, keyType)
            } else {
                verifier.verifyAndPin(targetHost, targetPort, fp, allowChangedHostKey)
            }
            return when (res) {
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

    /**
     * Read-only unauthenticated KEX probe returning the server's SSH host key `SHA256:...`
     * fingerprint (zero credentials sent).
     */
    fun probeHostKeySha256(host: String, port: Int = 22, timeoutMs: Int = 450): String = runCatching {
        val jsch = JSch()
        var captured = ""
        jsch.hostKeyRepository = object : HostKeyRepository {
            override fun check(h: String?, key: ByteArray?): Int {
                if (key != null && key.isNotEmpty()) {
                    captured = computeHostKeySha256(key)
                }
                return HostKeyRepository.NOT_INCLUDED
            }
            override fun add(hostkey: HostKey?, ui: UserInfo?) {}
            override fun remove(host: String?, type: String?) {}
            override fun remove(host: String?, type: String?, key: ByteArray?) {}
            override fun getKnownHostsRepositoryID(): String = "NetSentinel-ProbeOnly"
            override fun getHostKey(): Array<HostKey> = emptyArray()
            override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()
        }
        val session = jsch.getSession("probe", host, port)
        session.timeout = timeoutMs.coerceIn(150, 2000)
        session.setConfig(Properties().apply {
            put("StrictHostKeyChecking", "yes")
        })
        try {
            session.connect(timeoutMs.coerceIn(150, 2000))
        } catch (_: Exception) {
        } finally {
            runCatching { session.disconnect() }
        }
        captured
    }.getOrDefault("")

    suspend fun executeCommand(
        host: String,
        port: Int = 22,
        username: String,
        password: String,
        command: String,
        timeoutMs: Int = 10_000,
        allowChangedHostKey: Boolean = false,
        hostKeyVerifier: HostKeyVerifier? = null,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        pinStore: TofuPinStore = defaultPinStore
    ): Result<String> = withContext(Dispatchers.IO) {
        val safeTimeoutMs = timeoutMs.coerceIn(500, 120_000)
        var session: com.jcraft.jsch.Session? = null
        var channel: ChannelExec? = null
        var passBytes: ByteArray? = null
        val effectiveVerifier = hostKeyVerifier ?: StoreBackedTofuHostKeyVerifier(pinStore, networkProfileId)
        val tofuRepo = TofuHostKeyRepository(host, port, allowChangedHostKey, effectiveVerifier)
        try {
            val jsch = JSch()
            jsch.hostKeyRepository = tofuRepo
            session = jsch.getSession(username, host, port)
            passBytes = password.toByteArray(Charsets.UTF_8)
            session.setPassword(passBytes)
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
            passBytes?.fill(0)
        }
    }
}
