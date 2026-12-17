package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.model.MikroTikResourceInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * Pure-Kotlin MikroTik RouterOS Binary API client (ports 8728 / TLS 8729).
 * Supports RouterOS >= 6.43 plain auth and legacy MD5 challenge auth,
 * live system telemetry, interface/DHCP/connection inspection, active firewall IP blocking,
 * strict Long-safe length decoding, mandatory !done framing verification, and optional LAN TLS TOFU pinning.
 */
object MikroTikApiClient {

    private class MikroTikApiTrapException(message: String) : IllegalStateException(message)

    fun lastObservedCertSha256(host: String): String? = LanTlsPinning.lastObservedCertSha256(host)
    fun lastObservedCertSha256(
        host: String,
        port: Int,
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): String? = LanTlsPinning.lastObservedCertSha256(host, port, networkProfileId, pinStore)

    suspend fun fetchDashboard(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): MikroTikResourceInfo = withContext(Dispatchers.IO) {
        var sock: Socket? = null
        try {
            sock = openSocket(host, port, useTls, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            val input = sock.getInputStream()
            val out = sock.getOutputStream()
            login(input, out, username, password)

            val identity = runSectionBestEffort(input, out, listOf("/system/identity/print"))
                .firstOrNull()?.get("name").orEmpty()
            val res = runCommand(input, out, listOf("/system/resource/print")).firstOrNull().orEmpty()
            val ifaces = runSectionBestEffort(input, out, listOf("/interface/print")).take(40)
            val leases = runSectionBestEffort(input, out, listOf("/ip/dhcp-server/lease/print")).take(80)
            // Bound connection table tracking via =count-only= so busy core routers never stream 50,000 rows
            val conns = fetchConnectionSummaryBounded(input, out)
            val fwRules = runSectionBestEffort(input, out, listOf("/ip/firewall/filter/print")).take(60)

            MikroTikResourceInfo(
                identity = identity,
                boardName = res["board-name"].orEmpty(),
                version = res["version"].orEmpty(),
                uptime = res["uptime"].orEmpty(),
                cpuLoadPercent = res["cpu-load"]?.toIntOrNull() ?: 0,
                freeMemoryBytes = res["free-memory"]?.toLongOrNull() ?: 0L,
                totalMemoryBytes = res["total-memory"]?.toLongOrNull() ?: 0L,
                interfaces = ifaces,
                dhcpLeases = leases,
                activeConnections = conns,
                firewallRules = fwRules
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            MikroTikResourceInfo(error = e.message ?: "Lỗi kết nối MikroTik RouterOS API")
        } finally {
            runCatching { sock?.close() }
        }
    }

    /**
     * Runs an optional dashboard section: catches per-section RouterOS `!trap` cleanly
     * (after `!done` has already been drained by `runCommand`) without aborting unrelated sections,
     * while propagating fatal/IO/EOF errors so broken sockets are closed cleanly.
     */
    private fun runSectionBestEffort(
        input: InputStream,
        out: OutputStream,
        words: List<String>
    ): List<Map<String, String>> = try {
        runCommand(input, out, words)
    } catch (_: MikroTikApiTrapException) {
        emptyList()
    }

    suspend fun blockIpOnRouter(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        targetIp: String,
        listName: String = "NetSentinel_Block",
        comment: String = "Blocked by NetSentinel OS",
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> = withContext(Dispatchers.IO) {
        var sock: Socket? = null
        try {
            sock = openSocket(host, port, useTls, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            val input = sock.getInputStream()
            val out = sock.getOutputStream()
            login(input, out, username, password)

            runCommand(
                input,
                out,
                listOf(
                    "/ip/firewall/address-list/add",
                    "=list=$listName",
                    "=address=$targetIp",
                    "=comment=$comment"
                )
            )
            Result.success("Đã thêm $targetIp vào danh sách chặn '$listName' trên MikroTik $host")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { sock?.close() }
        }
    }

    suspend fun disableIpService(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        serviceName: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> = withContext(Dispatchers.IO) {
        val cleanSvc = serviceName.trim().lowercase()
        if (cleanSvc !in setOf("telnet", "ftp", "www", "api", "winbox", "ssh", "www-ssl", "api-ssl")) {
            return@withContext Result.failure(IllegalArgumentException("Dịch vụ RouterOS không hợp lệ: $serviceName"))
        }
        var sock: Socket? = null
        try {
            sock = openSocket(host, port, useTls, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            val input = sock.getInputStream()
            val out = sock.getOutputStream()
            login(input, out, username, password)
            val services = runCommand(input, out, listOf("/ip/service/print"))
            val svcId = services.firstOrNull { it["name"].equals(cleanSvc, ignoreCase = true) }?.get(".id")
                ?: return@withContext Result.failure(IllegalStateException("Không tìm thấy dịch vụ '$cleanSvc' trên $host"))
            runCommand(input, out, listOf("/ip/service/set", "=.id=$svcId", "=disabled=yes"))
            Result.success("Đã tắt dịch vụ '$cleanSvc' trên MikroTik $host qua RouterOS API")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { sock?.close() }
        }
    }

    suspend fun configureSecureDns(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        serversCsv: String,
        allowSelfSignedLan: Boolean = false,
        allowRemoteRequests: Boolean? = null,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> = withContext(Dispatchers.IO) {
        var sock: Socket? = null
        try {
            sock = openSocket(host, port, useTls, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            val input = sock.getInputStream()
            val out = sock.getOutputStream()
            login(input, out, username, password)
            val words = buildList {
                add("/ip/dns/set")
                add("=servers=${serversCsv.trim()}")
                if (allowRemoteRequests != null) {
                    add("=allow-remote-requests=${if (allowRemoteRequests) "yes" else "no"}")
                }
            }
            runCommand(input, out, words)
            Result.success("Đã thiết lập DNS an toàn ($serversCsv) trên MikroTik $host")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { sock?.close() }
        }
    }

    suspend fun addFirewallDropPort(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        chain: String,
        protocol: String,
        dstPort: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> = withContext(Dispatchers.IO) {
        val safeChain = chain.lowercase().takeIf { it in setOf("input", "forward", "output") } ?: "input"
        val safeProto = protocol.lowercase().takeIf { it in setOf("tcp", "udp") } ?: "tcp"
        var sock: Socket? = null
        try {
            sock = openSocket(host, port, useTls, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            val input = sock.getInputStream()
            val out = sock.getOutputStream()
            login(input, out, username, password)
            runCommand(
                input,
                out,
                listOf(
                    "/ip/firewall/filter/add",
                    "=chain=$safeChain",
                    "=protocol=$safeProto",
                    "=dst-port=${dstPort.trim()}",
                    "=action=drop",
                    "=comment=${comment.ifBlank { "NetSentinel-AI Drop $safeProto/$dstPort" }}"
                )
            )
            Result.success("Đã thêm rule DROP $safeProto/$dstPort (chain=$safeChain) trên MikroTik $host")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { sock?.close() }
        }
    }

    suspend fun isolateHostFromWan(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        srcAddress: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> = executeRawApiCommand(
        host, port, username, password, useTls,
        listOf(
            "/ip/firewall/filter/add",
            "=chain=forward",
            "=src-address=${srcAddress.trim()}",
            "=dst-address-type=!local",
            "=action=drop",
            "=comment=${comment.ifBlank { "NetSentinel-AI Isolate WAN" }}"
        ),
        allowSelfSignedLan = allowSelfSignedLan,
        pinnedCertSha256 = pinnedCertSha256,
        networkProfileId = networkProfileId,
        pinStore = pinStore
    ).map { "Đã cô lập chiều ra WAN cho $srcAddress trên MikroTik $host" }

    suspend fun setSimpleQueueLimit(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        targetIp: String,
        maxLimit: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> = executeRawApiCommand(
        host, port, username, password, useTls,
        listOf(
            "/queue/simple/add",
            "=name=NetSentinel_QoS_${targetIp.replace(".", "_").replace("/", "_")}",
            "=target=${targetIp.trim()}",
            "=max-limit=${maxLimit.trim()}",
            "=comment=${comment.ifBlank { "NetSentinel-AI QoS" }}"
        ),
        allowSelfSignedLan = allowSelfSignedLan,
        pinnedCertSha256 = pinnedCertSha256,
        networkProfileId = networkProfileId,
        pinStore = pinStore
    ).map { "Đã giới hạn băng thông $targetIp = $maxLimit trên MikroTik $host" }

    suspend fun addNatPortForward(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        protocol: String,
        wanPort: String,
        lanIp: String,
        lanPort: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> {
        val normProto = protocol.trim().lowercase()
        if (normProto !in setOf("tcp", "udp")) {
            return Result.failure(IllegalArgumentException("Giao thức NAT không hợp lệ (chỉ hỗ trợ tcp/udp): $protocol"))
        }
        return executeRawApiCommand(
            host, port, username, password, useTls,
            listOf(
                "/ip/firewall/nat/add",
                "=chain=dstnat",
                "=protocol=$normProto",
                "=dst-port=${wanPort.trim()}",
                "=action=dst-nat",
                "=to-addresses=${lanIp.trim()}",
                "=to-ports=${lanPort.trim()}",
                "=comment=${comment.ifBlank { "NetSentinel-AI NAT" }}"
            ),
            allowSelfSignedLan = allowSelfSignedLan,
            pinnedCertSha256 = pinnedCertSha256,
            networkProfileId = networkProfileId,
            pinStore = pinStore
        ).map { "Đã mở Port Forward $normProto:$wanPort -> $lanIp:$lanPort trên MikroTik $host" }
    }

    suspend fun addStaticDhcpLease(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        ip: String,
        mac: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<String> = executeRawApiCommand(
        host, port, username, password, useTls,
        listOf(
            "/ip/dhcp-server/lease/add",
            "=address=${ip.trim()}",
            "=mac-address=${mac.trim().uppercase()}",
            "=comment=${comment.ifBlank { "NetSentinel-AI Static Lease" }}"
        ),
        allowSelfSignedLan = allowSelfSignedLan,
        pinnedCertSha256 = pinnedCertSha256,
        networkProfileId = networkProfileId,
        pinStore = pinStore
    ).map { "Đã cố định IP $ip cho MAC $mac trên MikroTik $host" }

    suspend fun executeRawApiCommand(
        host: String,
        port: Int = 8728,
        username: String,
        password: String,
        useTls: Boolean = false,
        words: List<String>,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Result<List<Map<String, String>>> = withContext(Dispatchers.IO) {
        var sock: Socket? = null
        try {
            sock = openSocket(host, port, useTls, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore)
            val input = sock.getInputStream()
            val out = sock.getOutputStream()
            login(input, out, username, password)
            val rows = runCommand(input, out, words)
            Result.success(rows)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { sock?.close() }
        }
    }

    private fun openSocket(
        host: String,
        port: Int,
        useTls: Boolean,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): Socket {
        return if (useTls) {
            val sslInfo = LanTlsPinning.createSslContextIfNeeded(
                host = host,
                allowSelfSignedLan = allowSelfSignedLan,
                pinnedCertSha256 = pinnedCertSha256,
                port = port,
                networkProfileId = networkProfileId,
                pinStore = pinStore
            )
            val s = if (sslInfo != null) {
                sslInfo.first.socketFactory.createSocket().also { sock ->
                    if (!sslInfo.second && sock is SSLSocket) {
                        sock.sslParameters = sock.sslParameters.apply {
                            endpointIdentificationAlgorithm = "HTTPS"
                        }
                    }
                }
            } else {
                SSLContext.getDefault().socketFactory.createSocket().also { sock ->
                    if (sock is SSLSocket) {
                        sock.sslParameters = sock.sslParameters.apply {
                            endpointIdentificationAlgorithm = "HTTPS"
                        }
                    }
                }
            }
            try {
                s.connect(InetSocketAddress(host, port), 5000)
                s.soTimeout = 7000
                s
            } catch (e: Exception) {
                runCatching { s.close() }
                throw e
            }
        } else {
            val s = Socket()
            try {
                s.connect(InetSocketAddress(host, port), 5000)
                s.soTimeout = 7000
                s
            } catch (e: Exception) {
                runCatching { s.close() }
                throw e
            }
        }
    }

    private fun login(input: InputStream, out: OutputStream, username: String, password: String) {
        // Post-6.43 single-step login (drain full frame until !done so socket stays clean if !trap arrives)
        writeSentence(out, listOf("/login", "=name=$username", "=password=$password"))
        var firstAttemptOutcome = readLoginFrame(input)

        if (firstAttemptOutcome.trapError != null && firstAttemptOutcome.ret == null) {
            // Pre-6.43 RouterOS rejects `/login =name=... =password=...` with !trap; retry bare `/login` challenge ONLY once.
            writeSentence(out, listOf("/login"))
            val bareOutcome = readLoginFrame(input)
            if (bareOutcome.trapError != null) {
                throw IllegalStateException("MikroTik API lỗi đăng nhập: ${bareOutcome.trapError}")
            }
            val challengeRet = bareOutcome.ret
                ?: throw IllegalStateException(
                    "MikroTik API lỗi đăng nhập (máy chủ từ chối xác thực hoặc thiếu challenge =ret=): ${firstAttemptOutcome.trapError}"
                )
            performLegacyChallengeLogin(input, out, username, password, challengeRet)
            return
        }

        if (firstAttemptOutcome.trapError != null) {
            throw IllegalStateException("MikroTik API lỗi đăng nhập: ${firstAttemptOutcome.trapError}")
        }
        val ret = firstAttemptOutcome.ret
        if (ret != null) {
            performLegacyChallengeLogin(input, out, username, password, ret)
        }
    }

    private data class LoginFrameOutcome(
        val sawDone: Boolean,
        val ret: String?,
        val trapError: String?
    )

    private fun readLoginFrame(input: InputStream): LoginFrameOutcome {
        var ret: String? = null
        var trapError: String? = null
        while (true) {
            val sentence = readSentence(input)
            if (sentence.isEmpty()) continue
            when (sentence[0]) {
                "!done" -> {
                    ret = sentence.firstOrNull { it.startsWith("=ret=") }?.removePrefix("=ret=") ?: ret
                    return LoginFrameOutcome(sawDone = true, ret = ret, trapError = trapError)
                }
                "!trap" -> {
                    val msg = sentence.firstOrNull { it.startsWith("=message=") }?.removePrefix("=message=")
                        ?: sentence.joinToString(" ")
                    if (trapError == null) trapError = msg
                }
                "!fatal" -> {
                    val err = sentence.firstOrNull { it.startsWith("=message=") }?.removePrefix("=message=")
                        ?: sentence.joinToString(" ")
                    throw IOException("MikroTik API fatal: $err")
                }
            }
        }
    }

    private fun performLegacyChallengeLogin(
        input: InputStream,
        out: OutputStream,
        username: String,
        password: String,
        retHex: String
    ) {
        val challenge = hexToBytes(retHex)
        val md5 = MessageDigest.getInstance("MD5")
        md5.update(byteArrayOf(0x00))
        md5.update(password.toByteArray(Charsets.UTF_8))
        md5.update(challenge)
        val response = "00" + md5.digest().joinToString("") { "%02x".format(it) }
        writeSentence(out, listOf("/login", "=name=$username", "=response=$response"))
        val legacyOutcome = readLoginFrame(input)
        if (legacyOutcome.trapError != null || !legacyOutcome.sawDone) {
            throw IllegalStateException("Đăng nhập MikroTik thất bại: ${legacyOutcome.trapError ?: "no !done"}")
        }
    }

    private fun fetchConnectionSummaryBounded(input: InputStream, out: OutputStream): List<Map<String, String>> {
        return try {
            val (rows, doneRet) = runCommandWithDoneRet(
                input,
                out,
                listOf("/ip/firewall/connection/print", "=count-only=")
            )
            if (rows.isNotEmpty()) {
                rows.take(80)
            } else {
                val count = doneRet?.trim()?.toIntOrNull()?.coerceIn(0, 50_000) ?: 0
                if (count > 0) {
                    java.util.Collections.nCopies(count, mapOf("count" to count.toString()))
                } else {
                    emptyList()
                }
            }
        } catch (_: MikroTikApiTrapException) {
            emptyList()
        }
    }

    private const val MAX_API_WORD_BYTES = 1_048_576
    private const val MAX_WORDS_PER_SENTENCE = 256
    private const val MAX_ROWS_PER_COMMAND = 2_000
    private const val MAX_TOTAL_SENTENCES = 50_000

    private fun runCommand(input: InputStream, out: OutputStream, words: List<String>): List<Map<String, String>> =
        runCommandWithDoneRet(input, out, words).first

    private fun runCommandWithDoneRet(
        input: InputStream,
        out: OutputStream,
        words: List<String>
    ): Pair<List<Map<String, String>>, String?> {
        writeSentence(out, words)
        val rows = mutableListOf<Map<String, String>>()
        var seenSentences = 0
        var sawDone = false
        var doneRet: String? = null
        var trapError: String? = null

        while (seenSentences < MAX_TOTAL_SENTENCES) {
            val sentence = readSentence(input) // Throws EOFException on premature EOF
            seenSentences++
            if (sentence.isEmpty()) continue
            when (sentence[0]) {
                "!re" -> {
                    if (rows.size < MAX_ROWS_PER_COMMAND) {
                        val map = LinkedHashMap<String, String>()
                        for (w in sentence.drop(1)) {
                            if (w.startsWith("=")) {
                                val eq = w.indexOf('=', 1)
                                if (eq > 1) {
                                    map[w.substring(1, eq)] = w.substring(eq + 1)
                                }
                            }
                        }
                        rows += map
                    }
                }
                "!done" -> {
                    sawDone = true
                    doneRet = sentence.firstOrNull { it.startsWith("=ret=") }?.removePrefix("=ret=")
                    break
                }
                "!trap" -> {
                    // Drain the trailing !done sentence before raising so socket stays synchronized for subsequent commands
                    val err = sentence.firstOrNull { it.startsWith("=message=") }?.removePrefix("=message=")
                        ?: sentence.joinToString(" ")
                    if (trapError == null) trapError = err
                }
                "!fatal" -> {
                    val err = sentence.firstOrNull { it.startsWith("=message=") }?.removePrefix("=message=")
                        ?: sentence.joinToString(" ")
                    throw IOException("MikroTik API fatal: $err")
                }
            }
        }
        if (!sawDone) {
            if (seenSentences >= MAX_TOTAL_SENTENCES) {
                throw IOException("RouterOS API vượt giới hạn $MAX_TOTAL_SENTENCES sentence trước khi nhận !done")
            }
            throw EOFException("RouterOS API ngắt kết nối trước khi nhận !done")
        }
        if (trapError != null) {
            throw MikroTikApiTrapException("MikroTik API: $trapError")
        }
        return rows to doneRet
    }

    fun writeSentence(out: OutputStream, words: List<String>) {
        val baos = ByteArrayOutputStream()
        for (word in words) {
            val bytes = word.toByteArray(Charsets.UTF_8)
            baos.write(encodeLength(bytes.size))
            baos.write(bytes)
        }
        baos.write(0) // Empty word terminates sentence
        out.write(baos.toByteArray())
        out.flush()
    }

    fun readSentence(input: InputStream): List<String> {
        val words = mutableListOf<String>()
        while (true) {
            val len = decodeLength(input)
            if (len < 0) {
                throw EOFException("Ngắt kết nối RouterOS API trước khi kết thúc sentence")
            }
            if (len == 0) break
            if (words.size >= MAX_WORDS_PER_SENTENCE) {
                throw IllegalStateException("RouterOS API sentence vượt quá giới hạn $MAX_WORDS_PER_SENTENCE từ")
            }
            if (len > MAX_API_WORD_BYTES) {
                throw IOException("RouterOS API word length vượt giới hạn an toàn ($len bytes)")
            }
            val buf = ByteArray(len)
            var off = 0
            while (off < len) {
                val r = input.read(buf, off, len - off)
                if (r < 0) throw EOFException("Ngắt kết nối RouterOS API")
                off += r
            }
            words += String(buf, Charsets.UTF_8)
        }
        return words
    }

    fun encodeLength(len: Int): ByteArray = when {
        len < 0x80 -> byteArrayOf(len.toByte())
        len < 0x4000 -> {
            val v = len or 0x8000
            byteArrayOf(((v ushr 8) and 0xFF).toByte(), (v and 0xFF).toByte())
        }
        len < 0x200000 -> {
            val v = len or 0xC00000
            byteArrayOf(((v ushr 16) and 0xFF).toByte(), ((v ushr 8) and 0xFF).toByte(), (v and 0xFF).toByte())
        }
        len < 0x10000000 -> {
            val v = len or 0xE0000000.toInt()
            byteArrayOf(
                ((v ushr 24) and 0xFF).toByte(),
                ((v ushr 16) and 0xFF).toByte(),
                ((v ushr 8) and 0xFF).toByte(),
                (v and 0xFF).toByte()
            )
        }
        else -> byteArrayOf(
            0xF0.toByte(),
            ((len ushr 24) and 0xFF).toByte(),
            ((len ushr 16) and 0xFF).toByte(),
            ((len ushr 8) and 0xFF).toByte(),
            (len and 0xFF).toByte()
        )
    }

    fun decodeLength(input: InputStream): Int {
        val b0 = input.read()
        if (b0 < 0) return -1
        val len: Long = when {
            (b0 and 0x80) == 0 -> b0.toLong()
            (b0 and 0xC0) == 0x80 ->
                (((b0 and 0x3F).toLong()) shl 8) or readByteOrThrow(input).toLong()
            (b0 and 0xE0) == 0xC0 ->
                (((b0 and 0x1F).toLong()) shl 16) or
                    (readByteOrThrow(input).toLong() shl 8) or
                    readByteOrThrow(input).toLong()
            (b0 and 0xF0) == 0xE0 ->
                (((b0 and 0x0F).toLong()) shl 24) or
                    (readByteOrThrow(input).toLong() shl 16) or
                    (readByteOrThrow(input).toLong() shl 8) or
                    readByteOrThrow(input).toLong()
            b0 == 0xF0 ->
                (readByteOrThrow(input).toLong() shl 24) or
                    (readByteOrThrow(input).toLong() shl 16) or
                    (readByteOrThrow(input).toLong() shl 8) or
                    readByteOrThrow(input).toLong()
            else ->
                throw IOException("RouterOS API length prefix byte không hợp lệ: 0x${b0.toString(16)}")
        }
        if (len < 0L || len > MAX_API_WORD_BYTES.toLong()) {
            throw IOException("RouterOS API word length vượt giới hạn an toàn ($len bytes)")
        }
        return len.toInt()
    }

    private fun readByteOrThrow(input: InputStream): Int {
        val b = input.read()
        if (b < 0) throw EOFException("Unexpected EOF in RouterOS API")
        return b and 0xFF
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Challenge hex không hợp lệ (độ dài lẻ)" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
