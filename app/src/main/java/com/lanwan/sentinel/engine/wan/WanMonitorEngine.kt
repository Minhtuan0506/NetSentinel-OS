package com.lanwan.sentinel.engine.wan

import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.mgmt.TlsAuditProbeHelper
import com.lanwan.sentinel.model.SslCertAuditResult
import com.lanwan.sentinel.model.WanTelemetry
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.json.JSONObject
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Enterprise WAN Perimeter Monitoring Engine:
 * Public IP / ISP / ASN lookup, ICMP/TCP Ping with jitter, TTL Traceroute,
 * Real HTTP Throughput Speed Test, SSL/TLS Certificate Audit, and DNS Integrity Check.
 */
object WanMonitorEngine {

    private const val MAX_WAN_HTTP_BYTES = 16 * 1024
    private val IPV4_CANDIDATE_REGEX = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3})\b""")
    private val PING_TIME_REGEX = Regex("""time=([0-9.]+)\s*ms""", RegexOption.IGNORE_CASE)
    private val SAFE_HOST_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")

    data class TracerouteHop(
        val ttl: Int,
        val hopIp: String,
        val rttMs: Long,
        val reachedTarget: Boolean
    )

    private fun readHttpBounded(inp: InputStream, maxBytes: Int = MAX_WAN_HTTP_BYTES): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var total = 0
        inp.use { stream ->
            while (true) {
                val r = stream.read(buf)
                if (r <= 0) break
                val take = minOf(r, maxBytes - total)
                if (take > 0) {
                    out.write(buf, 0, take)
                    total += take
                }
                if (total >= maxBytes) break
            }
        }
        return out.toString("UTF-8")
    }

    fun applyFallbackPublicIp(
        existing: WanTelemetry,
        newIp: String,
        nowMs: Long = System.currentTimeMillis()
    ): WanTelemetry {
        val cleanIp = newIp.trim()
        val ipChanged = cleanIp != existing.publicIp.trim()
        return existing.copy(
            publicIp = cleanIp,
            isp = if (ipChanged) "—" else existing.isp.ifBlank { "—" },
            asn = if (ipChanged) "—" else existing.asn.ifBlank { "—" },
            country = if (ipChanged) "—" else existing.country.ifBlank { "—" },
            city = if (ipChanged) "—" else existing.city.ifBlank { "—" },
            lastUpdatedMs = nowMs
        )
    }

    fun applyFailedPublicWanInfo(
        existing: WanTelemetry,
        nowMs: Long = System.currentTimeMillis()
    ): WanTelemetry = existing.copy(
        publicIp = "Không thể kết nối WAN",
        isp = "—",
        asn = "—",
        country = "—",
        city = "—",
        lastUpdatedMs = nowMs
    )

    suspend fun fetchPublicWanInfo(existing: WanTelemetry): WanTelemetry = withContext(Dispatchers.IO) {
        try {
            val conn = (URL("https://ipinfo.io/json").openConnection() as HttpURLConnection).apply {
                connectTimeout = 4500
                readTimeout = 4500
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "NetSentinelOS/2.5")
            }
            val body = try {
                if (conn.responseCode in 200..299) readHttpBounded(conn.inputStream, MAX_WAN_HTTP_BYTES) else ""
            } finally {
                conn.disconnect()
            }
            if (body.isNotBlank()) {
                val obj = JSONObject(body)
                val ip = obj.optString("ip", "").trim().ifBlank { "Không rõ" }
                val org = obj.optString("org", "").trim().ifBlank { "—" }
                val asn = org.substringBefore(" ").takeIf { it.startsWith("AS") } ?: "—"
                val isp = org.removePrefix(asn).trim().ifBlank { org }
                val country = obj.optString("country", "").trim().ifBlank { "—" }
                val city = obj.optString("city", "").trim().ifBlank { "—" }
                return@withContext existing.copy(
                    publicIp = ip,
                    isp = isp,
                    asn = asn,
                    country = country,
                    city = city,
                    lastUpdatedMs = System.currentTimeMillis()
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        }

        // Fallback plain IP lookup with explicit connect/read timeouts & bounded 16KB read
        try {
            val conn = (URL("https://api.ipify.org").openConnection() as HttpURLConnection).apply {
                connectTimeout = 4500
                readTimeout = 4500
                setRequestProperty("User-Agent", "NetSentinelOS/2.5")
            }
            val ip = try {
                if (conn.responseCode in 200..299) readHttpBounded(conn.inputStream, MAX_WAN_HTTP_BYTES).trim() else ""
            } finally {
                conn.disconnect()
            }
            if (ip.isBlank()) throw IllegalStateException("Empty IP response")
            return@withContext applyFallbackPublicIp(existing, ip)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            applyFailedPublicWanInfo(existing)
        }
    }

    /**
     * Executes a single ping probe (uses native `/system/bin/ping -n` for exact ICMP RTT).
     * Defaults [allowTcpFallback] to false so loss/jitter forensics never mask real ICMP packet loss as 0%.
     * Returns RTT in ms, or -1L on packet loss / timeout.
     */
    suspend fun pingOnce(
        host: String,
        timeoutSec: Int = 1,
        allowTcpFallback: Boolean = false
    ): Long = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        if (!SAFE_HOST_REGEX.matches(cleanHost)) return@withContext -1L
        val safeTimeout = timeoutSec.coerceIn(1, 10)
        var proc: Process? = null
        try {
            proc = ProcessBuilder("/system/bin/ping", "-n", "-c", "1", "-W", safeTimeout.toString(), cleanHost)
                .redirectErrorStream(true)
                .start()
            runCatching { proc.outputStream.close() }
            val finished = proc.waitFor(safeTimeout + 2L, TimeUnit.SECONDS)
            if (finished) {
                val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
                if (proc.exitValue() == 0) {
                    val m = PING_TIME_REGEX.find(out)
                    val rtt = m?.groupValues?.get(1)?.toDoubleOrNull()?.toLong()?.coerceAtLeast(1L)
                    return@withContext rtt ?: 1L
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        } finally {
            runCatching { proc?.outputStream?.close() }
            runCatching { proc?.inputStream?.close() }
            runCatching { proc?.errorStream?.close() }
            runCatching { proc?.destroyForcibly() }
        }

        if (!allowTcpFallback) return@withContext -1L

        // Optional fallback TCP/ICMP reachability (only when explicitly requested)
        val t0 = System.nanoTime()
        val ok = try {
            Socket().use { s ->
                s.connect(InetSocketAddress(cleanHost, 443), safeTimeout * 1000)
                true
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            try {
                InetAddress.getByName(cleanHost).isReachable(safeTimeout * 1000)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Exception) {
                false
            }
        }
        if (ok) ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L) else -1L
    }

    /**
     * Pure parser for `/system/bin/ping -n -c 1 -t <ttl>` output.
     * Drops the initial `PING ...` header line and truncates before `ping statistics` so timeout
     * footers (which echo targetIp) NEVER trigger false target-reached hops.
     * Returns Pair(hopIp, Pair(rttMs, reached)).
     */
    fun parseTraceroutePingOutput(
        output: String,
        targetIp: String,
        elapsedMs: Long
    ): Pair<String, Pair<Long, Boolean>> {
        if (output.isBlank()) return "*" to (-1L to false)
        val rawLines = output.lines()
        val afterHeader = if (rawLines.firstOrNull()?.trimStart()?.startsWith("PING", ignoreCase = true) == true) {
            rawLines.drop(1)
        } else {
            rawLines
        }
        val bodyLines = afterHeader
            .takeWhile { !it.contains("ping statistics", ignoreCase = true) }
            .filter { it.contains("from ", ignoreCase = true) }

        val safeElapsed = elapsedMs.coerceAtLeast(1L)
        for (line in bodyLines) {
            val fromIdx = line.indexOf("from ", ignoreCase = true)
            if (fromIdx < 0) continue
            val afterFrom = line.substring(fromIdx + 5)
            val hopIp = IPV4_CANDIDATE_REGEX
                .findAll(afterFrom)
                .map { it.groupValues[1] }
                .firstOrNull { PacketCodec.parseIpv4Bytes(it) != null }
                ?: continue

            val isTimeExceeded = line.contains("time to live exceeded", ignoreCase = true) ||
                line.contains("time exceeded", ignoreCase = true) ||
                line.contains("ttl exceeded", ignoreCase = true)
            val isErrorReply = isTimeExceeded ||
                line.contains("unreachable", ignoreCase = true) ||
                line.contains("packet filtered", ignoreCase = true) ||
                line.contains("redirect", ignoreCase = true) ||
                line.contains("communication prohibited", ignoreCase = true) ||
                line.contains("prohibited", ignoreCase = true) ||
                line.contains("frag needed", ignoreCase = true) ||
                line.contains("fragmentation needed", ignoreCase = true) ||
                line.contains("source quench", ignoreCase = true) ||
                line.contains("parameter problem", ignoreCase = true)
            val isEchoReply = !isErrorReply &&
                (line.contains("bytes from", ignoreCase = true) ||
                    (line.contains("icmp_seq", ignoreCase = true) &&
                        (line.contains("ttl=", ignoreCase = true) || PING_TIME_REGEX.containsMatchIn(line))))

            val timeMatch = PING_TIME_REGEX.find(line)
            val rtt = timeMatch?.groupValues?.get(1)?.toDoubleOrNull()?.toLong()?.coerceAtLeast(1L) ?: safeElapsed
            return hopIp to (rtt to isEchoReply)
        }
        return "*" to (-1L to false)
    }

    suspend fun runTraceroute(
        host: String,
        maxHops: Int = 18,
        onHop: (TracerouteHop) -> Unit
    ): List<TracerouteHop> = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        if (!SAFE_HOST_REGEX.matches(cleanHost)) return@withContext emptyList()
        val targetIp = runCatching {
            InetAddress.getAllByName(cleanHost).firstOrNull { it is java.net.Inet4Address }?.hostAddress
                ?: InetAddress.getByName(cleanHost).hostAddress
        }.getOrNull() ?: cleanHost
        val hops = mutableListOf<TracerouteHop>()

        for (ttl in 1..maxHops.coerceIn(1, 30)) {
            if (!currentCoroutineContext().isActive) break
            val t0 = System.nanoTime()
            var hopIp = "*"
            var rtt = -1L
            var reached = false
            var proc: Process? = null

            try {
                // -n forces numeric-only output so slow reverse-DNS PTR lookups never timeout hops or break IP parsing!
                proc = ProcessBuilder("/system/bin/ping", "-n", "-c", "1", "-t", ttl.toString(), "-W", "1", targetIp)
                    .redirectErrorStream(true)
                    .start()
                runCatching { proc.outputStream.close() }
                val finished = proc.waitFor(3L, TimeUnit.SECONDS)
                val text = if (finished) BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() } else ""
                val elapsed = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)

                val (parsedIp, meta) = parseTraceroutePingOutput(text, targetIp, elapsed)
                hopIp = parsedIp
                rtt = meta.first
                reached = meta.second
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
            } finally {
                runCatching { proc?.outputStream?.close() }
                runCatching { proc?.inputStream?.close() }
                runCatching { proc?.errorStream?.close() }
                runCatching { proc?.destroyForcibly() }
            }

            val hop = TracerouteHop(ttl, hopIp, rtt, reached)
            hops += hop
            onHop(hop)
            if (reached) break
        }
        hops
    }

    private const val SPEEDTEST_STREAMS = 4
    private const val SPEEDTEST_WARMUP_NS = 400_000_000L
    private const val SPEEDTEST_TOTAL_WINDOW_NS = 3_800_000_000L

    private fun computeSpeedMbps(
        measuredBytes: Long,
        measuredSpanNs: Long,
        totalBytes: Long,
        totalSpanNs: Long
    ): Double {
        if (measuredBytes > 0L && measuredSpanNs > 10_000_000L) {
            val sec = (measuredSpanNs / 1_000_000_000.0).coerceAtLeast(0.05)
            return (measuredBytes * 8.0) / (sec * 1_000_000.0)
        }
        if (totalBytes > 0L) {
            val sec = (totalSpanNs / 1_000_000_000.0).coerceAtLeast(0.05)
            return (totalBytes * 8.0) / (sec * 1_000_000.0)
        }
        return 0.0
    }

    suspend fun runWanSpeedTest(onProgress: (String) -> Unit): Pair<Double, Double> =
        runWanSpeedTestWithEndpoints(
            downloadUrl = "https://speed.cloudflare.com/__down?bytes=15000000",
            fallbackDownloadUrl = "https://speed.cloudflare.com/__down?bytes=5000000",
            uploadUrl = "https://speed.cloudflare.com/__up",
            onProgress = onProgress
        )

    internal suspend fun runWanSpeedTestWithEndpoints(
        downloadUrl: String,
        fallbackDownloadUrl: String,
        uploadUrl: String,
        onProgress: (String) -> Unit
    ): Pair<Double, Double> = withContext(Dispatchers.IO) {
        var downMbps = 0.0
        var upMbps = 0.0

        // 1. Download test: time-bounded 4-stream parallel HTTP transfer with 400ms TCP/TLS warmup discard
        onProgress("Đang đo tốc độ tải xuống WAN ($SPEEDTEST_STREAMS luồng song song)...")
        downMbps = measureParallelDownloadMbps(downloadUrl)
        if (downMbps <= 0.0) {
            currentCoroutineContext().ensureActive()
            onProgress("Đang đo tốc độ tải xuống WAN (chế độ dự phòng 1 luồng)...")
            downMbps = measureSingleDownloadMbps(fallbackDownloadUrl, maxDownloadBytes = 5_000_000L)
        }

        // 2. Upload test: time-bounded 4-stream parallel HTTP transfer with 400ms warmup discard
        currentCoroutineContext().ensureActive()
        onProgress("Đang đo tốc độ tải lên WAN ($SPEEDTEST_STREAMS luồng song song)...")
        upMbps = measureParallelUploadMbps(uploadUrl)
        if (upMbps <= 0.0) {
            currentCoroutineContext().ensureActive()
            onProgress("Đang đo tốc độ tải lên WAN (chế độ dự phòng 1 luồng)...")
            upMbps = measureSingleUploadMbps(uploadUrl, uploadTotalBytes = 1_000_000)
        }

        onProgress("Hoàn tất đo tốc độ WAN")
        downMbps to upMbps
    }

    private suspend fun measureParallelDownloadMbps(downloadUrl: String): Double = coroutineScope {
        val activeConns = ConcurrentHashMap.newKeySet<HttpURLConnection>()
        val globalStartNs = AtomicLong(0L)
        val warmupMeasuredStartNs = AtomicLong(0L)
        val warmupMeasuredEndNs = AtomicLong(0L)
        val measuredBytes = AtomicLong(0L)
        val totalBytes = AtomicLong(0L)
        val overallEndNs = AtomicLong(0L)

        try {
            val jobs = (0 until SPEEDTEST_STREAMS).map {
                async(Dispatchers.IO) {
                    var conn: HttpURLConnection? = null
                    try {
                        val c = (URL(downloadUrl).openConnection() as HttpURLConnection).apply {
                            connectTimeout = 4500
                            readTimeout = 4500
                            instanceFollowRedirects = true
                            setRequestProperty("User-Agent", "NetSentinelOS/4.0")
                        }
                        conn = c
                        activeConns.add(c)
                        if (c.responseCode in 200..299) {
                            val start = System.nanoTime()
                            globalStartNs.compareAndSet(0L, start)
                            val anchor = globalStartNs.get()
                            val warmupCutoff = anchor + SPEEDTEST_WARMUP_NS
                            val deadline = anchor + SPEEDTEST_TOTAL_WINDOW_NS
                            val buf = ByteArray(16384)
                            c.inputStream.use { inp ->
                                while (currentCoroutineContext().isActive && System.nanoTime() < deadline) {
                                    val r = inp.read(buf)
                                    if (r <= 0) break
                                    val now = System.nanoTime()
                                    totalBytes.addAndGet(r.toLong())
                                    overallEndNs.set(now)
                                    if (now >= warmupCutoff) {
                                        warmupMeasuredStartNs.compareAndSet(0L, now.coerceAtLeast(warmupCutoff))
                                        warmupMeasuredEndNs.set(now)
                                        measuredBytes.addAndGet(r.toLong())
                                    }
                                }
                            }
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                    } finally {
                        conn?.let {
                            activeConns.remove(it)
                            runCatching { it.disconnect() }
                        }
                    }
                }
            }
            jobs.awaitAll()
        } catch (e: CancellationException) {
            activeConns.forEach { runCatching { it.disconnect() } }
            throw e
        } finally {
            activeConns.forEach { runCatching { it.disconnect() } }
        }

        val startBase = globalStartNs.get()
        val mStart = warmupMeasuredStartNs.get()
        val mEnd = warmupMeasuredEndNs.get()
        val measuredSpan = if (mStart > 0L && mEnd > mStart) mEnd - mStart else 0L
        val totalSpan = if (startBase > 0L && overallEndNs.get() > startBase) overallEndNs.get() - startBase else 0L
        computeSpeedMbps(measuredBytes.get(), measuredSpan, totalBytes.get(), totalSpan)
    }

    private suspend fun measureSingleDownloadMbps(downloadUrl: String, maxDownloadBytes: Long): Double {
        try {
            val conn = (URL(downloadUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 15000
                setRequestProperty("User-Agent", "NetSentinelOS/4.0")
            }
            try {
                if (conn.responseCode in 200..299) {
                    val startNs = System.nanoTime()
                    var totalBytes = 0L
                    conn.inputStream.use { inp ->
                        val buf = ByteArray(16384)
                        while (currentCoroutineContext().isActive && totalBytes < maxDownloadBytes) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            totalBytes += r
                        }
                    }
                    val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                    if (totalBytes > 0L) return (totalBytes * 8.0) / (elapsedSec * 1_000_000.0)
                }
            } finally {
                conn.disconnect()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        }
        return 0.0
    }

    private suspend fun measureParallelUploadMbps(uploadUrl: String): Double = coroutineScope {
        val activeConns = ConcurrentHashMap.newKeySet<HttpURLConnection>()
        val globalStartNs = AtomicLong(0L)
        val warmupMeasuredStartNs = AtomicLong(0L)
        val warmupMeasuredEndNs = AtomicLong(0L)
        val verifiedMeasuredBytes = AtomicLong(0L)
        val verifiedTotalBytes = AtomicLong(0L)
        val overallEndNs = AtomicLong(0L)

        try {
            val jobs = (0 until SPEEDTEST_STREAMS).map {
                async(Dispatchers.IO) {
                    var conn: HttpURLConnection? = null
                    try {
                        val chunk = ByteArray(16 * 1024) { 0x41 }
                        val c = (URL(uploadUrl).openConnection() as HttpURLConnection).apply {
                            requestMethod = "POST"
                            doOutput = true
                            connectTimeout = 4500
                            readTimeout = 8000
                            setChunkedStreamingMode(chunk.size)
                            setRequestProperty("Content-Type", "application/octet-stream")
                            setRequestProperty("User-Agent", "NetSentinelOS/4.0")
                        }
                        conn = c
                        activeConns.add(c)
                        // Establish DNS + TCP + TLS handshake BEFORE starting upload timer
                        c.connect()
                        val start = System.nanoTime()
                        globalStartNs.compareAndSet(0L, start)
                        val anchor = globalStartNs.get()
                        val warmupCutoff = anchor + SPEEDTEST_WARMUP_NS
                        val deadline = anchor + SPEEDTEST_TOTAL_WINDOW_NS

                        var streamTotal = 0L
                        var streamMeasured = 0L
                        val maxPerStreamBytes = 32_000_000L
                        c.outputStream.use { os ->
                            while (currentCoroutineContext().isActive &&
                                System.nanoTime() < deadline &&
                                streamTotal < maxPerStreamBytes
                            ) {
                                os.write(chunk, 0, chunk.size)
                                val now = System.nanoTime()
                                streamTotal += chunk.size
                                overallEndNs.set(now)
                                if (now >= warmupCutoff) {
                                    warmupMeasuredStartNs.compareAndSet(0L, now.coerceAtLeast(warmupCutoff))
                                    warmupMeasuredEndNs.set(now)
                                    streamMeasured += chunk.size
                                }
                            }
                            os.flush()
                        }
                        currentCoroutineContext().ensureActive()
                        val code = c.responseCode
                        runCatching { (if (code in 200..299) c.inputStream else c.errorStream)?.close() }
                        if (code in 200..299) {
                            verifiedTotalBytes.addAndGet(streamTotal)
                            verifiedMeasuredBytes.addAndGet(streamMeasured)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                    } finally {
                        conn?.let {
                            activeConns.remove(it)
                            runCatching { it.disconnect() }
                        }
                    }
                }
            }
            jobs.awaitAll()
        } catch (e: CancellationException) {
            activeConns.forEach { runCatching { it.disconnect() } }
            throw e
        } finally {
            activeConns.forEach { runCatching { it.disconnect() } }
        }

        val startBase = globalStartNs.get()
        val mStart = warmupMeasuredStartNs.get()
        val mEnd = warmupMeasuredEndNs.get()
        val measuredSpan = if (mStart > 0L && mEnd > mStart) mEnd - mStart else 0L
        val totalSpan = if (startBase > 0L && overallEndNs.get() > startBase) overallEndNs.get() - startBase else 0L
        computeSpeedMbps(verifiedMeasuredBytes.get(), measuredSpan, verifiedTotalBytes.get(), totalSpan)
    }

    private suspend fun measureSingleUploadMbps(uploadUrl: String, uploadTotalBytes: Int): Double {
        try {
            val chunk = ByteArray(16 * 1024) { 0x41 }
            val conn = (URL(uploadUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 6000
                readTimeout = 15000
                setFixedLengthStreamingMode(uploadTotalBytes)
                setRequestProperty("Content-Type", "application/octet-stream")
                setRequestProperty("User-Agent", "NetSentinelOS/4.0")
            }
            try {
                // Establish DNS + TCP + TLS handshake BEFORE starting the upload throughput timer
                conn.connect()
                val outStream = conn.outputStream
                val startNs = System.nanoTime()
                var sent = 0
                outStream.use { os ->
                    while (sent < uploadTotalBytes && currentCoroutineContext().isActive) {
                        val toWrite = minOf(chunk.size, uploadTotalBytes - sent)
                        os.write(chunk, 0, toWrite)
                        sent += toWrite
                    }
                    os.flush()
                }
                currentCoroutineContext().ensureActive()
                val code = conn.responseCode
                runCatching { (if (code in 200..299) conn.inputStream else conn.errorStream)?.close() }
                val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                if (code in 200..299 && sent == uploadTotalBytes) {
                    return (sent * 8.0) / (elapsedSec * 1_000_000.0)
                }
            } finally {
                conn.disconnect()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        }
        return 0.0
    }

    fun parseHostAndPort(hostInput: String, defaultPort: Int = 443): Pair<String, Int> {
        val stripped = hostInput.trim()
            .replace(Regex("^https?://", RegexOption.IGNORE_CASE), "")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
            .trim()
        if (stripped.startsWith("[")) {
            val closeIdx = stripped.indexOf(']')
            if (closeIdx > 1) {
                val ipv6Host = stripped.substring(1, closeIdx).trim()
                val rest = stripped.substring(closeIdx + 1)
                val parsedPort = if (rest.startsWith(":")) {
                    rest.substring(1).toIntOrNull()?.takeIf { it in 1..65535 }
                } else null
                return ipv6Host to (parsedPort ?: defaultPort)
            }
        }
        // Bare IPv6 literal (e.g. 2001:db8::1)
        if (stripped.count { it == ':' } >= 2) {
            return stripped to defaultPort
        }
        val cleanHost = stripped.substringBefore(":").trim()
        val parsedPort = stripped.substringAfter(":", "").toIntOrNull()?.takeIf { it in 1..65535 }
        return cleanHost to (parsedPort ?: defaultPort)
    }

    fun computeCertDaysRemaining(notAfterMs: Long, nowMs: Long): Long =
        Math.floorDiv(notAfterMs - nowMs, 86_400_000L)

    suspend fun inspectSslCertificate(host: String, port: Int = 443): SslCertAuditResult =
        inspectSslCertificateWithTrustManager(host = host, port = port, customTrustManager = null)

    internal suspend fun inspectSslCertificateWithTrustManager(
        host: String,
        port: Int = 443,
        customTrustManager: X509TrustManager? = null
    ): SslCertAuditResult = withContext(Dispatchers.IO) {
        val (cleanHost, effectivePort) = parseHostAndPort(host, port)
        try {
            val probe = TlsAuditProbeHelper.createReadOnlyAuditProbe(customTrustManager)
            val sock = probe.sslContext.socketFactory.createSocket() as SSLSocket
            sock.use { s ->
                // Send TLS SNI only for hostnames (never IPv4 or IPv6 literals)
                val isIpLiteral = cleanHost.contains(':') || PacketCodec.parseIpv4Bytes(cleanHost) != null
                if (cleanHost.isNotBlank() && !isIpLiteral) {
                    runCatching {
                        val params = s.sslParameters
                        params.serverNames = listOf(SNIHostName(cleanHost))
                        s.sslParameters = params
                    }
                }
                s.connect(InetSocketAddress(cleanHost, effectivePort), 5000)
                s.soTimeout = 5000
                s.startHandshake()
                val session = s.session
                val certs = session.peerCertificates
                val x509Chain = certs.mapNotNull { it as? X509Certificate }.toTypedArray()
                val leaf = x509Chain.firstOrNull()
                    ?: throw IllegalStateException("Không lấy được chứng chỉ X.509")
                val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                val now = System.currentTimeMillis()
                val daysLeft = computeCertDaysRemaining(leaf.notAfter.time, now)
                val sans = runCatching {
                    leaf.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() }.orEmpty()
                }.getOrDefault(emptyList())
                val subject = leaf.subjectX500Principal.name
                val issuer = leaf.issuerX500Principal.name
                val (caTrusted, caError) = if (probe.capturedChain.isNotEmpty()) {
                    probe.caTrusted to probe.caError
                } else {
                    TlsAuditProbeHelper.evaluateChainTrust(
                        chain = x509Chain,
                        trustManager = customTrustManager ?: TlsAuditProbeHelper.defaultX509TrustManager()
                    )
                }

                SslCertAuditResult(
                    host = cleanHost,
                    port = effectivePort,
                    protocol = session.protocol,
                    cipherSuite = session.cipherSuite,
                    subject = subject,
                    issuer = issuer,
                    validFrom = fmt.format(leaf.notBefore),
                    validUntil = fmt.format(leaf.notAfter),
                    daysRemaining = daysLeft,
                    sans = sans.take(16),
                    isSelfSigned = subject == issuer,
                    caTrusted = caTrusted,
                    caError = caError
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            SslCertAuditResult(
                host = cleanHost,
                port = effectivePort,
                protocol = "—",
                cipherSuite = "—",
                subject = "—",
                issuer = "—",
                validFrom = "—",
                validUntil = "—",
                daysRemaining = -1,
                sans = emptyList(),
                isSelfSigned = false,
                caTrusted = false,
                caError = e.message ?: "Lỗi bắt tay TLS/SSL",
                error = e.message ?: "Lỗi bắt tay TLS/SSL"
            )
        }
    }

    fun evaluateDnsIntegrity(
        cfAnswers: List<String>,
        localDns: String?,
        localAnswers: List<String>?,
        localError: String? = null
    ): Pair<Boolean, String> {
        val cfIps = cfAnswers.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val expected = setOf("1.1.1.1", "1.0.0.1")
        if (cfIps.isEmpty()) {
            return false to "Không thể truy vấn DNS trực tiếp tới 1.1.1.1 (cổng UDP 53 có thể bị chặn/ép chuyển hướng)"
        }
        if (cfIps.intersect(expected).isEmpty()) {
            return false to "CẢNH BÁO DNS HIJACK: 1.1.1.1 trả về ${cfIps.joinToString()} thay vì 1.1.1.1/1.0.0.1!"
        }
        if (!localDns.isNullOrBlank()) {
            val localIps = localAnswers.orEmpty().map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            if (localIps.isEmpty()) {
                val reason = localError?.takeIf { it.isNotBlank() } ?: "timeout/NXDOMAIN/SERVFAIL"
                return false to "CẢNH BÁO: DNS nội bộ ($localDns) không trả lời hoặc trả rỗng ($reason) — không thể xác nhận toàn vẹn DNS"
            }
            if (localIps.intersect(expected).isEmpty()) {
                return false to "CẢNH BÁO DNS nội bộ ($localDns) trả kết quả sai lệch: ${localIps.joinToString()}"
            }
            return true to "DNS toàn vẹn (1.1.1.1 & DNS nội bộ $localDns khớp chuẩn)"
        }
        return true to "DNS toàn vẹn (1.1.1.1 -> ${cfIps.joinToString()})"
    }

    private fun isPrivateOrReservedIpv4(ip: String): Boolean {
        val bytes = PacketCodec.parseIpv4Bytes(ip) ?: return false
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        return when {
            b0 == 0 -> true
            b0 == 10 -> true
            b0 == 100 && b1 in 64..127 -> true // CGNAT RFC 6598
            b0 == 127 -> true
            b0 == 169 && b1 == 254 -> true
            b0 == 172 && b1 in 16..31 -> true
            b0 == 192 && b1 == 168 -> true
            b0 >= 224 -> true
            else -> false
        }
    }

    /**
     * Pure RFC 8427 / Cloudflare & Google DoH JSON A-record answer extractor.
     */
    fun parseDohJsonAnswers(jsonBody: String): List<String> {
        if (jsonBody.isBlank()) return emptyList()
        return runCatching {
            val root = Json.parseToJsonElement(jsonBody).jsonObject
            val status = root["Status"]?.jsonPrimitive?.intOrNull
            if (status != null && status != 0) return emptyList()
            val answers = root["Answer"]?.jsonArray ?: return emptyList()
            answers.mapNotNull { elem ->
                val obj = elem.jsonObject
                val rrType = obj["type"]?.jsonPrimitive?.intOrNull
                if (rrType != null && rrType != 1) return@mapNotNull null
                val data = obj["data"]?.jsonPrimitive?.content?.trim().orEmpty()
                data.takeIf { PacketCodec.parseIpv4Bytes(it) != null }
            }.distinct()
        }.getOrDefault(emptyList())
    }

    /**
     * Pure DNS integrity evaluator incorporating DoH HTTPS cross-check and system-resolver corroboration
     * so UDP/53-filtered networks (Android emulators, DoT, VPNs, IPv6 local resolvers) never fire
     * false-positive CRITICAL DNS Hijack alerts while genuine poisoning/private-IP hijacks remain caught.
     */
    fun evaluateDnsIntegrityWithFallback(
        cfUdpAnswers: List<String>,
        dohAnswers: List<String>,
        localDns: String?,
        localUdpAnswers: List<String>?,
        localError: String? = null,
        systemResolvedAnswers: List<String> = emptyList()
    ): Pair<Boolean, String> {
        val expected = setOf("1.1.1.1", "1.0.0.1")
        val cfIps = cfUdpAnswers.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val dohIps = dohAnswers.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val localIps = localUdpAnswers.orEmpty().map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val sysIps = systemResolvedAnswers.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val cleanLocalDns = localDns?.trim()?.takeIf { it.isNotBlank() }

        // 1. Explicit hijacking / poisoning checks across all non-empty responses
        if (cfIps.isNotEmpty() && (cfIps.any { isPrivateOrReservedIpv4(it) } || cfIps.intersect(expected).isEmpty())) {
            return false to "CẢNH BÁO DNS HIJACK: 1.1.1.1 trả về ${cfIps.joinToString()} thay vì 1.1.1.1/1.0.0.1!"
        }
        if (localIps.isNotEmpty() && (localIps.any { isPrivateOrReservedIpv4(it) } || localIps.intersect(expected).isEmpty())) {
            return false to "CẢNH BÁO DNS nội bộ ($cleanLocalDns) trả kết quả sai lệch: ${localIps.joinToString()}"
        }
        if (sysIps.isNotEmpty() && (sysIps.any { isPrivateOrReservedIpv4(it) } || sysIps.intersect(expected).isEmpty())) {
            return false to "CẢNH BÁO DNS HIJACK: bộ phân giải hệ thống trả về ${sysIps.joinToString()} thay vì 1.1.1.1/1.0.0.1!"
        }
        if (dohIps.isNotEmpty() && (dohIps.any { isPrivateOrReservedIpv4(it) } || dohIps.intersect(expected).isEmpty())) {
            return false to "CẢNH BÁO DNS DoH trả kết quả bất thường: ${dohIps.joinToString()}"
        }

        // 2. Direct UDP/53 to 1.1.1.1 succeeded
        if (cfIps.isNotEmpty()) {
            if (cleanLocalDns == null) {
                return true to "DNS toàn vẹn (1.1.1.1 -> ${cfIps.joinToString()})"
            }
            if (localIps.isNotEmpty()) {
                return true to "DNS toàn vẹn (1.1.1.1 & DNS nội bộ $cleanLocalDns khớp chuẩn)"
            }
            // Local DNS unreachable via raw UDP/53 (e.g. IPv6 local resolver / non-recursive bridge) while system resolver passes
            if (sysIps.intersect(expected).isNotEmpty()) {
                val localKind = if (cleanLocalDns.contains(":")) "IPv6 ($cleanLocalDns)" else cleanLocalDns
                return true to "DNS hợp lệ (bộ phân giải hệ thống khớp 1.1.1.1 — DNS nội bộ $localKind không phản hồi UDP/53 trực tiếp)"
            }
            val reason = localError?.takeIf { it.isNotBlank() } ?: "timeout/NXDOMAIN/SERVFAIL"
            return false to "CẢNH BÁO: DNS nội bộ ($cleanLocalDns) không trả lời hoặc trả rỗng ($reason) — không thể xác nhận toàn vẹn DNS"
        }

        // 3. Direct UDP/53 to 1.1.1.1 is blocked/filtered -> rely on HTTPS DoH & system resolver
        if (dohIps.intersect(expected).isNotEmpty()) {
            if (localIps.intersect(expected).isNotEmpty() ||
                sysIps.intersect(expected).isNotEmpty() ||
                cleanLocalDns == null ||
                cleanLocalDns.contains(":")
            ) {
                return true to "DNS hợp lệ (xác minh qua DoH HTTPS — mạng chặn UDP/53 trực tiếp)"
            }
            return true to "DNS hợp lệ (xác minh qua DoH HTTPS — mạng chặn UDP/53 trực tiếp)"
        }

        // 4. Both direct UDP/53 and DoH blocked/unreachable (e.g., restricted enterprise firewall):
        //    do not false-critical if system DNS still resolves Cloudflare cleanly!
        if (sysIps.intersect(expected).isNotEmpty()) {
            return true to "DNS hợp lệ (xác minh qua bộ phân giải hệ thống — UDP/53 & DoH bị chặn bởi firewall)"
        }

        return false to "Không thể truy vấn DNS trực tiếp tới 1.1.1.1 hoặc DoH HTTPS (${localError ?: "mạng bị chặn hoặc mất kết nối"})"
    }

    private suspend fun queryDohAnswers(): List<String> {
        val dohEndpoints = listOf(
            "https://1.1.1.1/dns-query?name=one.one.one.one&type=A",
            "https://dns.google/resolve?name=one.one.one.one&type=A"
        )
        for (endpoint in dohEndpoints) {
            currentCoroutineContext().ensureActive()
            val body = try {
                val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = false
                    connectTimeout = 3500
                    readTimeout = 3500
                    setRequestProperty("Accept", "application/dns-json")
                    setRequestProperty("User-Agent", "NetSentinelOS/4.0")
                }
                try {
                    if (conn.responseCode in 200..299) {
                        readHttpBounded(conn.inputStream, MAX_WAN_HTTP_BYTES)
                    } else ""
                } finally {
                    conn.disconnect()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ""
            }
            val parsed = parseDohJsonAnswers(body)
            if (parsed.isNotEmpty()) return parsed
        }
        return emptyList()
    }

    suspend fun verifyDnsIntegrity(localDns: String?): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        val cfRes = DnsWhoisSubnetTools.dnsDig("one.one.one.one", "A", "1.1.1.1")
        val cfAnswers = cfRes.answers.map { it.value }
        val cleanLocal = localDns?.trim()?.takeIf { it.isNotBlank() }
        val localRes = if (cleanLocal != null) {
            DnsWhoisSubnetTools.dnsDig("one.one.one.one", "A", cleanLocal)
        } else null
        val localAnswers = localRes?.answers?.map { it.value }
        val localError = localRes?.error ?: localRes?.rcode?.takeIf { it != "NOERROR" }

        val needsFallback = cfAnswers.isEmpty() || localAnswers.isNullOrEmpty()
        val dohAnswers = if (needsFallback) queryDohAnswers() else emptyList()
        val systemAnswers = if (needsFallback) {
            runCatching {
                InetAddress.getAllByName("one.one.one.one")
                    .filterIsInstance<Inet4Address>()
                    .mapNotNull { it.hostAddress }
            }.getOrDefault(emptyList())
        } else emptyList()

        evaluateDnsIntegrityWithFallback(
            cfUdpAnswers = cfAnswers,
            dohAnswers = dohAnswers,
            localDns = cleanLocal,
            localUdpAnswers = localAnswers,
            localError = localError,
            systemResolvedAnswers = systemAnswers
        )
    }
}
