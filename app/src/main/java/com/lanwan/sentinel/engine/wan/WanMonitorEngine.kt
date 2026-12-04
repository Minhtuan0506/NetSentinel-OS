package com.lanwan.sentinel.engine.wan

import com.lanwan.sentinel.model.SslCertAuditResult
import com.lanwan.sentinel.model.WanTelemetry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Enterprise WAN Perimeter Monitoring Engine:
 * Public IP / ISP / ASN lookup, ICMP/TCP Ping with jitter, TTL Traceroute,
 * Real HTTP Throughput Speed Test, SSL/TLS Certificate Audit, and DNS Integrity Check.
 */
object WanMonitorEngine {

    data class TracerouteHop(
        val ttl: Int,
        val hopIp: String,
        val rttMs: Long,
        val reachedTarget: Boolean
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
                if (conn.responseCode in 200..299) conn.inputStream.bufferedReader().use { it.readText() } else ""
            } finally {
                conn.disconnect()
            }
            if (body.isNotBlank()) {
                val obj = JSONObject(body)
                val ip = obj.optString("ip", "Không rõ")
                val org = obj.optString("org", "—")
                val asn = org.substringBefore(" ").takeIf { it.startsWith("AS") } ?: "—"
                val isp = org.removePrefix(asn).trim().ifBlank { org }
                val country = obj.optString("country", "—")
                val city = obj.optString("city", "—")
                return@withContext existing.copy(
                    publicIp = ip,
                    isp = isp,
                    asn = asn,
                    country = country,
                    city = city,
                    lastUpdatedMs = System.currentTimeMillis()
                )
            }
        } catch (_: Exception) {
        }

        // Fallback plain IP lookup with explicit connect/read timeouts (never URL.readText() infinite hang!)
        try {
            val conn = (URL("https://api.ipify.org").openConnection() as HttpURLConnection).apply {
                connectTimeout = 4500
                readTimeout = 4500
                setRequestProperty("User-Agent", "NetSentinelOS/2.5")
            }
            val ip = try {
                if (conn.responseCode in 200..299) conn.inputStream.bufferedReader().use { it.readText() }.trim() else ""
            } finally {
                conn.disconnect()
            }
            if (ip.isBlank()) throw IllegalStateException("Empty IP response")
            return@withContext existing.copy(
                publicIp = ip,
                lastUpdatedMs = System.currentTimeMillis()
            )
        } catch (e: Exception) {
            existing.copy(
                publicIp = "Không thể kết nối WAN",
                isp = e.message?.take(48) ?: "Offline",
                lastUpdatedMs = System.currentTimeMillis()
            )
        }
    }

    /**
     * Executes a single ping probe (prefers native /system/bin/ping for exact ICMP RTT, falls back to TCP/InetAddress).
     * Returns RTT in ms, or -1L on packet loss / timeout.
     */
    private val SAFE_HOST_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")

    suspend fun pingOnce(host: String, timeoutSec: Int = 1): Long = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        if (!SAFE_HOST_REGEX.matches(cleanHost)) return@withContext -1L
        val safeTimeout = timeoutSec.coerceIn(1, 10)
        var proc: Process? = null
        try {
            proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", safeTimeout.toString(), cleanHost)
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(safeTimeout + 2L, TimeUnit.SECONDS)
            if (finished) {
                val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
                if (proc.exitValue() == 0) {
                    val m = Regex("time=([0-9.]+)\\s*ms").find(out)
                    val rtt = m?.groupValues?.get(1)?.toDoubleOrNull()?.toLong()?.coerceAtLeast(1L)
                    return@withContext rtt ?: 1L
                }
            }
        } catch (_: Exception) {
        } finally {
            runCatching { proc?.destroyForcibly() }
        }

        // Fallback TCP/ICMP reachability
        val t0 = System.nanoTime()
        val ok = runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(cleanHost, 443), safeTimeout * 1000)
                true
            }
        }.getOrElse {
            runCatching { InetAddress.getByName(cleanHost).isReachable(safeTimeout * 1000) }.getOrDefault(false)
        }
        if (ok) ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L) else -1L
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
                val finished = proc.waitFor(3L, TimeUnit.SECONDS)
                val text = if (finished) BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() } else ""
                val elapsed = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)

                val bodyLines = text.lines().drop(1).joinToString("\n")
                val ipCandidate = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3})\b""")
                    .findAll(bodyLines)
                    .map { it.groupValues[1] }
                    .firstOrNull { com.lanwan.sentinel.engine.lan.NetworkContextManager.isValidIpv4(it) }

                if (ipCandidate != null) {
                    hopIp = ipCandidate
                    val timeMatch = Regex("time=([0-9.]+)\\s*ms").find(text)
                    rtt = timeMatch?.groupValues?.get(1)?.toDoubleOrNull()?.toLong()?.coerceAtLeast(1L) ?: elapsed
                }
                if (text.contains("bytes from", ignoreCase = true) || hopIp == targetIp) {
                    reached = true
                    if (hopIp == "*") hopIp = targetIp
                    if (rtt < 0) rtt = elapsed
                }
            } catch (_: Exception) {
            } finally {
                runCatching { proc?.destroyForcibly() }
            }

            val hop = TracerouteHop(ttl, hopIp, rtt, reached)
            hops += hop
            onHop(hop)
            if (reached) break
        }
        hops
    }

    suspend fun runWanSpeedTest(onProgress: (String) -> Unit): Pair<Double, Double> = withContext(Dispatchers.IO) {
        var downMbps = 0.0
        var upMbps = 0.0

        // 1. Download test (5 MB payload from Cloudflare Speed API)
        onProgress("Đang đo tốc độ tải xuống WAN (5 MB)...")
        try {
            val url = URL("https://speed.cloudflare.com/__down?bytes=5000000")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 15000
                setRequestProperty("User-Agent", "NetSentinelOS/2.5")
            }
            try {
                if (conn.responseCode in 200..299) {
                    val startNs = System.nanoTime()
                    var totalBytes = 0L
                    conn.inputStream.use { inp ->
                        val buf = ByteArray(16384)
                        while (true) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            totalBytes += r
                        }
                    }
                    val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                    if (totalBytes > 0L) downMbps = (totalBytes * 8.0) / (elapsedSec * 1_000_000.0)
                }
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
        }

        // 2. Upload test (1 MB payload to Cloudflare Speed API)
        onProgress("Đang đo tốc độ tải lên WAN (1 MB)...")
        try {
            val payload = ByteArray(1_000_000) { 0x41 }
            val url = URL("https://speed.cloudflare.com/__up")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 6000
                readTimeout = 15000
                setFixedLengthStreamingMode(payload.size)
                setRequestProperty("Content-Type", "application/octet-stream")
                setRequestProperty("User-Agent", "NetSentinelOS/2.5")
            }
            try {
                val startNs = System.nanoTime()
                conn.outputStream.use { it.write(payload) }
                val code = conn.responseCode
                val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                if (code in 200..299) {
                    upMbps = (payload.size * 8.0) / (elapsedSec * 1_000_000.0)
                }
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
        }

        onProgress("Hoàn tất đo tốc độ WAN")
        downMbps to upMbps
    }

    suspend fun inspectSslCertificate(host: String, port: Int = 443): SslCertAuditResult = withContext(Dispatchers.IO) {
        val hostPort = host.trim().removePrefix("https://").removePrefix("http://").substringBefore("/")
        val cleanHost = hostPort.substringBefore(":").trim()
        val effectivePort = hostPort.substringAfter(":", "").toIntOrNull()?.takeIf { it in 1..65535 } ?: port
        try {
            val tm = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, tm, SecureRandom())
            val sock = ctx.socketFactory.createSocket() as SSLSocket
            sock.use { s ->
                // Send TLS SNI for domain names so virtual hosts (Cloudflare/Caddy/Nginx) return the real leaf cert!
                if (cleanHost.isNotBlank() && !cleanHost.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))) {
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
                val leaf = certs.firstOrNull() as? X509Certificate
                    ?: throw IllegalStateException("Không lấy được chứng chỉ X.509")
                val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                val now = System.currentTimeMillis()
                val daysLeft = (leaf.notAfter.time - now) / (1000L * 60L * 60L * 24L)
                val sans = runCatching {
                    leaf.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() }.orEmpty()
                }.getOrDefault(emptyList())
                val subject = leaf.subjectX500Principal.name
                val issuer = leaf.issuerX500Principal.name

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
                    isSelfSigned = subject == issuer
                )
            }
        } catch (e: Exception) {
            SslCertAuditResult(
                host = cleanHost,
                port = port,
                protocol = "—",
                cipherSuite = "—",
                subject = "—",
                issuer = "—",
                validFrom = "—",
                validUntil = "—",
                daysRemaining = -1,
                sans = emptyList(),
                isSelfSigned = false,
                error = e.message ?: "Lỗi bắt tay TLS/SSL"
            )
        }
    }

    suspend fun verifyDnsIntegrity(localDns: String?): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        val cfRes = DnsWhoisSubnetTools.dnsDig("one.one.one.one", "A", "1.1.1.1")
        val localRes = if (!localDns.isNullOrBlank()) {
            DnsWhoisSubnetTools.dnsDig("one.one.one.one", "A", localDns)
        } else null

        val cfIps = cfRes.answers.map { it.value }.toSet()
        val expected = setOf("1.1.1.1", "1.0.0.1")
        if (cfIps.isEmpty()) {
            return@withContext false to "Không thể truy vấn DNS trực tiếp tới 1.1.1.1 (cổng UDP 53 có thể bị chặn/ép chuyển hướng)"
        }
        if (cfIps.intersect(expected).isEmpty()) {
            return@withContext false to "CẢNH BÁO DNS HIJACK: 1.1.1.1 trả về ${cfIps.joinToString()} thay vì 1.1.1.1/1.0.0.1!"
        }
        if (localRes != null && localRes.answers.isNotEmpty()) {
            val localIps = localRes.answers.map { it.value }.toSet()
            if (localIps.intersect(expected).isEmpty()) {
                return@withContext false to "CẢNH BÁO DNS nội bộ ($localDns) trả kết quả sai lệch: ${localIps.joinToString()}"
            }
            return@withContext true to "DNS toàn vẹn (1.1.1.1 & DNS nội bộ $localDns khớp chuẩn)"
        }
        true to "DNS toàn vẹn (1.1.1.1 -> ${cfIps.joinToString()})"
    }
}
