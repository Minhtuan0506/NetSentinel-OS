package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.engine.dpi.PacketCodec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal

/**
 * Play-Safe Read-Only TLS Certificate & Protocol Diagnostic Probe Helper.
 *
 * Security invariants:
 * - Implements ZERO [X509TrustManager] classes (zero trust-all X509TrustManager in DEX).
 * - Phase 1 runs a strict platform CA + HTTPS hostname handshake (`SSLContext.getDefault()`,
 *   `endpointIdentificationAlgorithm = "HTTPS"`, SNI for DNS hostnames).
 * - Phase 2 (when Phase 1 rejects an untrusted/self-signed/mismatched LAN/WAN cert) opens a
 *   plain-TCP socket, sends a minimal RFC 5246 TLS 1.2 `ClientHello` record (zero HTTP/app data),
 *   parses `ServerHello` + `Certificate` bytes bounded to 64 KB, closes immediately, and evaluates
 *   real CA trust + RFC 6125/2818 hostname match strictly via [evaluateChainTrust] & [verifyHostnameMatch].
 * - Used EXCLUSIVELY for non-credentialed read-only TLS certificate inspection, protocol/cipher
 *   auditing (TLS 1.0/1.1 detection, expiry, RSA key length), and passive LAN device fingerprinting.
 */
object TlsAuditProbeHelper {

    private const val MAX_TLS_PROBE_BYTES = 64 * 1024
    private const val MAX_TLS_RECORD_BYTES = 18 * 1024

    private const val TLS_CONTENT_ALERT = 0x15
    private const val TLS_CONTENT_HANDSHAKE = 0x16

    private const val HS_CLIENT_HELLO = 0x01
    private const val HS_SERVER_HELLO = 0x02
    private const val HS_CERTIFICATE = 0x0B
    private const val HS_SERVER_HELLO_DONE = 0x0E

    private const val TLS_VER_1_0 = 0x0301
    private const val TLS_VER_1_1 = 0x0302
    private const val TLS_VER_1_2 = 0x0303
    private const val TLS_VER_1_3 = 0x0304

    data class TlsProbeResult(
        val protocol: String,
        val cipherSuite: String,
        val certificates: List<X509Certificate>,
        val caTrusted: Boolean,
        val caError: String,
        val hostnameMatched: Boolean
    )

    internal data class RawTlsHandshakeResult(
        val protocol: String = "",
        val cipherSuite: String = "",
        val certificates: List<X509Certificate> = emptyList(),
        val alertDescription: String = ""
    )

    private val tlsCipherSuitesOrder = intArrayOf(
        0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xCCA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xC027, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
        0xC028, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
        0xC009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
        0xC00A, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
        0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        0xC014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        0x009C, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x009D, // TLS_RSA_WITH_AES_256_GCM_SHA384
        0x003C, // TLS_RSA_WITH_AES_128_CBC_SHA256
        0x003D, // TLS_RSA_WITH_AES_256_CBC_SHA256
        0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
        0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
        0x00FF  // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    )

    private val cipherSuiteNames = mapOf(
        0x000A to "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002F to "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 to "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003C to "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D to "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x009C to "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009D to "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0xC009 to "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xC00A to "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC013 to "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 to "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC023 to "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xC024 to "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xC027 to "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028 to "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0xC02B to "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02C to "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F to "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030 to "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8 to "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 to "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0x1301 to "TLS_AES_128_GCM_SHA256",
        0x1302 to "TLS_AES_256_GCM_SHA384",
        0x1303 to "TLS_CHACHA20_POLY1305_SHA256"
    )

    @Volatile
    private var cachedDefaultTm: X509TrustManager? = null

    fun defaultX509TrustManager(): X509TrustManager? {
        cachedDefaultTm?.let { return it }
        return runCatching {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }
            tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        }.getOrNull()?.also { cachedDefaultTm = it }
    }

    /**
     * Evaluates a peer X.509 certificate chain against [trustManager] (defaults to system/JVM CA store).
     * Returns `Pair(caTrusted, caError)`.
     */
    fun evaluateChainTrust(
        chain: Array<X509Certificate>?,
        authType: String = "RSA",
        trustManager: X509TrustManager? = defaultX509TrustManager()
    ): Pair<Boolean, String> {
        if (chain.isNullOrEmpty()) {
            return false to "Empty peer certificate chain"
        }
        val tm = trustManager ?: return false to "System X509TrustManager unavailable"
        return try {
            tm.checkServerTrusted(chain, authType.ifBlank { "RSA" })
            true to ""
        } catch (e: CertificateException) {
            false to summarizeTlsError(e, "Untrusted certificate")
        } catch (e: Exception) {
            false to summarizeTlsError(e, "CA trust check failed")
        }
    }

    /**
     * Pure RFC 6125 / RFC 2818 hostname & IP-SAN verifier:
     * - IPv4/IPv6 literals match strictly against SAN type `7` (`iPAddress`) via normalized bytes.
     * - DNS hostnames match against SAN type `2` (`dNSName`, single-label leftmost wildcard `*.example.com`
     *   only, never `*.com` or multi-label match), falling back to subject CN only when no DNS SAN exists.
     */
    fun verifyHostnameMatch(host: String, cert: X509Certificate): Boolean {
        val cleanHost = host.trim().trim('[', ']')
        if (cleanHost.isEmpty()) return false
        val sans = runCatching { cert.subjectAlternativeNames }.getOrNull().orEmpty()
        val targetIpBytes = parseIpLiteralBytes(cleanHost)
        if (targetIpBytes != null) {
            for (entry in sans) {
                val type = (entry.getOrNull(0) as? Number)?.toInt() ?: continue
                if (type != 7) continue
                val sanVal = entry.getOrNull(1) ?: continue
                val sanBytes = when (sanVal) {
                    is ByteArray -> if (sanVal.size == 4 || sanVal.size == 16) {
                        runCatching { InetAddress.getByAddress(sanVal).address }.getOrNull()
                    } else null
                    is String -> parseIpLiteralBytes(sanVal)
                    else -> null
                }
                if (sanBytes != null && sanBytes.contentEquals(targetIpBytes)) {
                    return true
                }
            }
            return false
        }

        val targetDns = cleanHost.trimEnd('.').lowercase(Locale.US)
        if (targetDns.isEmpty()) return false
        val dnsSans = sans.mapNotNull { entry ->
            val type = (entry.getOrNull(0) as? Number)?.toInt()
            if (type == 2) entry.getOrNull(1)?.toString()?.takeIf { it.isNotBlank() } else null
        }
        if (dnsSans.isNotEmpty()) {
            return dnsSans.any { matchDnsPattern(targetDns, it) }
        }
        val subjectCn = extractSubjectCn(cert)
        return subjectCn.isNotBlank() && matchDnsPattern(targetDns, subjectCn)
    }

    /**
     * Play-safe two-phase TLS endpoint probe:
     * 1) Strict CA + HTTPS hostname handshake (`SSLContext.getDefault()` or test/custom [customTrustManager]).
     * 2) On `SSLException` / `CertificateException`, plain-TCP RFC 5246 TLS 1.2 `ClientHello` -> `ServerHello` +
     *    `Certificate` extraction (no `X509TrustManager`, no app data), followed by strict [evaluateChainTrust]
     *    and [verifyHostnameMatch].
     */
    fun probeTlsEndpoint(
        host: String,
        port: Int,
        connectTimeoutMs: Int = 4000,
        readTimeoutMs: Int = 4000,
        customTrustManager: X509TrustManager? = null
    ): TlsProbeResult {
        val cleanHost = host.trim().trim('[', ']')
        require(cleanHost.isNotBlank()) { "TLS probe host must not be blank" }
        val connectMs = connectTimeoutMs.coerceAtLeast(100)
        val readMs = readTimeoutMs.coerceAtLeast(100)
        val isIp = parseIpLiteralBytes(cleanHost) != null

        var strictError = ""
        try {
            val sslCtx = if (customTrustManager == null) {
                SSLContext.getDefault()
            } else {
                SSLContext.getInstance("TLS").apply {
                    init(null, arrayOf<TrustManager>(customTrustManager), SecureRandom())
                }
            }
            (sslCtx.socketFactory.createSocket() as SSLSocket).use { sock ->
                sock.sslParameters = sock.sslParameters.apply {
                    if (!isIp) {
                        serverNames = listOf(SNIHostName(cleanHost))
                    }
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                sock.connect(InetSocketAddress(cleanHost, port), connectMs)
                sock.soTimeout = readMs
                sock.startHandshake()
                val session = sock.session
                val certs = session.peerCertificates.orEmpty().filterIsInstance<X509Certificate>()
                val leaf = certs.firstOrNull()
                val hostOk = leaf != null && verifyHostnameMatch(cleanHost, leaf)
                val caTrusted = leaf != null && hostOk
                val caError = when {
                    leaf == null -> "Empty peer certificate chain"
                    !hostOk -> "Hostname mismatch: certificate does not match $cleanHost"
                    else -> ""
                }
                return TlsProbeResult(
                    protocol = session.protocol.orEmpty(),
                    cipherSuite = session.cipherSuite.orEmpty(),
                    certificates = certs,
                    caTrusted = caTrusted,
                    caError = caError,
                    hostnameMatched = hostOk
                )
            }
        } catch (e: SSLException) {
            strictError = summarizeTlsError(e, "TLS handshake failed")
        } catch (e: CertificateException) {
            strictError = summarizeTlsError(e, "Untrusted certificate")
        }

        // Phase 2: Plain-TCP RFC 5246 TLS 1.2 ClientHello wire probe (zero X509TrustManager, zero HTTP/app data)
        val raw = Socket().use { rawSock ->
            rawSock.connect(InetSocketAddress(cleanHost, port), connectMs)
            rawSock.soTimeout = readMs
            val hello = buildClientHelloRecord(
                serverName = if (!isIp) cleanHost else null,
                clientVersion = TLS_VER_1_2,
                includeSignatureAlgorithms = true
            )
            rawSock.getOutputStream().apply {
                write(hello)
                flush()
            }
            parseRawTlsHandshakeStream(rawSock.getInputStream(), MAX_TLS_PROBE_BYTES)
        }

        if (raw.certificates.isEmpty()) {
            return TlsProbeResult(
                protocol = "",
                cipherSuite = "",
                certificates = emptyList(),
                caTrusted = false,
                caError = strictError.ifBlank { raw.alertDescription.ifBlank { "Không nhận được chứng chỉ X.509" } },
                hostnameMatched = false
            )
        }

        val leaf = raw.certificates.first()
        val authType = inferAuthType(raw.cipherSuite, leaf)
        val (trustOk, trustErr) = evaluateChainTrust(
            chain = raw.certificates.toTypedArray(),
            authType = authType,
            trustManager = customTrustManager ?: defaultX509TrustManager()
        )
        val hostOk = verifyHostnameMatch(cleanHost, leaf)
        val finalTrusted = trustOk && hostOk
        val finalErr = when {
            !trustOk -> trustErr.ifBlank { strictError }
            !hostOk -> "Hostname mismatch: certificate does not match $cleanHost"
            else -> ""
        }
        return TlsProbeResult(
            protocol = raw.protocol,
            cipherSuite = raw.cipherSuite,
            certificates = raw.certificates,
            caTrusted = finalTrusted,
            caError = finalErr,
            hostnameMatched = hostOk
        )
    }

    /**
     * Plain-TCP probe for deprecated TLS 1.0 (`0x0301`) and TLS 1.1 (`0x0302`) acceptance.
     * Works independently of Android 10-16 Conscrypt removal of legacy TLS protocols.
     */
    fun probeDeprecatedTlsAcceptance(
        host: String,
        port: Int,
        connectTimeoutMs: Int = 500,
        readTimeoutMs: Int = 650
    ): Pair<String, String>? {
        val cleanHost = host.trim().trim('[', ']')
        if (cleanHost.isEmpty()) return null
        val isIp = parseIpLiteralBytes(cleanHost) != null
        val connectMs = connectTimeoutMs.coerceAtLeast(100)
        val readMs = readTimeoutMs.coerceAtLeast(100)
        val candidates = listOf(TLS_VER_1_0 to "TLSv1", TLS_VER_1_1 to "TLSv1.1")
        for ((versionCode, expectedProto) in candidates) {
            val matched = runCatching {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(cleanHost, port), connectMs)
                    sock.soTimeout = readMs
                    val hello = buildClientHelloRecord(
                        serverName = if (!isIp) cleanHost else null,
                        clientVersion = versionCode,
                        includeSignatureAlgorithms = false
                    )
                    sock.getOutputStream().apply {
                        write(hello)
                        flush()
                    }
                    val parsed = parseRawTlsHandshakeStream(
                        inp = sock.getInputStream(),
                        maxTotalBytes = 16 * 1024,
                        stopOnServerHello = true
                    )
                    if (parsed.protocol == expectedProto) {
                        expectedProto to parsed.cipherSuite
                    } else null
                }
            }.getOrNull()
            if (matched != null) return matched
        }
        return null
    }

    internal fun buildClientHelloRecord(
        serverName: String?,
        clientVersion: Int = TLS_VER_1_2,
        includeSignatureAlgorithms: Boolean = (clientVersion >= TLS_VER_1_2),
        randomBytes: ByteArray? = null
    ): ByteArray {
        val rand = if (randomBytes != null && randomBytes.size == 32) {
            randomBytes
        } else {
            ByteArray(32).also { SecureRandom().nextBytes(it) }
        }

        val extensions = ByteArrayOutputStream().apply {
            val cleanSni = serverName?.trim()?.lowercase(Locale.US).orEmpty()
            if (cleanSni.isNotEmpty()) {
                val hostBytes = cleanSni.toByteArray(Charsets.US_ASCII)
                writeU16(this, 0x0000) // server_name
                writeU16(this, hostBytes.size + 5)
                writeU16(this, hostBytes.size + 3)
                write(0x00) // host_name
                writeU16(this, hostBytes.size)
                write(hostBytes)
            }
            // ec_point_formats (uncompressed)
            writeU16(this, 0x000B)
            writeU16(this, 2)
            write(1)
            write(0x00)

            // supported_groups (x25519, secp256r1, secp384r1, secp521r1)
            writeU16(this, 0x000A)
            writeU16(this, 10)
            writeU16(this, 8)
            writeU16(this, 0x001D)
            writeU16(this, 0x0017)
            writeU16(this, 0x0018)
            writeU16(this, 0x0019)

            if (includeSignatureAlgorithms) {
                val sigAlgs = intArrayOf(
                    0x0403, // ecdsa_secp256r1_sha256
                    0x0503, // ecdsa_secp384r1_sha384
                    0x0603, // ecdsa_secp521r1_sha512
                    0x0804, // rsa_pss_rsae_sha256
                    0x0805, // rsa_pss_rsae_sha384
                    0x0806, // rsa_pss_rsae_sha512
                    0x0401, // rsa_pkcs1_sha256
                    0x0501, // rsa_pkcs1_sha384
                    0x0601, // rsa_pkcs1_sha512
                    0x0201, // rsa_pkcs1_sha1
                    0x0203  // ecdsa_sha1
                )
                writeU16(this, 0x000D)
                writeU16(this, sigAlgs.size * 2 + 2)
                writeU16(this, sigAlgs.size * 2)
                for (alg in sigAlgs) writeU16(this, alg)
            }
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            writeU16(this, clientVersion)
            write(rand)
            write(0x00) // empty session_id
            writeU16(this, tlsCipherSuitesOrder.size * 2)
            for (cs in tlsCipherSuitesOrder) writeU16(this, cs)
            write(0x01) // compression_methods length = 1
            write(0x00) // null compression
            writeU16(this, extensions.size)
            write(extensions)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(HS_CLIENT_HELLO)
            writeU24(this, body.size)
            write(body)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(TLS_CONTENT_HANDSHAKE)
            writeU16(this, TLS_VER_1_0) // record layer TLS 1.0 for maximum compatibility
            writeU16(this, handshake.size)
            write(handshake)
        }.toByteArray()
    }

    internal fun parseRawTlsHandshakeStream(
        inp: InputStream,
        maxTotalBytes: Int = MAX_TLS_PROBE_BYTES,
        stopOnServerHello: Boolean = false
    ): RawTlsHandshakeResult {
        var totalBytesRead = 0
        var protocol = ""
        var cipherSuite = ""
        var alertDesc = ""
        val certs = mutableListOf<X509Certificate>()
        var sawServerHello = false
        var sawCertificate = false
        var sawServerHelloDone = false
        val handshakeAccumulator = ByteArrayOutputStream()
        var parsedOffset = 0
        val certFactory = CertificateFactory.getInstance("X.509")
        val hdr = ByteArray(5)

        while (totalBytesRead + 5 <= maxTotalBytes) {
            val hdrRead = readUpToNBytes(inp, hdr, 5)
            if (hdrRead < 5) break
            totalBytesRead += 5

            val contentType = hdr[0].toInt() and 0xFF
            val recordLen = ((hdr[3].toInt() and 0xFF) shl 8) or (hdr[4].toInt() and 0xFF)
            if (recordLen <= 0 || recordLen > MAX_TLS_RECORD_BYTES) break
            if (totalBytesRead + recordLen > maxTotalBytes) break

            val payload = ByteArray(recordLen)
            val payloadRead = readUpToNBytes(inp, payload, recordLen)
            totalBytesRead += payloadRead
            if (payloadRead <= 0) break

            if (contentType == TLS_CONTENT_ALERT) {
                if (payloadRead >= 2) {
                    val level = payload[0].toInt() and 0xFF
                    val desc = payload[1].toInt() and 0xFF
                    alertDesc = "TLS Alert (level=$level, code=$desc)"
                }
                break
            }
            if (contentType != TLS_CONTENT_HANDSHAKE) break

            handshakeAccumulator.write(payload, 0, payloadRead)
            val buf = handshakeAccumulator.toByteArray()
            var malformed = false
            while (parsedOffset + 4 <= buf.size) {
                val hsType = buf[parsedOffset].toInt() and 0xFF
                val hsLen = ((buf[parsedOffset + 1].toInt() and 0xFF) shl 16) or
                    ((buf[parsedOffset + 2].toInt() and 0xFF) shl 8) or
                    (buf[parsedOffset + 3].toInt() and 0xFF)
                if (hsLen < 0 || hsLen > maxTotalBytes) {
                    malformed = true
                    break
                }
                if (parsedOffset + 4 + hsLen > buf.size) break

                val bodyStart = parsedOffset + 4
                val bodyEnd = bodyStart + hsLen
                when (hsType) {
                    HS_SERVER_HELLO -> {
                        val (proto, suite) = parseServerHello(buf, bodyStart, bodyEnd)
                        if (proto.isNotEmpty()) protocol = proto
                        if (suite.isNotEmpty()) cipherSuite = suite
                        sawServerHello = true
                    }
                    HS_CERTIFICATE -> {
                        certs += parseCertificateMessage(buf, bodyStart, bodyEnd, certFactory)
                        sawCertificate = true
                    }
                    HS_SERVER_HELLO_DONE -> {
                        sawServerHelloDone = true
                    }
                }
                parsedOffset = bodyEnd
                if (stopOnServerHello && sawServerHello) break
                if (sawServerHelloDone || (sawServerHello && sawCertificate)) break
            }
            if (malformed) break
            if (stopOnServerHello && sawServerHello) break
            if (sawServerHelloDone || (sawServerHello && sawCertificate)) break
            if (payloadRead < recordLen) break
        }

        return RawTlsHandshakeResult(
            protocol = protocol,
            cipherSuite = cipherSuite,
            certificates = certs,
            alertDescription = alertDesc
        )
    }

    private fun parseServerHello(buf: ByteArray, start: Int, end: Int): Pair<String, String> {
        if (end - start < 38) return "" to ""
        var ver = ((buf[start].toInt() and 0xFF) shl 8) or (buf[start + 1].toInt() and 0xFF)
        var pos = start + 2 + 32 // version + random
        if (pos >= end) return "" to ""
        val sessionIdLen = buf[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 3 > end) return "" to ""
        val suiteCode = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
        pos += 3 // cipherSuite(2) + compressionMethod(1)

        if (pos + 2 <= end) {
            val extsLen = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            pos += 2
            val extsEnd = minOf(end, pos + extsLen)
            while (pos + 4 <= extsEnd) {
                val extType = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                val extLen = ((buf[pos + 2].toInt() and 0xFF) shl 8) or (buf[pos + 3].toInt() and 0xFF)
                pos += 4
                if (pos + extLen > extsEnd) break
                if (extType == 0x002B && extLen == 2) {
                    ver = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                }
                pos += extLen
            }
        }
        return protocolNameForVersion(ver) to cipherSuiteNameForCode(suiteCode)
    }

    private fun parseCertificateMessage(
        buf: ByteArray,
        start: Int,
        end: Int,
        certFactory: CertificateFactory
    ): List<X509Certificate> {
        if (end - start < 3) return emptyList()
        val listLen = ((buf[start].toInt() and 0xFF) shl 16) or
            ((buf[start + 1].toInt() and 0xFF) shl 8) or
            (buf[start + 2].toInt() and 0xFF)
        var pos = start + 3
        val listEnd = minOf(end, pos + listLen)
        val out = mutableListOf<X509Certificate>()
        while (pos + 3 <= listEnd) {
            val certLen = ((buf[pos].toInt() and 0xFF) shl 16) or
                ((buf[pos + 1].toInt() and 0xFF) shl 8) or
                (buf[pos + 2].toInt() and 0xFF)
            pos += 3
            if (certLen <= 0 || pos + certLen > listEnd) break
            runCatching {
                certFactory.generateCertificate(ByteArrayInputStream(buf, pos, certLen)) as? X509Certificate
            }.getOrNull()?.let { out += it }
            pos += certLen
        }
        return out
    }

    internal fun parseIpLiteralBytes(raw: String): ByteArray? {
        val clean = raw.trim().trim('[', ']').substringBefore('%').trim()
        if (clean.isEmpty()) return null
        val isV4 = PacketCodec.parseIpv4Bytes(clean) != null
        val isV6 = !isV4 && clean.contains(':') && PacketCodec.parseIpv6Bytes(clean) != null
        if (!isV4 && !isV6) return null
        return runCatching { InetAddress.getByName(clean).address }.getOrNull()
    }

    private fun matchDnsPattern(targetLowerDns: String, rawPattern: String): Boolean {
        val pattern = rawPattern.trim().trimEnd('.').lowercase(Locale.US)
        if (pattern.isEmpty() || pattern.any { it.isWhitespace() || it.isISOControl() }) return false
        if (!pattern.contains('*')) return targetLowerDns == pattern
        if (!pattern.startsWith("*.") || pattern.indexOf('*', 2) >= 0) return false
        val suffix = pattern.substring(2)
        val suffixLabels = suffix.split('.')
        if (suffixLabels.size < 2 || suffixLabels.any { it.isEmpty() }) return false
        if (!targetLowerDns.endsWith(".$suffix")) return false
        val prefixLen = targetLowerDns.length - suffix.length - 1
        if (prefixLen <= 0) return false
        val leftLabel = targetLowerDns.substring(0, prefixLen)
        return !leftLabel.contains('.')
    }

    internal fun extractSubjectCn(cert: X509Certificate): String {
        val dn = runCatching { cert.subjectX500Principal.getName(X500Principal.RFC2253) }.getOrNull().orEmpty()
        if (dn.isBlank()) return ""
        for (rdn in splitUnescapedRdn(dn, ',')) {
            for (ava in splitUnescapedRdn(rdn, '+')) {
                val eq = ava.indexOf('=')
                if (eq <= 0) continue
                val key = ava.substring(0, eq).trim()
                if (key.equals("CN", ignoreCase = true) || key == "2.5.4.3") {
                    return unescapeRfc2253Value(ava.substring(eq + 1).trim())
                }
            }
        }
        return ""
    }

    private fun splitUnescapedRdn(input: String, delimiter: Char): List<String> {
        val parts = mutableListOf<String>()
        val cur = StringBuilder()
        var inQuotes = false
        var escaped = false
        for (ch in input) {
            when {
                escaped -> {
                    cur.append(ch)
                    escaped = false
                }
                ch == '\\' -> {
                    cur.append(ch)
                    escaped = true
                }
                ch == '"' -> {
                    cur.append(ch)
                    inQuotes = !inQuotes
                }
                ch == delimiter && !inQuotes -> {
                    parts += cur.toString()
                    cur.setLength(0)
                }
                else -> cur.append(ch)
            }
        }
        parts += cur.toString()
        return parts
    }

    private fun unescapeRfc2253Value(raw: String): String {
        val trimmed = if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
            raw.substring(1, raw.length - 1)
        } else raw
        val out = StringBuilder(trimmed.length)
        var i = 0
        while (i < trimmed.length) {
            val ch = trimmed[i]
            if (ch == '\\' && i + 1 < trimmed.length) {
                out.append(trimmed[i + 1])
                i += 2
            } else {
                out.append(ch)
                i += 1
            }
        }
        return out.toString().trim()
    }

    private fun inferAuthType(cipherSuite: String, leaf: X509Certificate): String = when {
        cipherSuite.contains("ECDHE_ECDSA", ignoreCase = true) -> "ECDHE_ECDSA"
        cipherSuite.contains("ECDHE_RSA", ignoreCase = true) -> "ECDHE_RSA"
        cipherSuite.contains("DHE_RSA", ignoreCase = true) -> "DHE_RSA"
        leaf.publicKey?.algorithm.equals("EC", ignoreCase = true) -> "ECDHE_ECDSA"
        else -> "RSA"
    }

    private fun protocolNameForVersion(ver: Int): String = when (ver) {
        0x0300 -> "SSLv3"
        TLS_VER_1_0 -> "TLSv1"
        TLS_VER_1_1 -> "TLSv1.1"
        TLS_VER_1_2 -> "TLSv1.2"
        TLS_VER_1_3 -> "TLSv1.3"
        else -> String.format(Locale.US, "TLS(0x%04X)", ver)
    }

    private fun cipherSuiteNameForCode(code: Int): String =
        cipherSuiteNames[code] ?: String.format(Locale.US, "TLS_CIPHER_0x%04X", code)

    private fun summarizeTlsError(e: Throwable, fallback: String): String =
        e.message?.trim()?.take(240)?.ifBlank { e::class.java.simpleName } ?: fallback

    private fun readUpToNBytes(inp: InputStream, dest: ByteArray, count: Int): Int {
        var total = 0
        while (total < count) {
            val r = inp.read(dest, total, count - total)
            if (r <= 0) break
            total += r
        }
        return total
    }

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    private fun writeU24(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 16) and 0xFF)
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }
}
