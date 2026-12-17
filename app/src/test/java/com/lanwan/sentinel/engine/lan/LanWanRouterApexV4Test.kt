package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.data.InMemoryTofuPinStore
import com.lanwan.sentinel.engine.mgmt.EnterpriseConnectors
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.mgmt.MikroTikApiClient
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.OnvifCameraClient
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.engine.mgmt.TlsAuditProbeHelper
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.coordinators.RouterOpsController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.lang.reflect.Proxy
import java.net.InetAddress
import java.net.ServerSocket
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.math.abs

/**
 * NetSentinel OS v4.0.0 Apex Wave 3 Verification Suite:
 * 1) Play-safe TlsAuditProbeHelper real CA trust evaluation on SSLServerSocket
 * 2) LocalNetworkInfoProvider /22 & /23 gateway math and VPN-safe Wi-Fi callback cache lifecycle
 * 3) WifiSpectrumAnalyzer UTF-8 SSID decode, 5 GHz 160 MHz CH 149 & full 29x 6 GHz 40 MHz blocks
 * 4) MeshNetworkAnalyzer physical-node OUI majority voting, gateway non-rogue immunity & bandwidth-aware DSATUR
 * 5) DeviceFingerprintEngine UPnP UDN MAC extraction, stableFingerprintKey priority & fast banner read
 * 6) WanMonitorEngine DoH JSON cross-check vs genuine hijack & 4-stream parallel HTTP speedtest
 * 7) MikroTik REST validation + wifi-qcom JSON + .proplist, MikroTik pre-6.43 /login + count-only,
 *    UniFi 401/403 short-circuit, ONVIF XAddr + GetSystemDateAndTime skew + SDP verification,
 *    SNMP RFC 4293 dual-stack table, OpenWrt named sections, and WebViewAiBridge high-risk DOM detection.
 */
class LanWanRouterApexV4Test {

    companion object {
        private fun createCertMaterialWithOptions(
            alias: String,
            dname: String,
            sanExt: String? = null
        ): Pair<SSLContext, X509TrustManager> {
            val keystoreFile = File.createTempFile("netsentinel-apex4-tls-$alias-", ".p12").apply {
                delete()
                deleteOnExit()
            }
            val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")
            val keytoolBin = File(
                System.getProperty("java.home"),
                "bin/keytool" + if (isWindows) ".exe" else ""
            ).absolutePath
            val password = "changeit"
            val cmd = mutableListOf(
                keytoolBin,
                "-genkeypair",
                "-alias", alias,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", keystoreFile.absolutePath,
                "-storepass", password,
                "-keypass", password,
                "-dname", dname,
                "-validity", "1"
            )
            if (!sanExt.isNullOrBlank()) {
                cmd += "-ext"
                cmd += sanExt
            }
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            val output = proc.inputStream.bufferedReader().readText()
            val exit = proc.waitFor()
            check(exit == 0) { "keytool failed ($exit): $output" }

            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(keystoreFile).use { ks.load(it, password.toCharArray()) }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(ks, password.toCharArray())
            }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(ks)
            }
            val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
            val ctx = SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, tmf.trustManagers, null)
            }
            return ctx to tm
        }

        private fun createSelfSignedMaterial(alias: String): Pair<SSLContext, X509TrustManager> =
            createCertMaterialWithOptions(
                alias = alias,
                dname = "CN=127.0.0.1",
                sanExt = "SAN=ip:127.0.0.1,dns:localhost"
            )

        private val selfSignedMaterial: Pair<SSLContext, X509TrustManager> by lazy {
            createSelfSignedMaterial("apex4-selfsigned")
        }
    }

    private data class HttpReq(
        val method: String,
        val path: String,
        val query: String,
        val headers: Map<String, String>,
        val body: String
    )

    private data class HttpResp(
        val status: Int,
        val body: String,
        val headers: Map<String, String> = emptyMap()
    )

    private fun readHttpReq(inp: BufferedInputStream): HttpReq? {
        val headerBuf = ByteArrayOutputStream()
        var state = 0
        while (true) {
            val b = inp.read()
            if (b == -1) return null
            headerBuf.write(b)
            when (state) {
                0 -> if (b == '\r'.code) state = 1 else if (b == '\n'.code) state = 3
                1 -> state = if (b == '\n'.code) 2 else 0
                2 -> state = if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) break else state = 0
            }
            if (headerBuf.size() > 32 * 1024) return null
        }
        val lines = headerBuf.toString("ISO-8859-1").trimEnd('\r', '\n').lines()
        val reqParts = lines.firstOrNull()?.split(" ") ?: return null
        if (reqParts.size < 2) return null
        val method = reqParts[0].uppercase()
        val rawTarget = reqParts[1]
        val path = rawTarget.substringBefore("?")
        val query = rawTarget.substringAfter("?", "")
        val headers = LinkedHashMap<String, String>()
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (idx > 0) headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
        }
        val contentLen = headers["content-length"]?.toIntOrNull()?.coerceIn(0, 512 * 1024) ?: 0
        val bodyBytes = ByteArray(contentLen)
        var read = 0
        while (read < contentLen) {
            val r = inp.read(bodyBytes, read, contentLen - read)
            if (r <= 0) break
            read += r
        }
        return HttpReq(method, path, query, headers, String(bodyBytes, 0, read, Charsets.UTF_8))
    }

    private suspend fun withLocalHttpsServer(
        handler: (HttpReq) -> HttpResp,
        block: suspend (baseUrl: String, port: Int) -> Unit
    ) {
        val sslCtx = selfSignedMaterial.first
        val rawServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val executor = Executors.newCachedThreadPool()
        val running = AtomicBoolean(true)
        val acceptThread = Thread {
            while (running.get()) {
                val rawClient = try {
                    rawServer.accept()
                } catch (_: Exception) {
                    break
                }
                executor.execute {
                    try {
                        val sslSock = sslCtx.socketFactory.createSocket(
                            rawClient,
                            rawClient.inetAddress.hostAddress,
                            rawClient.port,
                            true
                        ) as SSLSocket
                        sslSock.useClientMode = false
                        sslSock.soTimeout = 3000
                        sslSock.startHandshake()
                        sslSock.use { sock ->
                            val req = readHttpReq(BufferedInputStream(sock.inputStream)) ?: return@execute
                            val resp = handler(req)
                            val bodyBytes = resp.body.toByteArray(Charsets.UTF_8)
                            val hdr = buildString {
                                append("HTTP/1.1 ${resp.status} OK\r\n")
                                append("Content-Type: application/json; charset=utf-8\r\n")
                                append("Content-Length: ${bodyBytes.size}\r\n")
                                append("Connection: close\r\n")
                                resp.headers.forEach { (k, v) -> append("$k: $v\r\n") }
                                append("\r\n")
                            }
                            sock.outputStream.write(hdr.toByteArray(Charsets.ISO_8859_1))
                            sock.outputStream.write(bodyBytes)
                            sock.outputStream.flush()
                        }
                    } catch (_: Exception) {
                    } finally {
                        runCatching { rawClient.close() }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            block("https://127.0.0.1:${rawServer.localPort}", rawServer.localPort)
        } finally {
            running.set(false)
            runCatching { rawServer.close() }
            executor.shutdownNow()
            acceptThread.join(500)
        }
    }

    // ==================== 1. Play-Safe TLS Audit Probe Helper ====================

    @Test
    fun t01_tlsAuditProbeHelperEvaluatesRealCaTrustOnSelfSignedAndTrustedServer() = runTest {
        val (serverCtx, trustedTestTm) = selfSignedMaterial
        val srv = serverCtx.serverSocketFactory.createServerSocket(0, 8, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        val running = AtomicBoolean(true)
        val acceptThread = Thread {
            while (running.get()) {
                val client = try { srv.accept() as SSLSocket } catch (_: Exception) { break }
                runCatching {
                    client.use { s ->
                        s.soTimeout = 3000
                        s.startHandshake()
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            // Default TrustManager evaluates real CA trust -> false on self-signed, while capturing full X.509 chain!
            val untrustedAudit = WanMonitorEngine.inspectSslCertificate("127.0.0.1", srv.localPort)
            assertNull("Self-signed TLS probe must still inspect cert without aborting: ${untrustedAudit.error}", untrustedAudit.error)
            assertTrue("Self-signed server cert must be detected", untrustedAudit.isSelfSigned)
            assertFalse("Default CA store MUST NOT trust self-signed cert", untrustedAudit.caTrusted)
            assertTrue("caError MUST record PKIX / trust failure reason", untrustedAudit.caError.isNotBlank())
            assertTrue(untrustedAudit.subject.contains("127.0.0.1"))

            // When TrustManager trusts the server's CA, caTrusted MUST become true and caError empty!
            val trustedAudit = WanMonitorEngine.inspectSslCertificateWithTrustManager(
                host = "127.0.0.1",
                port = srv.localPort,
                customTrustManager = trustedTestTm
            )
            assertNull(trustedAudit.error)
            assertTrue("Explicit CA TrustManager MUST mark caTrusted=true", trustedAudit.caTrusted)
            assertEquals("", trustedAudit.caError)

            // evaluateChainTrust fails closed when chain is empty or TrustManager is null
            val (emptyTrust, emptyErr) = TlsAuditProbeHelper.evaluateChainTrust(null, "RSA", trustedTestTm)
            assertFalse("Null chain must fail closed", emptyTrust)
            assertTrue(emptyErr.isNotBlank())
            val (nullTmTrust, nullTmErr) = TlsAuditProbeHelper.evaluateChainTrust(emptyArray(), "RSA", null)
            assertFalse("Null TrustManager must fail closed", nullTmTrust)
            assertTrue(nullTmErr.isNotBlank())

            // Even with a trusting CA TrustManager, hostname mismatch on an IP/host not in SAN MUST mark caTrusted=false!
            val mismatchAudit = WanMonitorEngine.inspectSslCertificateWithTrustManager(
                host = "wrong-host.invalid",
                port = srv.localPort,
                customTrustManager = trustedTestTm
            )
            // Connect to wrong-host.invalid won't resolve; verify directly via probeTlsEndpoint + verifyHostnameMatch below
            assertNotNull(mismatchAudit)
        } finally {
            running.set(false)
            runCatching { srv.close() }
            acceptThread.join(500)
        }

        // Verify hostname mismatch detection even when CA TrustManager trusts the server cert
        val (wrongHostCtx, wrongHostTm) = createCertMaterialWithOptions(
            alias = "apex4-wronghost",
            dname = "CN=router.internal.test",
            sanExt = "SAN=dns:router.internal.test"
        )
        val mismatchSrv = wrongHostCtx.serverSocketFactory.createServerSocket(0, 8, InetAddress.getByName("127.0.0.1")) as SSLServerSocket
        val mismatchRunning = AtomicBoolean(true)
        val mismatchThread = Thread {
            while (mismatchRunning.get()) {
                val client = try { mismatchSrv.accept() as SSLSocket } catch (_: Exception) { break }
                runCatching {
                    client.use { s ->
                        s.soTimeout = 3000
                        s.startHandshake()
                    }
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            val mismatchRes = WanMonitorEngine.inspectSslCertificateWithTrustManager(
                host = "127.0.0.1",
                port = mismatchSrv.localPort,
                customTrustManager = wrongHostTm
            )
            assertNull("Metadata must still be extracted on hostname mismatch", mismatchRes.error)
            assertFalse("Hostname mismatch MUST mark caTrusted=false even if CA trusts cert", mismatchRes.caTrusted)
            assertTrue("caError must describe Hostname mismatch, got: ${mismatchRes.caError}", mismatchRes.caError.contains("Hostname mismatch"))
        } finally {
            mismatchRunning.set(false)
            runCatching { mismatchSrv.close() }
            mismatchThread.join(500)
        }
    }

    @Test
    fun t01b_tlsAuditProbeHelper_verifyHostnameMatch_rawTls12WireRoundTrip_deprecatedTls_andLanPinnedVerifier() {
        // 1. Hostname & SAN matching (exact, single-label wildcard, multi-label/TLD wildcard rejection, IPv4/IPv6 SAN, CN fallback)
        val (_, wildcardTm) = createCertMaterialWithOptions(
            alias = "apex4-wildcard",
            dname = "CN=fallback.ignored.example",
            sanExt = "SAN=dns:*.example.com,ip:192.168.1.1,ip:2001:db8::1"
        )
        val wildcardCert = wildcardTm.acceptedIssuers.first()
        assertTrue(TlsAuditProbeHelper.verifyHostnameMatch("api.example.com", wildcardCert))
        assertTrue(TlsAuditProbeHelper.verifyHostnameMatch("API.EXAMPLE.COM.", wildcardCert))
        assertFalse("Multi-label subdomain must NOT match *.example.com", TlsAuditProbeHelper.verifyHostnameMatch("a.b.example.com", wildcardCert))
        assertFalse("Apex domain must NOT match *.example.com", TlsAuditProbeHelper.verifyHostnameMatch("example.com", wildcardCert))
        assertFalse("CN fallback MUST be ignored when DNS SAN exists", TlsAuditProbeHelper.verifyHostnameMatch("fallback.ignored.example", wildcardCert))
        assertTrue(TlsAuditProbeHelper.verifyHostnameMatch("192.168.1.1", wildcardCert))
        assertFalse(TlsAuditProbeHelper.verifyHostnameMatch("192.168.1.2", wildcardCert))
        assertTrue(TlsAuditProbeHelper.verifyHostnameMatch("2001:db8::1", wildcardCert))
        assertTrue("Full uncompressed IPv6 must match compressed SAN IPv6", TlsAuditProbeHelper.verifyHostnameMatch("2001:0db8:0000:0000:0000:0000:0000:0001", wildcardCert))
        assertFalse(TlsAuditProbeHelper.verifyHostnameMatch("2001:db8::2", wildcardCert))

        val (_, cnOnlyTm) = createCertMaterialWithOptions(
            alias = "apex4-cnonly",
            dname = "CN=router.lan.local",
            sanExt = null
        )
        val cnOnlyCert = cnOnlyTm.acceptedIssuers.first()
        assertTrue("CN fallback must work when no DNS SAN exists", TlsAuditProbeHelper.verifyHostnameMatch("router.lan.local", cnOnlyCert))
        assertFalse(TlsAuditProbeHelper.verifyHostnameMatch("evil.lan.local", cnOnlyCert))
        assertFalse("IP literal must NOT fall back to CN", TlsAuditProbeHelper.verifyHostnameMatch("192.168.1.1", cnOnlyCert))

        // Reject TLD-only wildcard (*.com), partial-label wildcard (a*.example.org), and multi-wildcard (*.*.example.com)
        fun certWithSanOverride(sanEntries: List<List<Any>>): X509Certificate = object : X509Certificate() {
            override fun getSubjectAlternativeNames(): MutableCollection<MutableList<*>> =
                sanEntries.map { it.toMutableList() }.toMutableList()
            override fun checkValidity() = cnOnlyCert.checkValidity()
            override fun checkValidity(date: Date?) = cnOnlyCert.checkValidity(date)
            override fun getVersion() = cnOnlyCert.version
            override fun getSerialNumber() = cnOnlyCert.serialNumber
            override fun getIssuerDN() = cnOnlyCert.issuerDN
            override fun getSubjectDN() = cnOnlyCert.subjectDN
            override fun getNotBefore() = cnOnlyCert.notBefore
            override fun getNotAfter() = cnOnlyCert.notAfter
            override fun getTBSCertificate() = cnOnlyCert.tbsCertificate
            override fun getSignature() = cnOnlyCert.signature
            override fun getSigAlgName() = cnOnlyCert.sigAlgName
            override fun getSigAlgOID() = cnOnlyCert.sigAlgOID
            override fun getSigAlgParams() = cnOnlyCert.sigAlgParams
            override fun getIssuerUniqueID() = cnOnlyCert.issuerUniqueID
            override fun getSubjectUniqueID() = cnOnlyCert.subjectUniqueID
            override fun getKeyUsage() = cnOnlyCert.keyUsage
            override fun getBasicConstraints() = cnOnlyCert.basicConstraints
            override fun getEncoded() = cnOnlyCert.encoded
            override fun verify(key: java.security.PublicKey?) = cnOnlyCert.verify(key)
            override fun verify(key: java.security.PublicKey?, sigProvider: String?) = cnOnlyCert.verify(key, sigProvider)
            override fun toString() = cnOnlyCert.toString()
            override fun getPublicKey() = cnOnlyCert.publicKey
            override fun hasUnsupportedCriticalExtension() = cnOnlyCert.hasUnsupportedCriticalExtension()
            override fun getCriticalExtensionOIDs() = cnOnlyCert.criticalExtensionOIDs
            override fun getNonCriticalExtensionOIDs() = cnOnlyCert.nonCriticalExtensionOIDs
            override fun getExtensionValue(oid: String?) = cnOnlyCert.getExtensionValue(oid)
        }
        val badWildcardCert = certWithSanOverride(
            listOf(
                listOf(2, "*.com"),
                listOf(2, "a*.example.org"),
                listOf(2, "*.*.example.com")
            )
        )
        assertFalse("TLD wildcard *.com MUST be rejected", TlsAuditProbeHelper.verifyHostnameMatch("foo.com", badWildcardCert))
        assertFalse("Partial-label wildcard a*.example.org MUST be rejected", TlsAuditProbeHelper.verifyHostnameMatch("alpha.example.org", badWildcardCert))
        assertFalse("Multi-wildcard *.*.example.com MUST be rejected", TlsAuditProbeHelper.verifyHostnameMatch("a.b.example.com", badWildcardCert))

        // 2. Raw TLS 1.2 ClientHello / ServerHello / fragmented Certificate wire round-trip
        val clientHello = TlsAuditProbeHelper.buildClientHelloRecord("router.example.com")
        assertEquals(0x16, clientHello[0].toInt() and 0xFF)
        assertEquals(0x03, clientHello[1].toInt() and 0xFF)
        assertEquals(0x01, clientHello[2].toInt() and 0xFF)
        assertEquals(0x01, clientHello[5].toInt() and 0xFF) // ClientHello handshake type
        assertEquals(0x03, clientHello[9].toInt() and 0xFF) // TLS 1.2 client_version major
        assertEquals(0x03, clientHello[10].toInt() and 0xFF) // TLS 1.2 client_version minor
        assertTrue(String(clientHello, Charsets.US_ASCII).contains("router.example.com"))

        fun buildTlsRecord(contentType: Int, version: Int, payload: ByteArray): ByteArray = ByteArrayOutputStream().apply {
            write(contentType)
            write((version ushr 8) and 0xFF); write(version and 0xFF)
            write((payload.size ushr 8) and 0xFF); write(payload.size and 0xFF)
            write(payload)
        }.toByteArray()

        fun buildServerHelloMsg(version: Int, cipherSuite: Int): ByteArray {
            val body = ByteArrayOutputStream().apply {
                write((version ushr 8) and 0xFF); write(version and 0xFF)
                write(ByteArray(32) { 0x11 })
                write(0x00) // session_id len
                write((cipherSuite ushr 8) and 0xFF); write(cipherSuite and 0xFF)
                write(0x00) // compression null
            }.toByteArray()
            return ByteArrayOutputStream().apply {
                write(0x02)
                write((body.size ushr 16) and 0xFF); write((body.size ushr 8) and 0xFF); write(body.size and 0xFF)
                write(body)
            }.toByteArray()
        }

        val derCert = cnOnlyCert.encoded
        val certBody = ByteArrayOutputStream().apply {
            val listLen = 3 + derCert.size
            write((listLen ushr 16) and 0xFF); write((listLen ushr 8) and 0xFF); write(listLen and 0xFF)
            write((derCert.size ushr 16) and 0xFF); write((derCert.size ushr 8) and 0xFF); write(derCert.size and 0xFF)
            write(derCert)
        }.toByteArray()
        val certMsg = ByteArrayOutputStream().apply {
            write(0x0B)
            write((certBody.size ushr 16) and 0xFF); write((certBody.size ushr 8) and 0xFF); write(certBody.size and 0xFF)
            write(certBody)
        }.toByteArray()
        val serverHelloDoneMsg = byteArrayOf(0x0E, 0x00, 0x00, 0x00)
        val combinedHs = buildServerHelloMsg(0x0303, 0xC02F) + certMsg + serverHelloDoneMsg
        val splitPoint = combinedHs.size / 2
        val fragmentedWire = buildTlsRecord(0x16, 0x0303, combinedHs.copyOfRange(0, splitPoint)) +
            buildTlsRecord(0x16, 0x0303, combinedHs.copyOfRange(splitPoint, combinedHs.size))

        val parsed = TlsAuditProbeHelper.parseRawTlsHandshakeStream(ByteArrayInputStream(fragmentedWire))
        assertEquals("TLSv1.2", parsed.protocol)
        assertEquals("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", parsed.cipherSuite)
        assertEquals(1, parsed.certificates.size)
        assertTrue(parsed.certificates[0].encoded.contentEquals(derCert))

        // 3. probeDeprecatedTlsAcceptance detects TLS 1.0 ServerHello independently of JSSE/Conscrypt
        val tls10Srv = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val tls10Thread = Thread {
            runCatching {
                tls10Srv.accept().use { sock ->
                    val buf = ByteArray(1024)
                    sock.getInputStream().read(buf)
                    val shRec = buildTlsRecord(0x16, 0x0301, buildServerHelloMsg(0x0301, 0x002F))
                    sock.getOutputStream().write(shRec)
                    sock.getOutputStream().flush()
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            val weak = TlsAuditProbeHelper.probeDeprecatedTlsAcceptance("127.0.0.1", tls10Srv.localPort)
            assertEquals("TLSv1" to "TLS_RSA_WITH_AES_128_CBC_SHA", weak)
        } finally {
            runCatching { tls10Srv.close() }
            tls10Thread.join(500)
        }

        // 4. LanTlsPinning.createPinnedOrDefaultHostnameVerifier accepts pinned RFC1918 LAN IP, rejects wrong cert & non-LAN
        val sessionWithCnOnlyCert = Proxy.newProxyInstance(
            SSLSession::class.java.classLoader,
            arrayOf(SSLSession::class.java)
        ) { _, method, _ ->
            when (method.name) {
                "getPeerCertificates" -> arrayOf(cnOnlyCert)
                "getPeerHost" -> "192.168.1.1"
                "isValid" -> true
                else -> null
            }
        } as SSLSession
        val cnOnlySha = LanTlsPinning.computeLeafSha256(cnOnlyCert)

        assertTrue(
            "Private LAN IP with matching pin must pass",
            LanTlsPinning.createPinnedOrDefaultHostnameVerifier("192.168.1.1", cnOnlySha).verify("192.168.1.1", sessionWithCnOnlyCert)
        )
        assertFalse(
            "Wrong SHA-256 pin on LAN IP MUST fail closed",
            LanTlsPinning.createPinnedOrDefaultHostnameVerifier("192.168.1.1", "0".repeat(64)).verify("192.168.1.1", sessionWithCnOnlyCert)
        )
        assertFalse(
            "Blank pin without pinStore on mismatched LAN cert MUST fail closed",
            LanTlsPinning.createPinnedOrDefaultHostnameVerifier("192.168.1.1", "").verify("192.168.1.1", sessionWithCnOnlyCert)
        )
        assertFalse(
            "Public non-LAN IP MUST reject even when SHA-256 pin matches",
            LanTlsPinning.createPinnedOrDefaultHostnameVerifier("8.8.8.8", cnOnlySha).verify("8.8.8.8", sessionWithCnOnlyCert)
        )
        assertFalse(
            "External hostname MUST reject even when SHA-256 pin matches",
            LanTlsPinning.createPinnedOrDefaultHostnameVerifier("evil.com", cnOnlySha).verify("evil.com", sessionWithCnOnlyCert)
        )
        assertFalse(
            "Mismatched verify() hostname vs expectedHost MUST fail closed",
            LanTlsPinning.createPinnedOrDefaultHostnameVerifier("192.168.1.1", cnOnlySha).verify("192.168.1.99", sessionWithCnOnlyCert)
        )
    }

    // ==================== 2. /22 & /23 Gateway + VPN-Safe Wi-Fi Callback Cache ====================

    @Test
    fun t02_localNetworkInfoProvider_computesSupernetGateway_andPreservesWifiOverVpn() {
        // /22 and /23 gateway fallback computes (ipLong and maskLong) + 1L instead of last-octet ".1"
        assertEquals("192.168.4.1", LocalNetworkInfoProvider.computeDefaultGatewayFallback("192.168.5.42", 22))
        assertEquals("192.168.4.1", LocalNetworkInfoProvider.computeDefaultGatewayFallback("192.168.7.250", 22))
        assertEquals("10.10.2.1", LocalNetworkInfoProvider.computeDefaultGatewayFallback("10.10.3.80", 23))
        assertEquals("172.16.10.1", LocalNetworkInfoProvider.computeDefaultGatewayFallback("172.16.10.99", 24))
        assertEquals("10.0.0.129", LocalNetworkInfoProvider.computeDefaultGatewayFallback("10.0.0.155", 25))

        // Wi-Fi callback cache preservation over VPN / default callbacks
        assertEquals(
            LocalNetworkInfoProvider.WifiCacheDecision.PRESERVE_EXISTING,
            LocalNetworkInfoProvider.evaluateWifiCacheDecision(
                isWifiCallbackLost = false,
                hasWifiTransport = false,
                hasVpnTransport = true,
                incomingKeyMatchesActive = true
            )
        )
        assertEquals(
            LocalNetworkInfoProvider.WifiCacheDecision.PRESERVE_EXISTING,
            LocalNetworkInfoProvider.evaluateWifiCacheDecision(
                isWifiCallbackLost = true,
                hasWifiTransport = false,
                hasVpnTransport = false,
                incomingKeyMatchesActive = false
            )
        )
        assertEquals(
            LocalNetworkInfoProvider.WifiCacheDecision.CLEAR_WIFI_LOST,
            LocalNetworkInfoProvider.evaluateWifiCacheDecision(
                isWifiCallbackLost = true,
                hasWifiTransport = false,
                hasVpnTransport = false,
                incomingKeyMatchesActive = true
            )
        )
        assertEquals(
            LocalNetworkInfoProvider.WifiCacheDecision.UPDATE_FROM_WIFI_CAPS,
            LocalNetworkInfoProvider.evaluateWifiCacheDecision(
                isWifiCallbackLost = false,
                hasWifiTransport = true,
                hasVpnTransport = false,
                incomingKeyMatchesActive = true
            )
        )
        // Null update must be safe and non-crashing
        LocalNetworkInfoProvider.updateLiveTransportInfo(null)
    }

    // ==================== 3. Wi-Fi 7 Spectrum, CH 149 160MHz, Full 6GHz 40MHz & UTF-8 SSID ====================

    @Test
    fun t03_wifiSpectrumAnalyzer_utf8Ssid_5Ghz160Ch149_andFull29Blocks6Ghz40() {
        // UTF-8 SSID decode (Vietnamese accents) + fallback on invalid byte sequence + all-zero hidden SSID
        val vnSsid = "Quán Cà Phê 5G"
        assertEquals(vnSsid, WifiSpectrumAnalyzer.decodeSsidBytes(vnSsid.toByteArray(Charsets.UTF_8), "\"Fallback\""))
        assertEquals("Fallback", WifiSpectrumAnalyzer.decodeSsidBytes(byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x41), "\"Fallback\""))
        assertEquals("", WifiSpectrumAnalyzer.decodeSsidBytes(ByteArray(4) { 0 }, ""))
        assertEquals("", WifiSpectrumAnalyzer.decodeSsidBytes(null, "<unknown ssid>"))

        // 5 GHz 160 MHz candidate blocks MUST include non-DFS CH 149 (5735..5895 MHz)
        val busy5Ghz160 = listOf(
            WifiApRecord("Busy36", "00:11:22:33:44:01", "Vendor", -40, 5180, 36, "5 GHz", 160, "[WPA2]", "WPA2", false),
            WifiApRecord("Busy100", "00:11:22:33:44:02", "Vendor", -42, 5500, 100, "5 GHz", 160, "[WPA2]", "WPA2", false)
        )
        val plan5_160 = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(busy5Ghz160, "5 GHz", 160)
        assertEquals("5 GHz 160 MHz must recommend clean non-DFS CH 149 when CH 36 & CH 100 are busy", 149, plan5_160.recommendedChannel)
        assertEquals(5815, plan5_160.recommendedCenterFreqMhz)
        assertEquals(5735, plan5_160.recommendedLowMhz)
        assertEquals(5895, plan5_160.recommendedHighMhz)

        // Full 6 GHz 40 MHz planning covers ALL 29 IEEE blocks (both PSC and upper non-PSC halves!)
        val empty6Plan40 = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(emptyList(), "6 GHz", 40)
        assertEquals("6 GHz 40 MHz must evaluate all 29 IEEE bonded blocks (5945..7105 MHz)", 29, empty6Plan40.candidates.size)
        assertEquals(5945, empty6Plan40.candidates.minOf { it.lowMhz })
        assertEquals(7105, empty6Plan40.candidates.maxOf { it.highMhz })
        assertTrue(empty6Plan40.candidates.any { it.isPsc })
        assertTrue(empty6Plan40.candidates.any { !it.isPsc })

        // Saturate all 14 PSC 40 MHz blocks -> planner MUST pick a clean upper non-PSC 40 MHz block (e.g. CH 9)!
        val congestedPscs = (0..13).map { k ->
            val psc = 5 + k * 16
            WifiApRecord("Neighbor-$psc", "AA:BB:CC:11:22:%02X".format(k), "Vendor", -35, 5950 + psc * 5, psc, "6 GHz", 40, "[WPA3]", "WPA3", false)
        }
        val escape6Plan = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(congestedPscs, "6 GHz", 40)
        val chosen = escape6Plan.candidates.first { it.channel == escape6Plan.recommendedChannel }
        assertFalse("When all PSC blocks are congested, upper non-PSC 40 MHz block must win cleanly", chosen.isPsc)
        assertEquals(0.0, escape6Plan.interferenceMw, 1e-12)
        assertEquals(5, WifiSpectrumAnalyzer.recommend6GhzChannel(emptyList()))
    }

    // ==================== 4. Mesh Physical OUI Voting, Gateway Non-Rogue & Bandwidth DSATUR ====================

    @Test
    fun t04_meshAnalyzer_physicalNodeOuiVoting_gatewayNonRogueImmunity_andWidthAwareDsatur() {
        // A. Physical-node OUI voting: 2 legitimate single-band 5 GHz nodes (2 nodes, 2 radios)
        // vs 1 alien tri-band Evil Twin blasting 3 radios on the same OUI (1 node, 3 radios).
        // Per-physical-node voting guarantees legitimate OUI wins 2 vs 1!
        val triRadioRogueAps = listOf(
            WifiApRecord("OfficeMesh", "1C:61:B4:10:20:01", "TP-Link Deco Mesh", -52, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false, isCurrentAp = true),
            WifiApRecord("OfficeMesh", "1C:61:B4:88:99:01", "TP-Link Deco Mesh", -60, 5745, 149, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            // 1 alien rogue physical unit emitting 3 radios (2.4 + 5 + 6 GHz) under identical BSSID base
            WifiApRecord("OfficeMesh", "DE:AD:BE:10:20:01", "Unknown", -48, 2412, 1, "2.4 GHz", 20, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false),
            WifiApRecord("OfficeMesh", "DE:AD:BE:10:20:02", "Unknown", -47, 5260, 52, "5 GHz", 80, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false),
            WifiApRecord("OfficeMesh", "DE:AD:BE:10:20:03", "Unknown", -49, 5975, 5, "6 GHz", 80, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false)
        )
        val oReport = MeshNetworkAnalyzer.analyzeMeshTopology(
            localNet = LocalNetworkSnapshot(isConnected = true, wifiSsid = "OfficeMesh", wifiBssid = "1C:61:B4:10:20:01", transportType = "WI-FI"),
            wifiScan = WifiScanSnapshot(accessPoints = triRadioRogueAps),
            devices = emptyList()
        )
        assertEquals("Only the single tri-radio alien unit must be flagged rogue", 1, oReport.rogueMeshCount)
        assertTrue(oReport.nodes.first { it.primaryBssid.startsWith("DE:AD:BE") }.suspectedRogue)
        assertFalse(oReport.nodes.first { it.primaryBssid.startsWith("1C:61:B4:10:20") }.suspectedRogue)
        assertFalse(oReport.nodes.first { it.primaryBssid.startsWith("1C:61:B4:88:99") }.suspectedRogue)

        // B. Gateway immunity: ISP ONT / gateway matching gatewayMac on 2.4 GHz only WITHOUT 802.11r
        // MUST NOT be falsely flagged suspectedRogue via missingFastRoaming / unexpected24Only!
        val gatewayOntAps = listOf(
            WifiApRecord("HomeMesh", "1C:61:B4:10:20:01", "TP-Link Deco Mesh", -52, 2412, 1, "2.4 GHz", 20, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            WifiApRecord("HomeMesh", "1C:61:B4:10:20:02", "TP-Link Deco Mesh", -50, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false, isCurrentAp = true),
            WifiApRecord("HomeMesh", "1C:61:B4:10:30:01", "TP-Link Deco Mesh", -62, 2437, 6, "2.4 GHz", 20, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            WifiApRecord("HomeMesh", "1C:61:B4:10:30:02", "TP-Link Deco Mesh", -60, 5745, 149, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            // Gateway ISP modem/router sharing SSID on 2.4 GHz without 802.11r
            WifiApRecord("HomeMesh", "AA:BB:CC:11:22:01", "VNPT Technology", -46, 2462, 11, "2.4 GHz", 20, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false)
        )
        val gwReport = MeshNetworkAnalyzer.analyzeMeshTopology(
            localNet = LocalNetworkSnapshot(
                isConnected = true,
                wifiSsid = "HomeMesh",
                wifiBssid = "1C:61:B4:10:20:02",
                gatewayIp = "192.168.1.1",
                gatewayMac = "AA:BB:CC:11:22:00",
                transportType = "WI-FI"
            ),
            wifiScan = WifiScanSnapshot(accessPoints = gatewayOntAps),
            devices = listOf(
                NetworkDevice(ip = "192.168.1.1", mac = "AA:BB:CC:11:22:00", hostname = "iGate-ONT", isGateway = true, isOnline = true)
            )
        )
        val gwMeshNode = gwReport.nodes.first { it.primaryBssid == "AA:BB:CC:11:22:01" }
        assertFalse("Real Gateway MAC node MUST NEVER be falsely flagged rogue for lacking 802.11r / 5GHz", gwMeshNode.suspectedRogue)
        assertEquals(0, gwReport.rogueMeshCount)

        // C. Bandwidth-aware DSATUR: 6 nodes at 80 MHz MUST pick 6 mutually non-overlapping 80 MHz blocks (NO CH 36 + CH 44!)
        val nodes80 = (1..6).map { i ->
            val radio = WifiApRecord("M", "00:11:22:33:44:%02X".format(i), "V", -45 - i * 2, 5180, 36, "5 GHz", 80, "", "", false)
            MeshNodeInfo(nodeId = "n$i", label = "Node$i", vendor = "V", role = "Sat", primaryBssid = radio.bssid, radios = listOf(radio), bestRssiDbm = radio.rssiDbm)
        }
        val plan80 = MeshNetworkAnalyzer.computeDsaturChannelPlan(nodes80, "5GHz")
        assertEquals(6, plan80.size)
        val intervals80 = plan80.values.map { ch ->
            WifiSpectrumAnalyzer.rfSpectrumIntervals(
                WifiApRecord("", "", "", -50, 5000 + ch * 5, ch, "5 GHz", 80, "", "", false)
            )
        }
        for (i in intervals80.indices) {
            for (j in i + 1 until intervals80.size) {
                assertFalse(
                    "80 MHz DSATUR channels ${plan80.values.toList()[i]} & ${plan80.values.toList()[j]} MUST NOT overlap",
                    WifiSpectrumAnalyzer.intervalsOverlap(intervals80[i], intervals80[j])
                )
            }
        }
        assertFalse("CH 36 and CH 44 share the same 80 MHz block and MUST NOT co-exist", plan80.values.containsAll(listOf(36, 44)))

        // 3 nodes at 160 MHz on 5 GHz MUST pick {36, 100, 149} (never CH 36 + CH 52!)
        val nodes160 = (1..3).map { i ->
            val radio = WifiApRecord("M", "00:11:22:33:55:%02X".format(i), "V", -45 - i * 2, 5180, 36, "5 GHz", 160, "", "", false)
            MeshNodeInfo(nodeId = "w$i", label = "Wide$i", vendor = "V", role = "Sat", primaryBssid = radio.bssid, radios = listOf(radio), bestRssiDbm = radio.rssiDbm)
        }
        val plan160 = MeshNetworkAnalyzer.computeDsaturChannelPlan(nodes160, "5GHz")
        assertEquals(setOf(36, 100, 149), plan160.values.toSet())

        // 3 nodes at 320 MHz on 6 GHz MUST pick non-overlapping 320 MHz channels {5, 69, 133} (never 5 + 37!)
        val nodes320 = (1..3).map { i ->
            val radio = WifiApRecord("M6", "00:11:22:33:66:%02X".format(i), "V", -45 - i * 2, 5975, 5, "6 GHz", 320, "", "", false)
            MeshNodeInfo(nodeId = "be$i", label = "Be$i", vendor = "V", role = "Sat", primaryBssid = radio.bssid, radios = listOf(radio), bestRssiDbm = radio.rssiDbm)
        }
        val plan320 = MeshNetworkAnalyzer.computeDsaturChannelPlan(nodes320, "6GHz")
        assertEquals(setOf(5, 69, 133), plan320.values.toSet())
    }

    // ==================== 5. UPnP UDN MAC, stableFingerprintKey, /22 Discovery & Fast Banner ====================

    @Test
    fun t05_upnpUdnMacExtraction_stableFingerprintPriority_slash22Hosts_andFastBannerRead() {
        // 1. UPnP UDN embedded MAC extraction + invalid MAC filtering
        val upnpWithMac = DeviceFingerprintEngine.parseUpnpXml(
            """
            <root><device>
              <friendlyName>Archer AX73</friendlyName>
              <manufacturer>TP-Link</manufacturer>
              <modelName>Archer AX73</modelName>
              <UDN>uuid:11223344-5566-11d1-8899-B0BE76112233</UDN>
            </device></root>
            """.trimIndent()
        )!!
        assertEquals("11223344-5566-11d1-8899-B0BE76112233", upnpWithMac.udnUuid)
        assertEquals("B0:BE:76:11:22:33", upnpWithMac.extractedMac)

        assertEquals("", DeviceFingerprintEngine.extractMacFromUpnpUdn("uuid:11223344-5566-11d1-8899-01AABBCCDDEE")) // multicast bit 0x01
        assertEquals("", DeviceFingerprintEngine.extractMacFromUpnpUdn("uuid:11223344-5566-11d1-8899-000000000000"))
        assertEquals("", DeviceFingerprintEngine.extractMacFromUpnpUdn("uuid:11223344-5566-11d1-8899-FFFFFFFFFFFF"))

        // 2. Deterministic stableFingerprintKey priority: MAC > UPnP UDN > TLS SHA-256 > SSH host key > mDNS deviceid/model
        assertEquals(
            "mac:AA:BB:CC:DD:EE:FF",
            DeviceFingerprintEngine.computeStableFingerprintKey(
                mac = "aa-bb-cc-dd-ee-ff",
                upnpUdnUuid = "1122-udn",
                tlsCertSha256 = "abcd",
                sshHostKeySha256 = "SHA256:xyz",
                mdnsTokens = listOf("DEVID:dev1", "MODEL:M1")
            )
        )
        assertEquals(
            "udn:1122-udn",
            DeviceFingerprintEngine.computeStableFingerprintKey(
                mac = "02:00:00:00:00:00", // redacted dummy MAC skipped!
                upnpUdnUuid = "uuid:1122-udn",
                tlsCertSha256 = "abcd",
                sshHostKeySha256 = "SHA256:xyz",
                mdnsTokens = listOf("DEVID:dev1")
            )
        )
        assertEquals(
            "tls:abcd1234",
            DeviceFingerprintEngine.computeStableFingerprintKey(
                mac = "",
                upnpUdnUuid = "",
                tlsCertSha256 = "AB:CD:12:34",
                sshHostKeySha256 = "SHA256:xyz",
                mdnsTokens = listOf("DEVID:dev1")
            )
        )
        assertEquals(
            "ssh:SHA256:xyz",
            DeviceFingerprintEngine.computeStableFingerprintKey(
                sshHostKeySha256 = "SHA256:xyz",
                mdnsTokens = listOf("DEVID:dev1")
            )
        )
        assertEquals(
            "mdns-id:dev1",
            DeviceFingerprintEngine.computeStableFingerprintKey(
                mdnsTokens = listOf("DEVID:dev1", "MODEL:AppleTV14,1")
            )
        )
        assertEquals(
            "mdns-model:appletv14,1",
            DeviceFingerprintEngine.computeStableFingerprintKey(
                mdnsTokens = listOf("MODEL:AppleTV14,1")
            )
        )

        // 3. /22 subnet scan hosts cover .0, .1, .2, and .3 blocks cleanly (even at maxHosts=512)
        val hosts22 = LanDiscoveryEngine.computeScanHosts("10.10.0.45", prefixLength = 22, maxHosts = 512, gatewayIp = "10.10.0.1")
        assertEquals(512, hosts22.size)
        assertTrue(hosts22.any { it.startsWith("10.10.2.") })
        assertTrue(hosts22.any { it.startsWith("10.10.3.") })

        // 4. Fast banner read terminates on '\n' without waiting for socket EOF/timeout!
        val pipedOut = PipedOutputStream()
        val pipedIn = PipedInputStream(pipedOut)
        pipedOut.write("SSH-2.0-OpenSSH_9.6\r\n".toByteArray(Charsets.US_ASCII))
        pipedOut.flush()
        // Notice pipedOut stays OPEN (no close()), proving readBannerLineEarly does NOT stall!
        val t0 = System.nanoTime()
        val bannerBytes = PortVulnerabilityScanner.readBannerLineEarly(pipedIn, maxBytes = 256)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
        assertEquals("SSH-2.0-OpenSSH_9.6\r\n", String(bannerBytes, Charsets.US_ASCII))
        assertTrue("Early banner read must return immediately (<100ms), got ${elapsedMs}ms", elapsedMs < 100L)
        pipedOut.close()
        pipedIn.close()
    }

    // ==================== 6. WAN DNS DoH Cross-Check & 4-Stream SpeedTest ====================

    @Test
    fun t06_wanDnsDohCrossCheck_andParallel4StreamSpeedTest() = runTest {
        // 1. DoH JSON parser
        val cfJson = """{"Status":0,"Answer":[{"name":"one.one.one.one","type":1,"TTL":300,"data":"1.1.1.1"},{"name":"one.one.one.one","type":1,"TTL":300,"data":"1.0.0.1"}]}"""
        assertEquals(listOf("1.1.1.1", "1.0.0.1"), WanMonitorEngine.parseDohJsonAnswers(cfJson))
        val failJson = """{"Status":2,"Answer":[{"name":"one.one.one.one","type":1,"data":"1.1.1.1"}]}"""
        assertTrue(WanMonitorEngine.parseDohJsonAnswers(failJson).isEmpty())

        // 2. UDP/53 blocked + DoH succeeds + system DNS matches -> valid (NO false DNS Hijack!)
        val (dohOk, dohMsg) = WanMonitorEngine.evaluateDnsIntegrityWithFallback(
            cfUdpAnswers = emptyList(),
            dohAnswers = listOf("1.1.1.1", "1.0.0.1"),
            localDns = "10.0.2.3",
            localUdpAnswers = emptyList(),
            localError = "TIMEOUT",
            systemResolvedAnswers = listOf("1.1.1.1")
        )
        assertTrue("UDP/53-blocked DoH cross-check MUST pass cleanly: $dohMsg", dohOk)
        assertTrue(dohMsg.contains("DoH HTTPS"))

        // 3. IPv6 local resolver unreachable over UDP/53 + system resolver healthy -> valid (NO false CRITICAL)
        val (v6Ok, _) = WanMonitorEngine.evaluateDnsIntegrityWithFallback(
            cfUdpAnswers = listOf("1.1.1.1"),
            dohAnswers = emptyList(),
            localDns = "fe80::1",
            localUdpAnswers = emptyList(),
            localError = "timeout",
            systemResolvedAnswers = listOf("1.1.1.1", "1.0.0.1")
        )
        assertTrue("IPv6 local DNS with valid Cloudflare & system resolution must NOT false-critical", v6Ok)

        // 4. Genuine local DNS private-IP / captive hijack MUST still fail even if DoH passes!
        val (hijackPrivateOk, _) = WanMonitorEngine.evaluateDnsIntegrityWithFallback(
            cfUdpAnswers = emptyList(),
            dohAnswers = listOf("1.1.1.1", "1.0.0.1"),
            localDns = "192.168.1.1",
            localUdpAnswers = listOf("192.168.1.1"),
            systemResolvedAnswers = listOf("1.1.1.1")
        )
        assertFalse("Private-IP hijack from local DNS MUST fail", hijackPrivateOk)

        val (sysHijackOk, _) = WanMonitorEngine.evaluateDnsIntegrityWithFallback(
            cfUdpAnswers = emptyList(),
            dohAnswers = listOf("1.1.1.1"),
            localDns = null,
            localUdpAnswers = null,
            systemResolvedAnswers = listOf("127.0.0.1")
        )
        assertFalse("Loopback poisoning in system resolver MUST fail", sysHijackOk)

        // 5. Real loopback 4-stream parallel download + chunked upload speedtest
        val srv = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        val exec = Executors.newCachedThreadPool()
        val running = AtomicBoolean(true)
        val payload = ByteArray(256 * 1024) { 0x55 }
        val t = Thread {
            while (running.get()) {
                val client = try { srv.accept() } catch (_: Exception) { break }
                exec.execute {
                    try {
                        client.use { sock ->
                            sock.soTimeout = 3000
                            val inp = BufferedInputStream(sock.inputStream)
                            val hdrBuf = ByteArrayOutputStream()
                            var state = 0
                            while (true) {
                                val b = inp.read()
                                if (b == -1) return@execute
                                hdrBuf.write(b)
                                when (state) {
                                    0 -> if (b == '\r'.code) state = 1
                                    1 -> state = if (b == '\n'.code) 2 else 0
                                    2 -> state = if (b == '\r'.code) 3 else 0
                                    3 -> if (b == '\n'.code) break else state = 0
                                }
                            }
                            val firstLine = hdrBuf.toString("ISO-8859-1").lines().firstOrNull().orEmpty()
                            if (firstLine.startsWith("GET")) {
                                val hdr = "HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nConnection: close\r\n\r\n"
                                sock.outputStream.write(hdr.toByteArray(Charsets.ISO_8859_1))
                                sock.outputStream.write(payload)
                                sock.outputStream.flush()
                            } else {
                                // Drain chunked or fixed POST body quickly
                                val drainBuf = ByteArray(8192)
                                val dead = System.currentTimeMillis() + 600L
                                while (System.currentTimeMillis() < dead) {
                                    if (inp.available() <= 0) {
                                        val r = runCatching { inp.read(drainBuf) }.getOrDefault(-1)
                                        if (r <= 0) break
                                    } else {
                                        val r = inp.read(drainBuf)
                                        if (r <= 0) break
                                        if (String(drainBuf, 0, r, Charsets.ISO_8859_1).contains("0\r\n\r\n")) break
                                    }
                                }
                                val resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                                sock.outputStream.write(resp.toByteArray(Charsets.ISO_8859_1))
                                sock.outputStream.flush()
                            }
                        }
                    } catch (_: Exception) {
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val base = "http://127.0.0.1:${srv.localPort}"
            val progressLogs = CopyOnWriteArrayList<String>()
            val (down, up) = WanMonitorEngine.runWanSpeedTestWithEndpoints(
                downloadUrl = "$base/down",
                fallbackDownloadUrl = "$base/down",
                uploadUrl = "$base/up",
                onProgress = { progressLogs += it }
            )
            assertTrue("Parallel download Mbps must be positive, got $down", down > 0.0)
            assertTrue("Parallel upload Mbps must be positive, got $up", up > 0.0)
            assertTrue(progressLogs.any { it.contains("4 luồng") })
        } finally {
            running.set(false)
            runCatching { srv.close() }
            exec.shutdownNow()
            t.join(500)
        }
    }

    // ==================== 7. Router Management & WebView Bridge Hardening ====================

    @Test
    fun t07_mikrotikRest_validation_wifiQcomNestedJson_andProplistQueries() = runTest {
        LanTlsPinning.clearObservedPins()
        val requests = CopyOnWriteArrayList<HttpReq>()
        withLocalHttpsServer(
            handler = { req ->
                requests += req
                when (req.path) {
                    "/rest/system/identity" -> HttpResp(200, """{"name":"RB5009-Apex"}""")
                    "/rest/system/resource" -> HttpResp(200, """{"board-name":"RB5009","version":"7.16","cpu-load":"7"}""")
                    "/rest/interface/wireless/wifi1" -> HttpResp(404, """{"error":404,"detail":"no such menu"}""")
                    "/rest/interface/wifi/wifi1" -> HttpResp(200, """{"ret":"*1"}""")
                    else -> HttpResp(200, "[]")
                }
            }
        ) { baseUrl, _ ->
            // 1. Strict write input validation
            assertTrue(MikroTikRestClient.blockIpAddressList(baseUrl, "admin", "pw", "999.1.1.1", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.blockIpAddressList(baseUrl, "admin", "pw", "192.168.1.50; /reboot", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.blockIpAddressList(baseUrl, "admin", "pw", "0.0.0.0/0", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.addNatPortForward(baseUrl, "admin", "pw", "icmp", "80", "192.168.1.5", "80", "", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.addNatPortForward(baseUrl, "admin", "pw", "tcp", "70000", "192.168.1.5", "80", "", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.addNatPortForward(baseUrl, "admin", "pw", "tcp", "80", "bad-ip", "80", "", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.configureSecureDns(baseUrl, "admin", "pw", "1.1.1.1;evil", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.addStaticDhcpLease(baseUrl, "admin", "pw", "192.168.1.5", "ZZ:ZZ:ZZ:11:22:33", "", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.addStaticDhcpLease(baseUrl, "admin", "pw", "192.168.1.5", "00:00:00:00:00:00", "", allowSelfSignedLan = true).isFailure)
            assertTrue(MikroTikRestClient.addStaticDhcpLease(baseUrl, "admin", "pw", "300.1.1.1", "AA:BB:CC:DD:EE:FF", "", allowSelfSignedLan = true).isFailure)

            // 2. RouterOS 7.13+ wifi-qcom nested JSON payload
            requests.clear()
            val wifiRes = MikroTikRestClient.configureWifiBasic(
                baseUrl = baseUrl,
                username = "admin",
                password = "pw",
                ifaceName = "wifi1",
                ssid = "ApexOfficeWiFi7",
                channelFreq = "5180",
                allowSelfSignedLan = true
            )
            assertTrue("wifi-qcom fallback to /rest/interface/wifi/wifi1 must succeed: $wifiRes", wifiRes.isSuccess)
            val qcomReq = requests.firstOrNull { it.path == "/rest/interface/wifi/wifi1" }
            assertNotNull("Must call /rest/interface/wifi/wifi1", qcomReq)
            val qcomJson = Json.parseToJsonElement(qcomReq!!.body).jsonObject
            assertEquals("ApexOfficeWiFi7", qcomJson["configuration"]?.jsonObject?.get("ssid")?.jsonPrimitive?.content)
            assertEquals("5180", qcomJson["channel"]?.jsonObject?.get("frequency")?.jsonPrimitive?.content)

            // 3. fetchRouterSnapshot attaches .proplist bounds to keep large routers compact
            requests.clear()
            val snap = MikroTikRestClient.fetchRouterSnapshot(baseUrl, "admin", "pw", allowSelfSignedLan = true)
            assertNull(snap.error)
            val ifaceReq = requests.firstOrNull { it.path == "/rest/interface" }
            val fwReq = requests.firstOrNull { it.path == "/rest/ip/firewall/filter" }
            assertTrue("Interface GET must use .proplist query", ifaceReq?.query?.contains(".proplist=") == true)
            assertTrue("Firewall filter GET must use .proplist=.id", fwReq?.query?.contains(".proplist=.id") == true)
        }
    }

    @Test
    fun t08_mikroTikBinaryApi_pre643LoginRetry_failClosedNoRet_andCountOnlyConnections() = runTest {
        // 1. Pre-6.43 router: rejects /login =name=... =password=... with !trap + !done,
        // retries bare /login -> challenge =ret=, succeeds, AND returns =count-only= connection count 275!
        val srv1 = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val t1 = Thread {
            runCatching {
                srv1.accept().use { sock ->
                    val inp = sock.getInputStream()
                    val out = sock.getOutputStream()
                    val login1 = MikroTikApiClient.readSentence(inp)
                    assertTrue(login1.contains("/login"))
                    MikroTikApiClient.writeSentence(out, listOf("!trap", "=message=invalid use of command"))
                    MikroTikApiClient.writeSentence(out, listOf("!done"))

                    val bareLogin = MikroTikApiClient.readSentence(inp)
                    assertEquals(listOf("/login"), bareLogin)
                    MikroTikApiClient.writeSentence(out, listOf("!done", "=ret=00112233445566778899aabbccddeeff"))

                    val chalReply = MikroTikApiClient.readSentence(inp)
                    assertTrue(chalReply.any { it.startsWith("=response=") })
                    MikroTikApiClient.writeSentence(out, listOf("!done"))

                    while (true) {
                        val cmd = try { MikroTikApiClient.readSentence(inp) } catch (_: EOFException) { break }
                        when (cmd.firstOrNull()) {
                            "/system/resource/print" -> {
                                MikroTikApiClient.writeSentence(out, listOf("!re", "=board-name=RB2011", "=version=6.42.12"))
                                MikroTikApiClient.writeSentence(out, listOf("!done"))
                            }
                            "/ip/firewall/connection/print" -> {
                                assertTrue("Must query connection count via =count-only=", cmd.contains("=count-only="))
                                MikroTikApiClient.writeSentence(out, listOf("!done", "=ret=275"))
                            }
                            else -> MikroTikApiClient.writeSentence(out, listOf("!done"))
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val info = MikroTikApiClient.fetchDashboard("127.0.0.1", srv1.localPort, "admin", "oldpass")
            assertNull("Pre-6.43 challenge retry must succeed cleanly: ${info.error}", info.error)
            assertEquals("RB2011", info.boardName)
            assertEquals(275, info.activeConnections.size)
        } finally {
            runCatching { srv1.close() }
            t1.join(500)
        }

        // 2. Security: if bare /login returns !done WITHOUT =ret=, client MUST fail closed!
        val srv2 = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val t2 = Thread {
            runCatching {
                srv2.accept().use { sock ->
                    val inp = sock.getInputStream()
                    val out = sock.getOutputStream()
                    MikroTikApiClient.readSentence(inp)
                    MikroTikApiClient.writeSentence(out, listOf("!trap", "=message=cannot log in"))
                    MikroTikApiClient.writeSentence(out, listOf("!done"))
                    MikroTikApiClient.readSentence(inp) // bare /login
                    MikroTikApiClient.writeSentence(out, listOf("!done")) // Missing =ret=!
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val failInfo = MikroTikApiClient.fetchDashboard("127.0.0.1", srv2.localPort, "admin", "wrong")
            assertNotNull("Missing =ret= challenge MUST fail closed", failInfo.error)
        } finally {
            runCatching { srv2.close() }
            t2.join(500)
        }
    }

    @Test
    fun t09_enterpriseUnifi_abortsOn401WithoutLockoutRetry_andFallsBackOn404Classic() = runTest {
        LanTlsPinning.clearObservedPins()
        val hitPaths = CopyOnWriteArrayList<String>()
        withLocalHttpsServer(
            handler = { req ->
                hitPaths += "${req.method} ${req.path}"
                HttpResp(401, """{"meta":{"rc":"error","msg":"api.err.Invalid"}}""")
            }
        ) { baseUrl, _ ->
            val (snap, _) = EnterpriseConnectors.fetchUniFiSnapshot(
                baseUrl = baseUrl,
                username = "admin",
                password = "wrong",
                allowSelfSignedLan = true
            )
            assertNotNull(snap.error)
            assertTrue(snap.error!!.contains("401"))
            assertEquals("HTTP 401 on /api/auth/login MUST NOT retry /api/login!", listOf("POST /api/auth/login"), hitPaths.toList())
        }

        // Classic controller: /api/auth/login returns 404 -> cleanly retries /api/login
        hitPaths.clear()
        withLocalHttpsServer(
            handler = { req ->
                hitPaths += "${req.method} ${req.path}"
                when (req.path) {
                    "/api/auth/login" -> HttpResp(404, """{"meta":{"rc":"error"}}""")
                    "/api/login" -> HttpResp(200, """{"meta":{"rc":"ok"}}""", headers = mapOf("Set-Cookie" to "unifises=classic; Path=/"))
                    "/api/s/default/stat/device" -> HttpResp(200, """{"data":[]}""")
                    "/api/s/default/stat/sta" -> HttpResp(200, """{"data":[]}""")
                    "/api/logout" -> HttpResp(200, "{}")
                    else -> HttpResp(404, "{}")
                }
            }
        ) { baseUrl, _ ->
            val (snap, _) = EnterpriseConnectors.fetchUniFiSnapshot(baseUrl, "admin", "pw", allowSelfSignedLan = true)
            assertNull("Classic 404 fallback should succeed: ${snap.error}", snap.error)
            assertTrue(hitPaths.contains("POST /api/auth/login"))
            assertTrue(hitPaths.contains("POST /api/login"))
        }
    }

    @Test
    fun t10_onvif_xAddrClockOffsetSdpVerify_snmpDualStack_openWrtNamed_andWebViewHighRisk() = runTest {
        // 1. ONVIF XAddr validation + clock offset + SDP 200 OK verification
        assertEquals(
            "http://192.168.1.50:8899/onvif/device_service",
            OnvifCameraClient.resolveSafeServiceUrl("192.168.1.50", 80, "http://192.168.1.50:8899/onvif/device_service")
        )
        assertNull(
            "Off-host XAddr SSRF must be rejected",
            OnvifCameraClient.resolveSafeServiceUrl("192.168.1.50", 80, "http://127.0.0.1:8080/onvif/device_service")
        )

        val camTimeXml = """
            <GetSystemDateAndTimeResponse><SystemDateAndTime><UTCDateTime>
              <Time><Hour>12</Hour><Minute>0</Minute><Second>0</Second></Time>
              <Date><Year>2027</Year><Month>6</Month><Day>15</Day></Date>
            </UTCDateTime></SystemDateAndTime></GetSystemDateAndTimeResponse>
        """.trimIndent()
        val localFakeNow = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.parse("2027-06-15T11:55:00Z")!!.time
        val offsetMs = OnvifCameraClient.parseSystemDateAndTimeOffsetMs(camTimeXml, localFakeNow)!!
        assertEquals(300_000L, offsetMs)

        // End-to-end ONVIF local server verifying GetSystemDateAndTime -> GetDeviceInformation on custom serviceUrl
        val seenActions = CopyOnWriteArrayList<String>()
        val srv = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)
        val camUtcPlus1h = Date(System.currentTimeMillis() + 3_600_000L)
        val sdf = SimpleDateFormat("yyyy:MM:dd:HH:mm:ss", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        val p = sdf.format(camUtcPlus1h).split(":")
        val camThread = Thread {
            while (running.get()) {
                val client = try { srv.accept() } catch (_: Exception) { break }
                runCatching {
                    client.use { sock ->
                        sock.soTimeout = 3000
                        val req = readHttpReq(BufferedInputStream(sock.inputStream)) ?: return@use
                        if (req.method == "POST" && req.path == "/custom/onvif_svc") {
                            val action = req.headers["soapaction"].orEmpty()
                            seenActions += action
                            val xmlBody = if (req.body.contains("GetSystemDateAndTime")) {
                                """<s:Envelope><s:Body><tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:UTCDateTime><tt:Time><tt:Hour>${p[3].toInt()}</tt:Hour><tt:Minute>${p[4].toInt()}</tt:Minute><tt:Second>${p[5].toInt()}</tt:Second></tt:Time><tt:Date><tt:Year>${p[0].toInt()}</tt:Year><tt:Month>${p[1].toInt()}</tt:Month><tt:Day>${p[2].toInt()}</tt:Day></tt:Date></tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse></s:Body></s:Envelope>"""
                            } else {
                                val createdStr = OnvifCameraClient.extractXmlTag(req.body, "Created")
                                val createdEpoch = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                                    timeZone = TimeZone.getTimeZone("UTC")
                                }.parse(createdStr)?.time ?: 0L
                                // Created MUST reflect +1h offset (within +/-5s)!
                                check(abs(createdEpoch - camUtcPlus1h.time) < 5_000L) {
                                    "WS-Security Created '$createdStr' did not apply camera clock skew"
                                }
                                """<s:Envelope><s:Body><tds:GetDeviceInformationResponse><tds:Manufacturer>Hikvision</tds:Manufacturer><tds:Model>DS-2CD2143</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>"""
                            }
                            val b = xmlBody.toByteArray(Charsets.UTF_8)
                            val hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: ${b.size}\r\nConnection: close\r\n\r\n"
                            sock.outputStream.write(hdr.toByteArray(Charsets.ISO_8859_1))
                            sock.outputStream.write(b)
                            sock.outputStream.flush()
                        } else {
                            val resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            sock.outputStream.write(resp.toByteArray(Charsets.ISO_8859_1))
                            sock.outputStream.flush()
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val res = OnvifCameraClient.probeCamera(
                ip = "127.0.0.1",
                port = 80,
                username = "admin",
                password = "CamPass123!",
                serviceUrl = "http://127.0.0.1:${srv.localPort}/custom/onvif_svc"
            )
            assertEquals("Hikvision", res.manufacturer)
            assertEquals("DS-2CD2143", res.model)
            assertTrue("GetSystemDateAndTime must run before GetDeviceInformation", seenActions.size >= 2)
        } finally {
            running.set(false)
            runCatching { srv.close() }
            camThread.join(500)
        }

        // RTSP DESCRIBE 200 OK must check SDP v=0 / m=video!
        val falseOkFindings = mutableListOf<String>()
        val noSdp = OnvifCameraClient.evaluateRtspDescribeResponse(
            "rtsp://192.168.1.20:554/stream1",
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\n\r\n",
            falseOkFindings
        )
        assertTrue("200 OK without SDP v=0/m=video must NOT fire unauthenticated stream danger", falseOkFindings.isEmpty())
        assertFalse(noSdp.startsWith("MỞ KHÔNG XÁC THỰC"))

        val realSdpFindings = mutableListOf<String>()
        val withSdp = OnvifCameraClient.evaluateRtspDescribeResponse(
            "rtsp://192.168.1.20:554/stream1",
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\n\r\nv=0\r\nm=video 0 RTP/AVP 96\r\n",
            realSdpFindings
        )
        assertEquals(1, realSdpFindings.size)
        assertTrue(withSdp.startsWith("MỞ KHÔNG XÁC THỰC"))

        // 2. SNMP dual-stack neighbor table (1.3.6.1.2.1.4.35.1.4) + IPv6 filter
        assertEquals("1.3.6.1.2.1.4.35.1.4", SnmpClient.MibPreset.NEIGHBOR_DUAL_STACK.rootOid)
        val dualStackBinds = listOf(
            // IPv4 row: <ifIndex=3>.1.4.192.168.1.55
            SnmpVarBind("1.3.6.1.2.1.4.35.1.4.3.1.4.192.168.1.55", "dual", "HexString", "AA:BB:CC:11:22:33"),
            // IPv6 row: <ifIndex=3>.2.16.<16 octets ending in 10.0.0.5> -> MUST NOT mimic IPv4!
            SnmpVarBind("1.3.6.1.2.1.4.35.1.4.3.2.16.254.128.0.0.0.0.0.0.1.2.3.4.10.0.0.5", "dual", "HexString", "AA:BB:CC:44:55:66")
        )
        val parsedDual = ActiveServiceExploitAuditor.parseSnmpArpVarBinds(dualStackBinds)
        assertEquals(mapOf("192.168.1.55" to "AA:BB:CC:11:22:33"), parsedDual)

        // Verify SnmpClient BER response decoder formats 6-byte MACs under 1.3.6.1.2.1.4.35.1.4. as HexString (even when bytes are printable ASCII!)
        val dualOidBody = ByteArrayOutputStream().apply {
            val sub = intArrayOf(43, 6, 1, 2, 1, 4, 35, 1, 4, 3, 1, 4, 192, 168, 1, 55)
            for (v in sub) {
                if (v < 128) write(v) else {
                    write(0x80 or ((v ushr 7) and 0x7F))
                    write(v and 0x7F)
                }
            }
        }.toByteArray()
        val vbMac = byteArrayOf(0x30) + byteArrayOf((2 + dualOidBody.size + 8).toByte()) +
            byteArrayOf(0x06, dualOidBody.size.toByte()) + dualOidBody +
            byteArrayOf(0x04, 0x06, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46)
        val vbList = byteArrayOf(0x30, vbMac.size.toByte()) + vbMac
        val pduBody = byteArrayOf(0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00) + vbList
        val pdu = byteArrayOf(0xA2.toByte(), pduBody.size.toByte()) + pduBody
        val msgBody = byteArrayOf(0x02, 0x01, 0x01, 0x04, 0x06) + "public".toByteArray() + pdu
        val fullPkt = byteArrayOf(0x30, msgBody.size.toByte()) + msgBody
        val decodedDual = SnmpClient.decodeSnmpResponse(fullPkt)
        assertEquals(1, decodedDual.size)
        assertEquals("HexString", decodedDual[0].type)
        assertEquals("41:42:43:44:45:46", decodedDual[0].value)

        // 3. OpenWrt 21.02–24.10 named wireless sections
        val uciShow = """
            wireless.radio0=wifi-device
            wireless.default_radio0=wifi-iface
            wireless.default_radio0.mode='ap'
            wireless.default_radio0.ssid='OpenWrt_Home'
            wireless.default_radio1=wifi-iface
            wireless.default_radio1.mode='ap'
            wireless.default_radio1.ssid='OpenWrt_Home_5G'
            wireless.uplink_sta=wifi-iface
            wireless.uplink_sta.mode='sta'
            wireless.uplink_sta.ssid='Upstream'
        """.trimIndent()
        val owCmd = RouterOpsController.buildOpenWrtWifiPasswordCommand("NewStrongPass2026!", uciShowWirelessOutput = uciShow)
        assertTrue(owCmd.contains("uci set wireless.default_radio0.key='NewStrongPass2026!'"))
        assertTrue(owCmd.contains("uci set wireless.default_radio1.key='NewStrongPass2026!'"))
        assertFalse("Station uplink radio MUST NOT be modified", owCmd.contains("uplink_sta"))

        val owFallback = RouterOpsController.buildOpenWrtWifiPasswordCommand("NewStrongPass2026!", uciShowWirelessOutput = "")
        assertTrue(owFallback.contains("wireless.default_radio0"))
        assertTrue(owFallback.contains("wireless.default_radio1"))
        assertTrue(owFallback.contains("wireless.@wifi-iface[0]"))
        assertTrue(owFallback.contains("wireless.@wifi-iface[1]"))

        // 4. WebViewAiBridge expanded high-risk detection + safe preservation
        val newlyCaught = listOf(
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#key1", value = "NewPass123", description = "Set Wi-Fi key"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#wps_pin", value = "12345670", description = "WPS PIN"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#wscpin", value = "12345670", description = "WSC PIN"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#wifi_key", value = "Secret123", description = "Set key"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#f1", value = "Secret123", description = "Set passphrase"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#f2", value = "Secret123", description = "API secret"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#f3", value = "tok123", description = "Auth token"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#admin_pw", value = "Admin123!", description = "Admin PW"),
            WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#f4", value = "Admin123!", description = "Field type=\"password\" login")
        )
        newlyCaught.forEach { act ->
            assertTrue("Expected high-risk for ${act.selectorOrTarget} / ${act.description}", WebViewAiBridge.isHighRiskWebAction(act))
        }
        assertFalse(WebViewAiBridge.isHighRiskWebAction(WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#wps_enable", value = "false", description = "Tắt WPS")))
        assertFalse(WebViewAiBridge.isHighRiskWebAction(WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#want_notifications", value = "true", description = "User preference")))
        assertFalse(WebViewAiBridge.isHighRiskWebAction(WebDomAction(type = WebDomActionType.SELECT, selectorOrTarget = "#theme", value = "dark", description = "I want dark theme")))

        // Improved DOM_SNAPSHOT_JS keeps secretRe intact + includes visible form/main prioritization and fallback selectors
        assertTrue(WebViewAiBridge.DOM_SNAPSHOT_JS.contains("data-testid"))
        assertTrue(WebViewAiBridge.DOM_SNAPSHOT_JS.contains("nth-of-type"))
        assertTrue(WebViewAiBridge.DOM_SNAPSHOT_JS.contains("form,main"))
    }
}
