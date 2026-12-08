package com.lanwan.sentinel

import com.lanwan.sentinel.data.CredentialVault
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.VaultKeyProvider
import com.lanwan.sentinel.data.VaultLoadResult
import com.lanwan.sentinel.engine.mgmt.ConfigDiffEngine
import com.lanwan.sentinel.engine.mgmt.EnterpriseConnectors
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.mgmt.MikroTikApiClient
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.OnvifCameraClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.engine.mgmt.SshClientManager
import com.lanwan.sentinel.engine.mgmt.TelemetryParsers
import com.lanwan.sentinel.engine.mgmt.WakeOnLanSender
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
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
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/**
 * NetSentinel OS v2.6.1 Superpowers Hardening — Task 3 TDD Suite.
 *
 * Covers:
 * 1. RouterAutomationEngine (D2 RouterOS [...] injection, B3 ReDoS, Important #6)
 * 2. MikroTikRestClient & MikroTikApiClient (D3 length/EOF/!done/!trap, Important #3/#4/#5)
 * 3. SshClientManager (D5 TOFU host key pinning, timeout, non-zero exit)
 * 4. SnmpClient (Important #1/#2 nanoTime, port/community check, compareOid, BER OID VLQ, Counter64)
 * 5. WebViewAiBridge (D1 strict LAN/origin, B3 ReDoS, Important #10)
 * 6. OnvifCameraClient, EnterpriseConnectors, ConfigDiffEngine, TelemetryParsers, WakeOnLanSender
 * 7. CredentialVault & SentinelRepository (D4, D6, D7, Important #7, #8, Task 2 activeProfileId handoff)
 * 8. OtaUpdater & VpsSyncClient (Important #12, #13)
 */
class SuperpowersTask3ProtocolsRepoTest {

    companion object {
        private fun createTestSslContext(alias: String): SSLContext {
            val keystoreFile = File.createTempFile("netsentinel-task3-tls-$alias-", ".p12").apply {
                delete()
                deleteOnExit()
            }
            val isWindows = System.getProperty("os.name").orEmpty().lowercase().contains("win")
            val keytoolBin = File(
                System.getProperty("java.home"),
                "bin/keytool" + if (isWindows) ".exe" else ""
            ).absolutePath
            val password = "changeit"
            val proc = ProcessBuilder(
                keytoolBin,
                "-genkeypair",
                "-alias", alias,
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", keystoreFile.absolutePath,
                "-storepass", password,
                "-keypass", password,
                "-dname", "CN=127.0.0.1",
                "-ext", "SAN=ip:127.0.0.1,dns:localhost",
                "-validity", "1"
            ).redirectErrorStream(true).start()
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
            return SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, tmf.trustManagers, null)
            }
        }

        private val testSslContext: SSLContext by lazy { createTestSslContext("localhost") }
        private val secondTestSslContext: SSLContext by lazy { createTestSslContext("localhost-alt") }
    }

    private data class LocalHttpRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val body: String
    )

    private data class LocalHttpResponse(
        val status: Int,
        val body: String,
        val headers: Map<String, String> = emptyMap()
    )

    private fun readHttpRequest(inp: BufferedInputStream): LocalHttpRequest? {
        val headerBuf = ByteArrayOutputStream()
        var state = 0
        while (true) {
            val b = inp.read()
            if (b == -1) return null
            headerBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 0
            }
            if (state == 4) break
        }
        val rawHeaders = headerBuf.toString("ISO-8859-1")
        val lines = rawHeaders.split("\r\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null
        val reqParts = lines[0].split(" ")
        val method = reqParts.getOrNull(0).orEmpty()
        val path = reqParts.getOrNull(1).orEmpty().substringBefore('?')
        val headers = mutableMapOf<String, String>()
        for (i in 1 until lines.size) {
            val idx = lines[i].indexOf(':')
            if (idx > 0) {
                headers[lines[i].substring(0, idx).trim().lowercase()] = lines[i].substring(idx + 1).trim()
            }
        }
        val contentLen = headers["content-length"]?.toIntOrNull() ?: 0
        val bodyBytes = if (contentLen > 0) {
            val arr = ByteArray(contentLen)
            var off = 0
            while (off < contentLen) {
                val r = inp.read(arr, off, contentLen - off)
                if (r <= 0) break
                off += r
            }
            arr.copyOf(off)
        } else ByteArray(0)
        return LocalHttpRequest(method, path, headers, String(bodyBytes, Charsets.UTF_8))
    }

    private suspend fun withLocalHttpsServer(
        handler: (LocalHttpRequest) -> LocalHttpResponse,
        block: suspend (baseUrl: String) -> Unit
    ) {
        val serverSocket = testSslContext.serverSocketFactory.createServerSocket(
            0,
            16,
            InetAddress.getByName("127.0.0.1")
        ) as SSLServerSocket
        val executor = Executors.newCachedThreadPool()
        val running = AtomicBoolean(true)
        val acceptThread = Thread {
            while (running.get()) {
                val client = try {
                    serverSocket.accept()
                } catch (_: Exception) {
                    break
                }
                executor.execute {
                    client.use { sock ->
                        try {
                            sock.soTimeout = 10_000
                            val req = readHttpRequest(BufferedInputStream(sock.inputStream)) ?: return@execute
                            val resp = try {
                                handler(req)
                            } catch (e: Exception) {
                                LocalHttpResponse(500, """{"error":"${e.message}"}""")
                            }
                            val bodyBytes = resp.body.toByteArray(Charsets.UTF_8)
                            val sb = StringBuilder()
                            val hasCustomCl = resp.headers.keys.any { it.equals("Content-Length", ignoreCase = true) }
                            sb.append("HTTP/1.1 ").append(resp.status).append(" OK\r\n")
                            sb.append("Content-Type: application/json; charset=utf-8\r\n")
                            if (!hasCustomCl) {
                                sb.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
                            }
                            sb.append("Connection: close\r\n")
                            resp.headers.forEach { (k, v) -> sb.append(k).append(": ").append(v).append("\r\n") }
                            sb.append("\r\n")
                            val out = sock.outputStream
                            out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
                            out.write(bodyBytes)
                            out.flush()
                        } catch (_: Exception) {
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        val prevFactory = HttpsURLConnection.getDefaultSSLSocketFactory()
        val prevVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        HttpsURLConnection.setDefaultSSLSocketFactory(testSslContext.socketFactory)
        HttpsURLConnection.setDefaultHostnameVerifier(HostnameVerifier { host, _ ->
            host == "127.0.0.1" || host == "localhost"
        })
        try {
            block("https://127.0.0.1:${serverSocket.localPort}")
        } finally {
            running.set(false)
            HttpsURLConnection.setDefaultSSLSocketFactory(prevFactory)
            HttpsURLConnection.setDefaultHostnameVerifier(prevVerifier)
            runCatching { serverSocket.close() }
            executor.shutdownNow()
            acceptThread.join(500)
        }
    }

    // ==================== 1. ROUTER AUTOMATION ENGINE (D2, B3, Important #6) ====================

    @Test
    fun test_01_d2_routeros_command_substitution_blocked_in_cli_and_readonly() {
        val maliciousReadOnly = listOf(
            "/ip arp print where comment=[/system reset-configuration]",
            "/ip arp print where [:execute \"/user add name=evil group=full\"]",
            "/ip firewall filter print where comment=[/tool fetch url=http://evil]",
            "/ip dns print detail :put ok",
            "/ip arp print where { /user print }",
            "/ip arp print where address=\$var"
        )
        maliciousReadOnly.forEach { cmd ->
            assertFalse("D2: Read-only allowlist MUST reject RouterOS substitution: $cmd", RouterAutomationEngine.isSafeReadOnlyDiagnosticCommand(cmd))
            assertFalse("D2: SSH allowlist MUST reject RouterOS substitution: $cmd", RouterAutomationEngine.isAllowlistedSshAdminCommand(cmd))
        }

        val maliciousMikroTikCli = listOf(
            "/ip dns set servers=[/system reboot]",
            "/ip firewall address-list add list=x address=[/user add name=pwn group=full]",
            "/ip firewall filter remove [/user add name=evil group=full]",
            "/ip firewall filter remove [find comment=[/system reboot]]",
            "/ip firewall filter remove [find address=/tool/fetch]",
            "/ip firewall filter remove [find]",
            "/ip firewall filter remove [find chain=input]",
            "/ip dns set servers=1.1.1.1 :execute \"/user print\"",
            "/ip dns set servers=1.1.1.1 {/user add name=x}",
            "/ip dns set servers=\$evil"
        )
        maliciousMikroTikCli.forEach { cmd ->
            assertFalse("D2: MikroTik CLI allowlist MUST reject: $cmd", RouterAutomationEngine.isAllowlistedSshAdminCommand(cmd))
        }

        // Strict non-nested [find ...] for remove with NetSentinel or specific target MUST still be allowed
        val validScopedRemove = listOf(
            "/ip firewall address-list remove [find address=192.168.1.99]",
            "/ip firewall filter remove [find comment~\"NetSentinel-AI\"]",
            "/ip firewall filter remove [find src-address=192.168.1.64]"
        )
        validScopedRemove.forEach { cmd ->
            assertTrue("D2: Scoped non-nested remove must remain allowed: $cmd", RouterAutomationEngine.isAllowlistedSshAdminCommand(cmd))
        }
    }

    @Test(timeout = 5_000)
    fun test_02_b3_extract_router_actions_linear_time_no_redos() {
        val redosInput = "[ROUTER_CMD:SSH_CLI|EXEC|" + "[[a]".repeat(28)
        val t0 = System.nanoTime()
        val parsed = RouterAutomationEngine.extractRouterActions(redosInput)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
        assertTrue("B3: extractRouterActions must complete in < 50ms on ReDoS vector, took ${elapsedMs}ms", elapsedMs < 50L)
        assertTrue(parsed.isEmpty())
    }

    @Test
    fun test_03_important6_wifi_security_rest_blocked_and_broad_subnet_not_safe() {
        val wifiSecPaths = listOf(
            "/rest/interface/wifi/security",
            "/rest/interface/wifi/security/*1",
            "/rest/interface/wireless/security-profiles",
            "/rest/interface/wireless/security-profiles/default"
        )
        wifiSecPaths.forEach { path ->
            assertFalse("Important #6: Wi-Fi security path MUST be excluded from REST write allowlist: $path", RouterAutomationEngine.isAllowlistedMikroTikRestWrite(path))
            assertEquals(
                CommandRiskLevel.BLOCKED,
                RouterAutomationEngine.classifySafety(RouterCommandTarget.MIKROTIK_REST, "PATCH", "$path::{\"passphrase\":\"pwned\"}").first
            )
        }

        // 0.0.0.0/0 and overly broad subnets (< /16) MUST NEVER be SAFE
        assertEquals(
            CommandRiskLevel.BLOCKED,
            RouterAutomationEngine.classifySafety(RouterCommandTarget.MIKROTIK_BLOCK_IP, "ADD", "0.0.0.0/0").first
        )
        assertEquals(
            CommandRiskLevel.BLOCKED,
            RouterAutomationEngine.classifySafety(RouterCommandTarget.MIKROTIK_ISOLATE_WAN, "ADD", "0.0.0.0/0").first
        )
        assertNotEquals(
            "10.0.0.0/8 must NOT be SAFE",
            CommandRiskLevel.SAFE,
            RouterAutomationEngine.classifySafety(RouterCommandTarget.MIKROTIK_BLOCK_IP, "ADD", "10.0.0.0/8").first
        )
        assertNotEquals(
            "192.168.0.0/15 must NOT be SAFE",
            CommandRiskLevel.SAFE,
            RouterAutomationEngine.classifySafety(RouterCommandTarget.MIKROTIK_ISOLATE_WAN, "ADD", "192.168.0.0/15").first
        )
        // Single host or /24 remains SAFE
        assertEquals(
            CommandRiskLevel.SAFE,
            RouterAutomationEngine.classifySafety(RouterCommandTarget.MIKROTIK_BLOCK_IP, "ADD", "192.168.1.99").first
        )
        assertEquals(
            CommandRiskLevel.SAFE,
            RouterAutomationEngine.classifySafety(RouterCommandTarget.MIKROTIK_BLOCK_IP, "ADD", "185.220.101.0/24").first
        )
    }

    // ==================== 2. MIKROTIK API & REST CLIENT (D3, Important #4, #5) ====================

    @Test
    fun test_04_d3_mikrotik_api_length_high_bit_invalid_prefix_and_eof_before_done() = runTest {
        // 1. 0xF0 0x80 0x00 0x00 0x00 must NOT wrap negative in 32-bit Int; must throw IOException!
        val highBit5Byte = byteArrayOf(0xF0.toByte(), 0x80.toByte(), 0x00, 0x00, 0x00)
        assertThrows(IOException::class.java) {
            MikroTikApiClient.decodeLength(ByteArrayInputStream(highBit5Byte))
        }

        // 2. Any b0 > 0xF0 (0xF1..0xFF) must throw IOException
        for (badPrefix in listOf(0xF1, 0xF8, 0xFF)) {
            assertThrows(IOException::class.java) {
                MikroTikApiClient.decodeLength(ByteArrayInputStream(byteArrayOf(badPrefix.toByte(), 0, 0, 0, 1)))
            }
        }

        // 3. Length > MAX_API_WORD_BYTES (1MB) must throw IOException directly in decodeLength
        val over1Mb = byteArrayOf(0xF0.toByte(), 0x00, 0x1E, 0x84.toByte(), 0x80.toByte())
        assertThrows(IOException::class.java) {
            MikroTikApiClient.decodeLength(ByteArrayInputStream(over1Mb))
        }

        // 4. EOF before sentence terminator in readSentence must throw EOFException
        assertThrows(EOFException::class.java) {
            MikroTikApiClient.readSentence(ByteArrayInputStream(ByteArray(0)))
        }
        val truncatedAfterWord = ByteArrayOutputStream().apply {
            val w = "!re".toByteArray()
            write(w.size)
            write(w)
            // Missing terminating 0x00 -> EOF!
        }.toByteArray()
        assertThrows(EOFException::class.java) {
            MikroTikApiClient.readSentence(ByteArrayInputStream(truncatedAfterWord))
        }

        // 5. Socket hitting EOF after !re without !done MUST fail (EOFException), NOT return Result.success!
        val srv = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            runCatching {
                srv.accept().use { sock ->
                    val inp = sock.getInputStream()
                    val out = sock.getOutputStream()
                    // Read /login sentence
                    MikroTikApiClient.readSentence(inp)
                    MikroTikApiClient.writeSentence(out, listOf("!done"))
                    // Read command sentence
                    MikroTikApiClient.readSentence(inp)
                    // Send !re then abruptly close socket WITHOUT !done!
                    MikroTikApiClient.writeSentence(out, listOf("!re", "=name=router1"))
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            val res = MikroTikApiClient.executeRawApiCommand(
                host = "127.0.0.1",
                port = srv.localPort,
                username = "admin",
                password = "pw",
                useTls = false,
                words = listOf("/system/identity/print")
            )
            assertTrue("D3: EOF before !done MUST return Result.failure", res.isFailure)
            assertTrue("D3: Failure cause should be EOFException, got ${res.exceptionOrNull()}", res.exceptionOrNull() is EOFException)
        } finally {
            runCatching { srv.close() }
            t.join(500)
        }

        // 6. addNatPortForward rejects invalid protocol (not tcp/udp)
        val badNat = MikroTikApiClient.addNatPortForward(
            host = "127.0.0.1",
            port = 8728,
            username = "admin",
            password = "pw",
            protocol = "icmp",
            wanPort = "8080",
            lanIp = "192.168.1.10",
            lanPort = "80",
            comment = "test"
        )
        assertTrue("Invalid NAT protocol must be rejected", badNat.isFailure)
    }

    @Test
    fun test_05_important4_5_mikrotik_rest_dns_no_open_resolver_factory_reset_and_wifi_path() = runTest {
        val captured = CopyOnWriteArrayList<LocalHttpRequest>()
        withLocalHttpsServer(
            handler = { req ->
                captured += req
                LocalHttpResponse(200, "{}")
            }
        ) { baseUrl ->
            // 1. configureSecureDns must NOT hardcode allow-remote-requests=yes
            val dnsRes = MikroTikRestClient.configureSecureDns(
                baseUrl = baseUrl,
                username = "admin",
                password = "pw",
                serversCsv = "1.1.1.1,8.8.8.8",
                allowSelfSignedLan = true
            )
            assertTrue("configureSecureDns should succeed: $dnsRes", dnsRes.isSuccess)
            val dnsReq = captured.last()
            assertFalse(
                "Important #4: configureSecureDns must NOT hardcode allow-remote-requests=yes! body=${dnsReq.body}",
                dnsReq.body.contains("allow-remote-requests")
            )

            // 2. ROUTER_FACTORY_RESET must send no-defaults=no (not yes!)
            val resetRes = MikroTikRestClient.executeConfirmedHighRiskAction(
                baseUrl = baseUrl,
                username = "admin",
                password = "pw",
                actionType = AiAppCommandTarget.ROUTER_FACTORY_RESET,
                allowSelfSignedLan = true
            )
            assertTrue("factory reset should succeed: $resetRes", resetRes.isSuccess)
            val resetReq = captured.last()
            val resetObj = Json.parseToJsonElement(resetReq.body).jsonObject
            assertEquals("Important #5: ROUTER_FACTORY_RESET must send no-defaults=no", "no", resetObj["no-defaults"]?.jsonPrimitive?.content)

            // 3. configureWifiBasic must reject '/' and '..' traversal in ifaceName
            for (badIface in listOf("../system/reboot", "wlan1/../../user", "security/default", "a/b")) {
                val wifiRes = MikroTikRestClient.configureWifiBasic(
                    baseUrl = baseUrl,
                    username = "admin",
                    password = "pw",
                    ifaceName = badIface,
                    ssid = "TestNet",
                    channelFreq = "",
                    allowSelfSignedLan = true
                )
                assertTrue("Important #5: Traversal ifaceName '$badIface' must fail", wifiRes.isFailure)
            }
        }
    }

    // ==================== 4. SNMP CLIENT (Important #1, #2) ====================

    @Test
    fun test_06_snmp_oid_vlq_encoding_decoding_validation_and_unsigned_counter64() {
        // 1. Invalid / negative / non-numeric / illegal-root OIDs must be rejected
        for (badOid in listOf("1.3.abc.1", "1.3.-1.0", "3.1.2", "0.40.1", "1.45.1", "1", "")) {
            assertThrows("Invalid OID '$badOid' must throw", IllegalArgumentException::class.java) {
                SnmpClient.encodeOid(badOid)
            }
        }

        // 2. Root arc 2 with second >= 48 (2*40 + 999 = 1079 >= 128) must VLQ-encode and roundtrip cleanly
        val oid2999 = "2.999.1.42"
        val enc2999 = SnmpClient.encodeOid(oid2999)
        assertEquals("VLQ root arc 2.999 must roundtrip", oid2999, SnmpClient.decodeOid(enc2999))

        // 3. First byte 120 (0x78) MUST decode as 2.40, NEVER illegal 3.0!
        assertEquals("2.40", SnmpClient.decodeOid(byteArrayOf(0x78)))

        // 4. Truncated & overflowing (>9 continuation bytes) VLQ in decodeOid must be rejected
        assertThrows(IllegalArgumentException::class.java) {
            SnmpClient.decodeOid(byteArrayOf(0x2B, 0x81.toByte())) // truncated VLQ
        }
        assertThrows(IllegalArgumentException::class.java) {
            SnmpClient.decodeOid(byteArrayOf(0x2B) + ByteArray(10) { 0x81.toByte() } + byteArrayOf(0x01))
        }

        // 5. Counter64 (0x46) with MSB set (0xFF x 8) MUST format unsigned "18446744073709551615", NOT "-1"!
        val oidBytes = SnmpClient.encodeOid("1.3.6.1.2.1.31.1.1.1.6.1")
        val maxU64 = ByteArray(8) { 0xFF.toByte() }
        fun tlv(tag: Int, v: ByteArray): ByteArray = ByteArrayOutputStream().apply {
            write(tag); write(v.size); write(v)
        }.toByteArray()
        val vb = tlv(0x30, tlv(0x06, oidBytes) + tlv(0x46, maxU64))
        val pduBody = tlv(0x02, byteArrayOf(0x01)) + tlv(0x02, byteArrayOf(0x00)) + tlv(0x02, byteArrayOf(0x00)) + tlv(0x30, vb)
        val msg = tlv(0x30, tlv(0x02, byteArrayOf(0x01)) + tlv(0x04, "public".toByteArray()) + tlv(SnmpClient.PDU_GET_RESPONSE, pduBody))
        val decoded = SnmpClient.decodeSnmpResponse(msg)
        assertEquals(1, decoded.size)
        assertEquals("Counter64", decoded[0].type)
        assertEquals("18446744073709551615", decoded[0].value)
    }

    @Test(timeout = 5_000)
    fun test_07_snmp_get_verifies_community_and_exits_cleanly_under_stray_udp() = runTest {
        // Fake SNMP responder returning WRONG community string continuously -> snmpGet MUST reject & time out cleanly!
        val agentSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val stop = AtomicBoolean(false)
        val t = Thread {
            val buf = ByteArray(1024)
            while (!stop.get()) {
                try {
                    agentSock.soTimeout = 200
                    val dp = DatagramPacket(buf, buf.size)
                    agentSock.receive(dp)
                    // Build a valid response with same reqId? Send wrong community "wrongcomm" repeatedly!
                    val oidBytes = SnmpClient.encodeOid("1.3.6.1.2.1.1.1.0")
                    fun tlv(tag: Int, v: ByteArray): ByteArray = ByteArrayOutputStream().apply {
                        write(tag); write(v.size); write(v)
                    }.toByteArray()
                    // Echo request's reqId from packet by just building with wrong community + sending spam
                    val pduBody = tlv(0x02, byteArrayOf(0x03, 0xE8.toByte())) + tlv(0x02, byteArrayOf(0x00)) + tlv(0x02, byteArrayOf(0x00)) +
                        tlv(0x30, tlv(0x30, tlv(0x06, oidBytes) + tlv(0x04, "spoof".toByteArray())))
                    val spoof = tlv(0x30, tlv(0x02, byteArrayOf(0x01)) + tlv(0x04, "wrongcomm".toByteArray()) + tlv(SnmpClient.PDU_GET_RESPONSE, pduBody))
                    repeat(5) {
                        agentSock.send(DatagramPacket(spoof, spoof.size, dp.address, dp.port))
                    }
                } catch (_: Exception) {
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            val res = SnmpClient.snmpGet(
                host = "127.0.0.1",
                port = agentSock.localPort,
                community = "secretcomm",
                oid = "1.3.6.1.2.1.1.1.0",
                timeoutMs = 350
            )
            assertTrue("SNMP response with mismatched community MUST fail/timeout", res.isFailure)
        } finally {
            stop.set(true)
            runCatching { agentSock.close() }
            t.join(500)
        }
    }

    // ==================== 5. WEBVIEW AI BRIDGE (D1, B3, Important #10) ====================

    @Test(timeout = 5_000)
    fun test_08_d1_b3_important10_webview_ai_bridge_hardening() {
        val currentHttps = "https://router.corp.local/admin/dns.html"

        // D1: Loopback (127.0.0.1, localhost, ::1), octal/signed IP, scheme downgrade, port pivot MUST ALL BE REJECTED!
        val blockedUrls = listOf(
            "http://127.0.0.1/login",
            "http://localhost:8080/cfg",
            "http://[::1]/admin",
            "http://0177.0.0.1/admin",
            "http://192.168.01.1/admin",
            "http://router.corp.local/admin/dns.html", // HTTPS -> HTTP downgrade
            "https://router.corp.local:8443/admin/dns.html" // port pivot
        )
        blockedUrls.forEach { bad ->
            assertFalse("D1: Must reject URL '$bad'", WebViewAiBridge.isAllowlistedBrowserUrl(bad, currentHttps))
        }
        // Valid RFC1918 & exact origin match remain allowed
        assertTrue(WebViewAiBridge.isAllowlistedBrowserUrl("http://192.168.1.1/wlan.htm", currentHttps))
        assertTrue(WebViewAiBridge.isAllowlistedBrowserUrl("https://router.corp.local/admin/wifi.html", currentHttps))

        // B3: ReDoS linear time in extractWebActions
        val redosWeb = "[WEB_ACTION:CLICK|" + "[[a]".repeat(28)
        val t0 = System.nanoTime()
        val extracted = WebViewAiBridge.extractWebActions(redosWeb)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
        assertTrue("B3: extractWebActions must complete in < 50ms, took ${elapsedMs}ms", elapsedMs < 50L)
        assertTrue(extracted.isEmpty())

        // Important #10: DOM_SNAPSHOT_JS uses CSS.escape and redacts text-type secret inputs
        assertTrue("DOM_SNAPSHOT_JS must use CSS.escape", WebViewAiBridge.DOM_SNAPSHOT_JS.contains("CSS.escape"))
        assertTrue(
            "DOM_SNAPSHOT_JS must redact passphrase/psk/secret text fields",
            WebViewAiBridge.DOM_SNAPSHOT_JS.contains("passphrase", ignoreCase = true) ||
                WebViewAiBridge.DOM_SNAPSHOT_JS.contains("psk", ignoreCase = true)
        )

        // Important #10: buildActionExecutionJs enforces isAllowlistedWebAction for ALL action types (not just NAVIGATE)
        val evilFill = WebDomAction(type = WebDomActionType.FILL, selectorOrTarget = "#x", value = "javascript:alert(1)", description = "XSS")
        assertTrue("buildActionExecutionJs must block unsafe FILL", WebViewAiBridge.buildActionExecutionJs(evilFill).contains("BLOCKED:"))

        // Important #10: CLICK findEl must NOT use substring indexOf fallback (prevents "set" clicking "Factory Reset")
        val clickJs = WebViewAiBridge.buildActionExecutionJs(
            WebDomAction(type = WebDomActionType.CLICK, selectorOrTarget = "set", description = "Click set")
        )
        assertFalse("findEl must not contain substring t.indexOf(lower) fallback", clickJs.contains("t.indexOf(lower)"))

        // Important #10: Security-sensitive SELECT/TOGGLE flagged high-risk
        val highRiskControls = listOf(
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#firewall_enable", value = "false", description = "Tắt tường lửa"),
            WebDomAction(type = WebDomActionType.SELECT, selectorOrTarget = "#wifi_security", value = "OPEN", description = "Chọn chế độ bảo mật"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#dmz_host", value = "true", description = "Bật DMZ"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#upnp_enable", value = "true", description = "Bật UPnP"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#remote_wan", value = "true", description = "Bật truy cập WAN"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#telnet_srv", value = "true", description = "Bật Telnet"),
            WebDomAction(type = WebDomActionType.SELECT, selectorOrTarget = "#dns_mode", value = "manual", description = "Đổi DNS")
        )
        highRiskControls.forEach { act ->
            assertTrue("Expected high-risk ${act.type} for ${act.selectorOrTarget}", WebViewAiBridge.isHighRiskWebAction(act))
        }

        // Important #10: buildCredentialAutofillJs gates username autofill on presence of a password input
        val autofillJs = WebViewAiBridge.buildCredentialAutofillJs("admin", "secret")
        assertTrue("Credential autofill must gate username fill on pws.length > 0", autofillJs.contains("pws.length === 0") || autofillJs.contains("pws.length > 0"))
        // Ensure username loop is inside password-exists guard (not unconditional after password loop)
        assertTrue(
            "Credential autofill must return/skip document when no password input exists",
            autofillJs.contains("if (!pws || pws.length === 0) return") || autofillJs.contains("if (pws.length === 0) return")
        )

        // Important #10: jsStringLiteral escapes all control chars < 0x20
        val lit = WebViewAiBridge.jsStringLiteral("a\u0000\u0007\u001Fb")
        assertTrue("Null byte must be escaped as \\u0000: $lit", lit.contains("\\u0000"))
        assertTrue("BEL 0x07 must be escaped as \\u0007: $lit", lit.contains("\\u0007"))
        assertTrue("0x1F must be escaped as \\u001f: $lit", lit.contains("\\u001f"))
    }

    // ==================== 6. ONVIF, ENTERPRISE, CONFIG DIFF, TELEMETRY, WOL ====================

    @Test
    fun test_09_onvif_enterprise_configdiff_telemetry_wol_hardening() = runTest {
        // ONVIF: reject invalid/injected IP before any network call
        val badOnvif = OnvifCameraClient.probeCamera("192.168.1.1@evil.com", 80, "admin", "secret")
        assertNotNull("Injected ONVIF IP must fail with error", badOnvif.error)
        assertTrue(badOnvif.rtspCandidates.isEmpty())

        // ONVIF: extractXmlTag must match exact tag name (Model != HardwareModel) & unescape XML entities
        val xml = "<tds:HardwareModel>HW-999</tds:HardwareModel><tds:Model>Cam&amp;Pro &lt;v2&gt;</tds:Model>"
        assertEquals("Cam&Pro <v2>", OnvifCameraClient.extractXmlTag(xml, "Model"))

        // EnterpriseConnectors: parseOpenWrtDhcpLeases must validate IPv4 and MAC strictly
        val owrtInput = """
            ===LEASES===
            1732999999 d4:ca:6d:11:22:33 192.168.1.20 valid-host *
            1732999999 not:a:valid:mac 192.168.1.21 bad-mac *
            1732999999 aa:bb:cc:dd:ee:ff 999.999.1.1 bad-ip *
            1732999999 aa:bb:cc:dd:ee:01 010.0.0.1 octal-ip *
            ===WIFI===
        """.trimIndent()
        val parsedLeases = EnterpriseConnectors.parseOpenWrtDhcpLeases(owrtInput)
        assertEquals("Only strictly valid IPv4 + 6-octet MAC leases should pass", 1, parsedLeases.size)
        assertEquals("192.168.1.20", parsedLeases[0].ip)

        // ConfigDiffEngine: >2,000 changed lines triggers fallback with explicit order-insensitive info note
        val hugeOld = (1..2100).joinToString("\n") { "old-line-$it" }
        val hugeNew = (1..2100).joinToString("\n") { "new-line-$it" }
        val hugeDiff = ConfigDiffEngine.computeDiff(hugeOld, hugeNew)
        assertTrue(
            "Fallback diff must include explicit order-insensitive info note",
            hugeDiff.toUnifiedText().contains("Order-insensitive summary (config too large for positional diff)")
        )

        // TelemetryParsers: Syslog PRI > 191 rejected (cannot spoof Emergency severity 0 via <192>!)
        val badPri = TelemetryParsers.parseSyslog("<192>normal message")
        assertFalse("Syslog PRI > 191 must NOT trigger false emergency security alert", badPri.isSecurityAlert)
        assertTrue("Syslog PRI > 191 must NOT yield severity 0", badPri.severity > 3)

        // TelemetryParsers: NetFlow v5 count == 0 or count > 30 rejected
        val nf31 = ByteArray(24 + 31 * 48)
        nf31[1] = 5
        nf31[3] = 31 // count = 31 (> 30 max per NetFlow v5 spec!)
        assertTrue("NetFlow v5 count=31 must be rejected", TelemetryParsers.parseNetFlowV5(nf31).isEmpty())

        // WakeOnLanSender: invalid port & non-LAN/invalid broadcast IP rejected
        assertTrue(WakeOnLanSender.send("AA:BB:CC:11:22:33", "255.255.255.255", port = 0).isFailure)
        assertTrue(WakeOnLanSender.send("AA:BB:CC:11:22:33", "255.255.255.255", port = 70000).isFailure)
        assertTrue(WakeOnLanSender.send("AA:BB:CC:11:22:33", "8.8.8.8", port = 9).isFailure)
        assertTrue(WakeOnLanSender.send("AA:BB:CC:11:22:33", "not-an-ip", port = 9).isFailure)
    }

    // ==================== 8. OTA UPDATER & VPS SYNC CLIENT (Important #12, #13) ====================

    @Test
    fun test_10_ota_updater_cross_host_and_missing_sha256_rejected_in_check_for_update() = runTest {
        val validSha = "a".repeat(64)
        var manifestBody = ""
        withLocalHttpsServer(
            handler = { req ->
                if (req.path == "/api/v1/sentinel/update.json") {
                    LocalHttpResponse(200, manifestBody)
                } else {
                    LocalHttpResponse(404, "{}")
                }
            }
        ) { baseUrl ->
            // 1. Cross-host apkUrl MUST be rejected in checkForUpdate
            manifestBody = """{"versionCode":99,"versionName":"3.0.0","apkUrl":"https://evil.example.com/NetSentinelOS.apk","sha256":"$validSha"}"""
            val crossHost = OtaUpdater.checkForUpdate(baseUrl, currentVersionCode = 21)
            assertFalse("Cross-host apkUrl must NOT report hasUpdate=true", crossHost.hasUpdate)

            // 2. Missing / invalid sha256 MUST be rejected in checkForUpdate before returning hasUpdate=true
            manifestBody = """{"versionCode":99,"versionName":"3.0.0","apkUrl":"$baseUrl/downloads/NetSentinelOS.apk","sha256":"not-a-sha256"}"""
            val badSha = OtaUpdater.checkForUpdate(baseUrl, currentVersionCode = 21)
            assertFalse("Invalid sha256 must NOT report hasUpdate=true", badSha.hasUpdate)

            // 3. Same-host + valid 64-hex sha256 + higher versionCode succeeds
            manifestBody = """{"versionCode":99,"versionName":"3.0.0","apkUrl":"$baseUrl/downloads/NetSentinelOS.apk","sha256":"$validSha"}"""
            val ok = OtaUpdater.checkForUpdate(baseUrl, currentVersionCode = 21)
            assertTrue("Valid manifest should report hasUpdate=true: ${ok.statusMessage}", ok.hasUpdate)
        }
    }

    @Test
    fun test_11_vps_sync_health_omits_auth_retries_5xx_caps_payload_and_ua_261() = runTest {
        val seenRequests = CopyOnWriteArrayList<LocalHttpRequest>()
        val policyAttempts = AtomicInteger(0)
        withLocalHttpsServer(
            handler = { req ->
                seenRequests += req
                when (req.path) {
                    "/api/v1/sentinel/health" -> LocalHttpResponse(200, """{"status":"ok"}""")
                    "/api/v1/sentinel/policy" -> {
                        val n = policyAttempts.incrementAndGet()
                        if (n <= 2) LocalHttpResponse(503, """{"detail":"temporary"}""")
                        else LocalHttpResponse(200, """{"rules":[{"type":"BLOCK_PORT","value":"23","reason":"ok"}]}""")
                    }
                    else -> LocalHttpResponse(404, "{}")
                }
            }
        ) { baseUrl ->
            val cfg = VpsSyncConfig(baseUrl = baseUrl, apiToken = "super-secret-vps-token")

            // 1. testHealth MUST NOT leak Authorization Bearer header to unauthenticated /health
            val health = VpsSyncClient.testHealth(cfg)
            assertTrue("testHealth should succeed: ${health.message}", health.ok)
            val healthReq = seenRequests.first { it.path == "/api/v1/sentinel/health" }
            assertNull("testHealth must NOT send Authorization header!", healthReq.headers["authorization"])
            assertTrue("User-Agent must contain 3.0.0, got ${healthReq.headers["user-agent"]}", healthReq.headers["user-agent"].orEmpty().contains("3.0.0"))

            // 2. pullFirewallPolicy retries 5xx up to 2 times and succeeds on 3rd attempt
            val policy = VpsSyncClient.pullFirewallPolicy(cfg)
            assertTrue("pullFirewallPolicy should succeed after 503 retries: ${policy.message}", policy.ok)
            assertEquals(3, policyAttempts.get())
            assertEquals(1, policy.pulledRules.size)
        }

        // 3. buildRedactedTelemetryJson truncates huge fields and enforces UTF-8 byte size < 480 KB
        val hugeDevs = (1..150).map { i ->
            NetworkDevice(
                ip = "192.168.1.$i",
                hostname = "H" + "x".repeat(4000),
                vendor = "V" + "y".repeat(4000)
            )
        }
        val hugeAlerts = (1..50).map { i ->
            SecurityAlert(
                id = "a-$i",
                title = "T" + "z".repeat(4000),
                detail = "D" + "w".repeat(8000)
            )
        }
        val jsonStr = VpsSyncClient.buildRedactedTelemetryJson(
            agentName = "A".repeat(500),
            siteName = "S".repeat(500),
            localNet = LocalNetworkSnapshot(localIp = "192.168.1.10"),
            wan = WanTelemetry(publicIp = "203.0.113.5"),
            correlation = CorrelationReport(),
            devices = hugeDevs,
            alerts = hugeAlerts,
            wifiScan = WifiScanSnapshot()
        )
        assertTrue(
            "Serialized telemetry JSON must be strictly < 480 KB, got ${jsonStr.toByteArray(Charsets.UTF_8).size} bytes",
            jsonStr.toByteArray(Charsets.UTF_8).size < 480 * 1024
        )
        // Verify networkProfileId & networkKey optional fields serialize cleanly
        val withProfileJson = VpsSyncClient.buildRedactedTelemetryJson(
            agentName = "Agent1",
            siteName = "HQ",
            localNet = LocalNetworkSnapshot(localIp = "192.168.1.10"),
            wan = WanTelemetry(publicIp = "203.0.113.5"),
            correlation = CorrelationReport(),
            devices = emptyList(),
            alerts = emptyList(),
            wifiScan = WifiScanSnapshot(),
            networkProfileId = "prof-hq-1",
            networkKey = "wifi|ssid=Corp"
        )
        val parsed = Json.parseToJsonElement(withProfileJson).jsonObject
        assertEquals("prof-hq-1", parsed["networkProfileId"]?.jsonPrimitive?.content)
        assertEquals("wifi|ssid=Corp", parsed["networkKey"]?.jsonPrimitive?.content)
    }

    // ==================== 9. DEEP COVERAGE TESTS (12..21) ====================

    @Test
    fun test_12_router_automation_ipv6_host_only_checked_dpi_and_unique_rule_tags() = runTest {
        // 1. URI host extraction preserves IPv6 hosts and handles case-insensitive schemes
        assertEquals("2001:db8::1", RouterAutomationEngine.extractHostFromUrlOrHost("HTTPS://[2001:db8::1]:8443/rest"))
        assertEquals("fe80::1", RouterAutomationEngine.extractHostFromUrlOrHost("fe80::1"))
        assertEquals("192.168.88.1", RouterAutomationEngine.extractHostFromUrlOrHost("HTTPS://192.168.88.1:443/rest"))
        assertEquals("192.168.88.1", RouterAutomationEngine.extractHostFromUrlOrHost("192.168.88.1:8728"))

        // 2. Checked local DPI rule callback surfaces rejection cleanly
        val dpiAct = AiRouterAction(
            id = "act-dpi12345",
            target = RouterCommandTarget.LOCAL_DPI_RULE,
            action = "BLOCK_PORT",
            payload = "99999",
            description = "Invalid port",
            riskLevel = CommandRiskLevel.SAFE
        )
        val failedDpi = RouterAutomationEngine.executeAction(
            cmd = dpiAct,
            router = null,
            onApplyLocalDpiRule = { _, _, _ -> },
            onApplyLocalDpiRuleChecked = { _, _, _ -> false }
        )
        assertTrue("onApplyLocalDpiRuleChecked returning false must yield Result.failure", failedDpi.isFailure)

        // 3. Unique NetSentinel-AI-<id8> tag generated in default rollback hint
        val extracted = RouterAutomationEngine.extractRouterActions(
            "[ROUTER_CMD:MIKROTIK_FIREWALL_DROP_PORT|ADD|tcp:23:input|Chặn Telnet]"
        )
        assertEquals(1, extracted.size)
        val expectedTag = "NetSentinel-AI-${extracted[0].id.take(8)}"
        assertTrue("Rollback hint should embed unique tag $expectedTag, got ${extracted[0].rollbackHint}", extracted[0].rollbackHint.contains(expectedTag))
    }

    @Test
    fun test_13_mikrotik_api_dashboard_partial_trap_and_lan_tls_tofu_pinning() = runTest {
        // 1. MikroTikApiClient.fetchDashboard handles per-section !trap gracefully while preserving other sections
        val srv = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            runCatching {
                srv.accept().use { sock ->
                    val inp = sock.getInputStream()
                    val out = sock.getOutputStream()
                    MikroTikApiClient.readSentence(inp) // /login
                    MikroTikApiClient.writeSentence(out, listOf("!done"))
                    while (true) {
                        val cmd = try {
                            MikroTikApiClient.readSentence(inp)
                        } catch (_: EOFException) {
                            break
                        }
                        when (cmd.firstOrNull()) {
                            "/system/identity/print" -> {
                                MikroTikApiClient.writeSentence(out, listOf("!re", "=name=CoreRB5009"))
                                MikroTikApiClient.writeSentence(out, listOf("!done"))
                            }
                            "/system/resource/print" -> {
                                MikroTikApiClient.writeSentence(out, listOf("!re", "=board-name=RB5009", "=version=7.16", "=cpu-load=12"))
                                MikroTikApiClient.writeSentence(out, listOf("!done"))
                            }
                            "/interface/print" -> {
                                MikroTikApiClient.writeSentence(out, listOf("!re", "=name=ether1"))
                                MikroTikApiClient.writeSentence(out, listOf("!done"))
                            }
                            "/ip/dhcp-server/lease/print" -> {
                                // Simulate missing dhcp package -> !trap followed by !done!
                                MikroTikApiClient.writeSentence(out, listOf("!trap", "=message=no such command"))
                                MikroTikApiClient.writeSentence(out, listOf("!done"))
                            }
                            else -> {
                                MikroTikApiClient.writeSentence(out, listOf("!done"))
                            }
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            val info = MikroTikApiClient.fetchDashboard("127.0.0.1", srv.localPort, "admin", "pw")
            assertNull("Partial !trap on optional DHCP section must NOT fail entire dashboard: ${info.error}", info.error)
            assertEquals("CoreRB5009", info.identity)
            assertEquals("RB5009", info.boardName)
            assertEquals(1, info.interfaces.size)
            assertTrue(info.dhcpLeases.isEmpty())
        } finally {
            runCatching { srv.close() }
            t.join(500)
        }

        // 2. LAN TLS TOFU pinning: first connect exposes leaf SHA-256; matching pin succeeds; wrong pin FAILS CLOSED!
        LanTlsPinning.clearObservedPins()
        withLocalHttpsServer(
            handler = { LocalHttpResponse(200, """{"servers":"1.1.1.1"}""") }
        ) { baseUrl ->
            val first = MikroTikRestClient.fetchDnsServers(baseUrl, "admin", "pw", allowSelfSignedLan = true)
            assertTrue("First TOFU connect should succeed: $first", first.isSuccess)
            val observedSha = MikroTikRestClient.lastObservedCertSha256("127.0.0.1")
            assertNotNull("Observed leaf cert SHA-256 must be recorded on first connect", observedSha)
            assertEquals(64, observedSha!!.length)

            // Matching pin succeeds
            val pinnedOk = MikroTikRestClient.fetchDnsServers(
                baseUrl, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = observedSha
            )
            assertTrue("Matching pinnedCertSha256 must succeed: $pinnedOk", pinnedOk.isSuccess)

            // Mismatched pin FAILS CLOSED!
            val wrongPin = "f".repeat(64)
            val pinnedMismatch = MikroTikRestClient.fetchDnsServers(
                baseUrl, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = wrongPin
            )
            assertTrue("Mismatched pinnedCertSha256 MUST fail closed!", pinnedMismatch.isFailure)
        }
    }

    @Test
    fun test_14_ssh_client_tofu_host_key_pinning_retrust_timeout_and_nonzero_exit() {
        val verifier = SshClientManager.InMemoryTofuHostKeyVerifier()
        val fp1 = SshClientManager.computeHostKeySha256("host-key-v1-bytes".toByteArray())
        val fp2 = SshClientManager.computeHostKeySha256("mitm-evil-key-v2".toByteArray())

        // 1. First connection pins host key (TOFU)
        val first = verifier.verifyAndPin("192.168.88.1", 22, fp1)
        assertTrue(first is SshClientManager.HostKeyCheckResult.Trusted && first.firstSeen)
        assertEquals(fp1, verifier.getPinnedFingerprint("192.168.88.1", 22))

        // 2. Subsequent connection with same key succeeds
        val same = verifier.verifyAndPin("192.168.88.1", 22, fp1)
        assertTrue(same is SshClientManager.HostKeyCheckResult.Trusted && !same.firstSeen)

        // 3. Changed key WITHOUT allowChangedHostKey returns Mismatch (MITM alert!)
        val mitm = verifier.verifyAndPin("192.168.88.1", 22, fp2, allowChangedHostKey = false)
        assertTrue("Changed SSH host key MUST be flagged as Mismatch!", mitm is SshClientManager.HostKeyCheckResult.Mismatch)
        assertEquals(fp1, (mitm as SshClientManager.HostKeyCheckResult.Mismatch).expectedFingerprint)
        assertEquals(fp2, mitm.actualFingerprint)

        // 4. Explicit allowChangedHostKey = true re-pins cleanly
        val retrust = verifier.verifyAndPin("192.168.88.1", 22, fp2, allowChangedHostKey = true)
        assertTrue(retrust is SshClientManager.HostKeyCheckResult.Trusted)
        assertEquals(fp2, verifier.getPinnedFingerprint("192.168.88.1", 22))

        // 5. Command outcome evaluator fails cleanly on timeout and non-zero exitCode with stderr snippet
        val timedOutRes = SshClientManager.evaluateCommandOutcome(true, 3000, -1, "partial out", "")
        assertTrue(timedOutRes.isFailure && timedOutRes.exceptionOrNull() is SocketTimeoutException)

        val nonZeroRes = SshClientManager.evaluateCommandOutcome(false, 3000, 127, "", "ash: badcmd: not found")
        assertTrue(nonZeroRes.isFailure)
        assertTrue(nonZeroRes.exceptionOrNull()?.message.orEmpty().contains("exitCode=127"))
        assertTrue(nonZeroRes.exceptionOrNull()?.message.orEmpty().contains("not found"))

        val okRes = SshClientManager.evaluateCommandOutcome(false, 3000, 0, "RouterOS 7.16", "")
        assertTrue(okRes.isSuccess && okRes.getOrNull() == "RouterOS 7.16")
    }

    @Test(timeout = 6_000)
    fun test_15_snmp_compare_oid_nonmonotonic_guard_and_retry_on_single_drop() = runTest {
        // 1. Numeric component-wise OID comparison (1.3.6.1.2 < 1.3.6.1.10, NOT lexicographical!)
        assertTrue(SnmpClient.compareOid("1.3.6.1.2", "1.3.6.1.10") < 0)
        assertTrue(SnmpClient.compareOid("1.3.6.1.10", "1.3.6.1.2") > 0)
        assertEquals(0, SnmpClient.compareOid("1.3.6.1.1.0", ".1.3.6.1.1.0"))

        // 2. Local UDP SNMP agent that drops packet #1 (testing retry!), replies validly on #2,
        //    then returns a regressive/smaller OID on #3 (testing non-monotonic loop break!)
        val agent = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val stop = AtomicBoolean(false)
        val recvCount = AtomicInteger(0)

        fun tlv(tag: Int, v: ByteArray): ByteArray = ByteArrayOutputStream().apply {
            write(tag); write(v.size); write(v)
        }.toByteArray()

        fun encodeIntBytes(v: Int): ByteArray {
            val out = mutableListOf<Byte>()
            var x = v
            do {
                out.add(0, (x and 0xFF).toByte())
                x = x shr 8
            } while (x != 0 && x != -1)
            if (v >= 0 && (out[0].toInt() and 0x80) != 0) out.add(0, 0)
            return out.toByteArray()
        }

        fun extractReqIdFromPacket(data: ByteArray, len: Int): Int {
            // Walk outer SEQUENCE -> version -> community -> PDU -> reqId
            var pos = 2
            // skip version
            pos += 2 + (data[pos + 1].toInt() and 0xFF)
            // skip community
            pos += 2 + (data[pos + 1].toInt() and 0xFF)
            // enter PDU
            pos += 2
            // reqId TLV
            val idLen = data[pos + 1].toInt() and 0xFF
            var v = 0
            for (i in 0 until idLen) {
                v = (v shl 8) or (data[pos + 2 + i].toInt() and 0xFF)
            }
            return v
        }

        val worker = Thread {
            val buf = ByteArray(2048)
            while (!stop.get()) {
                try {
                    agent.soTimeout = 250
                    val dp = DatagramPacket(buf, buf.size)
                    agent.receive(dp)
                    val n = recvCount.incrementAndGet()
                    if (n == 1) {
                        // Drop first UDP packet to test single-packet-loss retry!
                        continue
                    }
                    val reqId = extractReqIdFromPacket(dp.data, dp.length)
                    val replyOid = if (n == 2) "1.3.6.1.2.1.1.5.0" else "1.3.6.1.2.1.1.2.0" // #3 regresses!
                    val replyVal = if (n == 2) "MikroTik-Core" else "LOOP-OID"
                    val vb = tlv(0x30, tlv(0x06, SnmpClient.encodeOid(replyOid)) + tlv(0x04, replyVal.toByteArray()))
                    val pduBody = tlv(0x02, encodeIntBytes(reqId)) + tlv(0x02, byteArrayOf(0)) + tlv(0x02, byteArrayOf(0)) + tlv(0x30, vb)
                    val msg = tlv(0x30, tlv(0x02, byteArrayOf(1)) + tlv(0x04, "public".toByteArray()) + tlv(SnmpClient.PDU_GET_RESPONSE, pduBody))
                    agent.send(DatagramPacket(msg, msg.size, dp.address, dp.port))
                } catch (_: Exception) {
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val walk = SnmpClient.snmpWalk(
                host = "127.0.0.1",
                port = agent.localPort,
                community = "public",
                rootOid = "1.3.6.1.2.1.1",
                maxEntries = 10,
                timeoutMs = 250
            )
            assertTrue("snmpWalk should recover from 1 dropped UDP packet and stop cleanly on regressive OID", walk.isSuccess)
            val rows = walk.getOrThrow()
            assertEquals(1, rows.size)
            assertEquals("1.3.6.1.2.1.1.5.0", rows[0].oid)
            assertEquals("MikroTik-Core", rows[0].value)
        } finally {
            stop.set(true)
            runCatching { agent.close() }
            worker.join(500)
        }
    }

    @Test
    fun test_16_onvif_rtsp_status_regex_and_no_cleartext_basic_auth_by_default() = runTest {
        // 1. RTSP status parser requires ^RTSP/\d\.\d\s+(\d{3})\b (no false-positive 200 substring match!)
        assertEquals(404, OnvifCameraClient.parseRtspStatusLine("RTSP/1.0 404 Not Found 200").first)
        assertEquals(200, OnvifCameraClient.parseRtspStatusLine("RTSP/1.0 200 OK\r\nCSeq: 2\r\n").first)
        assertEquals(401, OnvifCameraClient.parseRtspStatusLine("RTSP/1.1 401 Unauthorized").first)
        assertNull(OnvifCameraClient.parseRtspStatusLine("NOT_RTSP 200 OK").first)

        // 2. Local plain HTTP camera server verifies snapshot probe does NOT send cleartext Basic Auth by default!
        val seenAuthHeaders = CopyOnWriteArrayList<String>()
        val srv = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)
        val t = Thread {
            while (running.get()) {
                val client = try { srv.accept() } catch (_: Exception) { break }
                runCatching {
                    client.use { sock ->
                        sock.soTimeout = 3000
                        val req = readHttpRequest(BufferedInputStream(sock.inputStream)) ?: return@use
                        req.headers["authorization"]?.let { seenAuthHeaders += "${req.path}:$it" }
                        val resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        sock.outputStream.write(resp.toByteArray(Charsets.ISO_8859_1))
                        sock.outputStream.flush()
                    }
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            OnvifCameraClient.probeCamera("127.0.0.1", srv.localPort, "admin", "SuperSecretCamPass")
            assertTrue(
                "probeCamera MUST NOT leak cleartext HTTP Basic Auth across snapshot paths by default! seen=$seenAuthHeaders",
                seenAuthHeaders.isEmpty()
            )
            OnvifCameraClient.probeCamera("127.0.0.1", srv.localPort, "admin", "SuperSecretCamPass", allowCleartextBasicFallback = true)
            assertTrue("Explicit allowCleartextBasicFallback=true should send Basic auth", seenAuthHeaders.isNotEmpty())
        } finally {
            running.set(false)
            runCatching { srv.close() }
            t.join(500)
        }
    }

    @Test
    fun test_17_enterprise_unifi_custom_site_and_logout_in_finally() = runTest {
        val paths = CopyOnWriteArrayList<String>()
        withLocalHttpsServer(
            handler = { req ->
                paths += "${req.method} ${req.path}"
                when (req.path) {
                    "/api/auth/login" -> LocalHttpResponse(200, """{"ok":true}""", headers = mapOf("Set-Cookie" to "TOKEN=abc; Path=/"))
                    "/proxy/network/api/s/branch2/stat/device" -> LocalHttpResponse(200, """{"data":[{"name":"AP-1","ip":"192.168.10.2","mac":"04:18:d6:11:22:33","state":1}]}""")
                    "/proxy/network/api/s/branch2/stat/sta" -> LocalHttpResponse(200, """{"data":[]}""")
                    "/api/auth/logout" -> LocalHttpResponse(200, """{"ok":true}""")
                    else -> LocalHttpResponse(404, "{}")
                }
            }
        ) { baseUrl ->
            val (snap, leases) = EnterpriseConnectors.fetchUniFiSnapshot(
                baseUrl = baseUrl,
                username = "admin",
                password = "pw",
                allowSelfSignedLan = true,
                site = "branch2"
            )
            assertNull("UniFi snapshot should succeed: ${snap.error}", snap.error)
            assertEquals(1, leases.size)
            assertTrue("Must query custom site path /api/s/branch2/stat/device", paths.any { it.contains("/api/s/branch2/stat/device") })
            assertTrue("Must perform best-effort logout in finally", paths.any { it == "POST /api/auth/logout" })
        }
    }

    @Test
    fun test_18_telemetry_source_filter_and_token_bucket_rate_limiter() {
        assertTrue(TelemetryParsers.isAllowedTelemetrySource("192.168.1.1"))
        assertTrue(TelemetryParsers.isAllowedTelemetrySource("10.0.0.1", setOf("10.0.0.1")))
        assertFalse(TelemetryParsers.isAllowedTelemetrySource("10.0.0.2", setOf("10.0.0.1")))
        assertFalse(TelemetryParsers.isAllowedTelemetrySource("127.0.0.1"))
        assertFalse(TelemetryParsers.isAllowedTelemetrySource("0.0.0.0"))
        assertFalse(TelemetryParsers.isAllowedTelemetrySource("8.8.8.8"))

        val limiter = TelemetryParsers.SourceTokenBucketLimiter(capacity = 3.0, refillPerSecond = 1.0)
        val t0 = 1_000_000_000L
        assertTrue(limiter.tryAcquire("192.168.1.1", t0))
        assertTrue(limiter.tryAcquire("192.168.1.1", t0))
        assertTrue(limiter.tryAcquire("192.168.1.1", t0))
        assertFalse("4th immediate packet beyond burst capacity 3 must be dropped", limiter.tryAcquire("192.168.1.1", t0))
        assertTrue("Other source has independent bucket", limiter.tryAcquire("192.168.1.2", t0))
        assertTrue("After 1.1s refill, 1 token is available again", limiter.tryAcquire("192.168.1.1", t0 + 1_100_000_000L))
    }

    private class FakeVaultKeyProvider : VaultKeyProvider {
        val keys = ConcurrentHashMap<String, SecretKey>()
        val transientFailuresRemaining = ConcurrentHashMap<String, AtomicInteger>()

        private fun genAes256(): SecretKey {
            val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
            return SecretKeySpec(raw, "AES")
        }

        override fun getKey(alias: String): SecretKey? {
            val failCounter = transientFailuresRemaining[alias]
            if (failCounter != null && failCounter.getAndDecrement() > 0) {
                throw RuntimeException("Simulated transient Keystore IPC glitch")
            }
            return keys[alias]
        }

        override fun getOrCreateKey(alias: String, forceRecreate: Boolean): SecretKey {
            if (forceRecreate) {
                val fresh = genAes256()
                keys[alias] = fresh
                return fresh
            }
            return keys.computeIfAbsent(alias) { genAes256() }
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
    }

    @Test
    fun test_19_credential_vault_d7_per_file_aliases_legacy_migration_retry_and_lock() {
        val tmpDir = Files.createTempDirectory("ns_vault_d7_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val vault = CredentialVault(vaultDirProvider = { tmpDir }, keyProvider = kp)

            // 1. Fresh files return NotFound (not DecryptError)
            assertEquals(VaultLoadResult.NotFound, vault.loadAiProviderResult())
            assertEquals(VaultLoadResult.NotFound, vault.loadRoutersResult())

            // 2. Per-file key isolation: saving AI, Routers, VPS, DeviceCreds creates 4 distinct aliases
            assertTrue(vault.saveAiProvider(AiProviderConfig(apiKey = "sk-ai-secret")))
            assertTrue(vault.saveRouters(listOf(RouterProfile("r1", "Core", urlOrHost = "https://192.168.1.1", password = "rpw"))))
            assertTrue(vault.saveVpsConfig(VpsSyncConfig(apiToken = "vps-tok")))
            assertTrue(vault.saveDeviceCredentials(mapOf("192.168.1.10" to DeviceCredentials("192.168.1.10", sshPassword = "spw"))))

            assertTrue(kp.keys.containsKey(CredentialVault.KEY_ALIAS_AI))
            assertTrue(kp.keys.containsKey(CredentialVault.KEY_ALIAS_ROUTERS))
            assertTrue(kp.keys.containsKey(CredentialVault.KEY_ALIAS_VPS))
            assertTrue(kp.keys.containsKey(CredentialVault.KEY_ALIAS_DEVCREDS))
            assertTrue("vaultStatusSummary must include device-creds.enc", vault.vaultStatusSummary().contains("device-creds.enc"))

            // 3. Transient Keystore exception retries once and succeeds!
            kp.transientFailuresRemaining[CredentialVault.KEY_ALIAS_AI] = AtomicInteger(1)
            val retryLoad = vault.loadAiProviderResult()
            assertTrue("Transient 1x glitch must retry and succeed: $retryLoad", retryLoad is VaultLoadResult.Found)
            assertEquals("sk-ai-secret", (retryLoad as VaultLoadResult.Found).data.apiKey)

            // 4. Rotating/invalidating AI alias NEVER destroys routers/vps/devcreds!
            val originalAiBytes = File(tmpDir, CredentialVault.FILE_AI).readBytes()
            kp.deleteKey(CredentialVault.KEY_ALIAS_AI)
            kp.getOrCreateKey(CredentialVault.KEY_ALIAS_AI, forceRecreate = true)

            val aiErr = vault.loadAiProviderResult()
            assertTrue("Invalidated AI key must produce DecryptError", aiErr is VaultLoadResult.DecryptError)
            assertNotNull(vault.lastVaultError)
            assertTrue("ai-provider.enc must be locked after DecryptError", vault.isFileLocked(CredentialVault.FILE_AI))

            // Subsequent saveAiProvider MUST refuse to silently overwrite locked file!
            assertFalse("saveAiProvider must REFUSE to overwrite locked file!", vault.saveAiProvider(AiProviderConfig(apiKey = "empty-overwrite")))
            assertArrayEquals("Original encrypted file on disk must remain untouched!", originalAiBytes, File(tmpDir, CredentialVault.FILE_AI).readBytes())

            // Sibling files MUST STILL decrypt cleanly!
            val routersOk = vault.loadRoutersResult()
            assertTrue("Sibling routers.enc must remain readable when AI key rotates!", routersOk is VaultLoadResult.Found)
            assertEquals("rpw", (routersOk as VaultLoadResult.Found).data[0].password)
            assertTrue(vault.loadVpsConfigResult() is VaultLoadResult.Found)
            assertTrue(vault.loadDeviceCredentialsResult() is VaultLoadResult.Found)

            // 5. wipeAllSecrets deletes all .enc & .tmp files, all aliases, and unlocks
            File(tmpDir, "leftover.tmp").writeText("stale")
            vault.wipeAllSecrets()
            assertFalse(File(tmpDir, CredentialVault.FILE_AI).exists())
            assertFalse(File(tmpDir, "leftover.tmp").exists())
            assertTrue(kp.keys.isEmpty())
            assertTrue(vault.lockedFiles().isEmpty())

            // 6. Legacy netsentinel-vault-v1 read fallback + seamless migration on next write
            val legacyKey = kp.getOrCreateKey(CredentialVault.LEGACY_KEY_ALIAS)
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(javax.crypto.Cipher.ENCRYPT_MODE, legacyKey)
            }
            val legacyJson = """{"baseUrl":"https://9r.nobihome.vn/v1","apiKey":"sk-legacy-v1"}"""
            val ct = cipher.doFinal(legacyJson.toByteArray(Charsets.UTF_8))
            val blob = byteArrayOf(cipher.iv.size.toByte()) + cipher.iv + ct
            File(tmpDir, CredentialVault.FILE_AI).writeBytes(blob)

            val migratedRead = vault.loadAiProviderResult()
            assertTrue("Legacy v1 vault file must decrypt cleanly via fallback: $migratedRead", migratedRead is VaultLoadResult.Found)
            assertEquals("sk-legacy-v1", (migratedRead as VaultLoadResult.Found).data.apiKey)
            // Next write migrates to dedicated alias
            assertTrue(vault.saveAiProvider(AiProviderConfig(apiKey = "sk-migrated-v2")))
            kp.deleteKey(CredentialVault.LEGACY_KEY_ALIAS)
            val postMigrate = vault.loadAiProviderResult()
            assertTrue("Post-migration read must work without legacy key", postMigrate is VaultLoadResult.Found)
            assertEquals("sk-migrated-v2", (postMigrate as VaultLoadResult.Found).data.apiKey)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun test_20_sentinel_repository_d4_d6_important7_8_and_task2_active_profile_handoff() {
        val stateDir = Files.createTempDirectory("ns_repo_t3_").toFile()
        val vaultDir = Files.createTempDirectory("ns_repo_v3_").toFile()
        try {
            val kp = FakeVaultKeyProvider()
            val vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = kp)
            val repo = SentinelRepository(stateDir = stateDir, vault = vault)

            // 1. D6: isValidFirewallRuleValue supports comma/semicolon port lists + ranges & strict IP/Domain
            assertTrue(repo.isValidFirewallRuleValue(RuleType.BLOCK_PORT, "23,445,6660-6669"))
            assertTrue(repo.isValidFirewallRuleValue(RuleType.BLOCK_PORT, "22; 8080-8090"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_PORT, "0"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_PORT, "70000"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_PORT, "500-100"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_PORT, "80,"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_IP, "0.0.0.0"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_IP, "10.0.0.0/7"))
            assertTrue(repo.isValidFirewallRuleValue(RuleType.BLOCK_IP, "198.51.100.0/24"))
            assertTrue(repo.isValidFirewallRuleValue(RuleType.BLOCK_DOMAIN, "*.evil-c2.example"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_DOMAIN, "-bad.com"))
            assertFalse(repo.isValidFirewallRuleValue(RuleType.BLOCK_DOMAIN, "localhost"))

            // 2. Establish active profile + baseline trusted device
            val snap = LocalNetworkSnapshot(
                isConnected = true,
                transportType = "WI-FI",
                wifiSsid = "Office_Test",
                wifiBssid = "AA:BB:CC:00:00:01",
                localIp = "192.168.10.5",
                subnetCidr = "192.168.10.0/24",
                gatewayIp = "192.168.10.1",
                gatewayMac = "D4:CA:6D:00:00:01"
            )
            assertTrue(repo.updateLocalNetwork(snap))
            val epoch1 = repo.currentProfileEpoch()
            val prof1Id = repo.activeProfileId.value
            assertTrue(prof1Id.isNotBlank())

            // D4: Baseline trusted device at 192.168.10.50 with MAC AA:AA:AA:AA:AA:AA
            repo.upsertDevices(
                listOf(NetworkDevice(ip = "192.168.10.50", mac = "AA:AA:AA:AA:AA:AA", isOnline = true)),
                expectedEpoch = epoch1
            )
            assertEquals(1, repo.devices.value.size)
            assertTrue(repo.devices.value[0].isTrusted)

            // Now a DIFFERENT non-blank MAC appears at the SAME IP 192.168.10.50!
            repo.upsertDevices(
                listOf(NetworkDevice(ip = "192.168.10.50", mac = "BB:BB:BB:BB:BB:BB", isOnline = true)),
                markMissingOffline = false,
                expectedEpoch = epoch1
            )
            val devOld = repo.devices.value.firstOrNull { it.mac == "AA:AA:AA:AA:AA:AA" }
            val devNew = repo.devices.value.firstOrNull { it.mac == "BB:BB:BB:BB:BB:BB" }
            assertNotNull("D4: Previous device must remain tracked", devOld)
            assertNotNull("D4: Conflicting MAC must be added as distinct device", devNew)
            assertFalse("D4: Previous device must be marked offline", devOld!!.isOnline)
            assertTrue("D4: Previous device retains trust", devOld.isTrusted)
            assertFalse("D4: New conflicting MAC MUST NOT inherit prev.isTrusted!", devNew!!.isTrusted)
            assertTrue("D4: New conflicting MAC must trigger ROGUE_DEVICE alert", repo.alerts.value.any { it.category == AlertCategory.ROGUE_DEVICE && it.sourceIp == "192.168.10.50" })

            // 3. Epoch guards & atomic updateWanTelemetryTransform & setFirewallRuleEnabled
            assertTrue(repo.updateWanTelemetryTransform(expectedEpoch = epoch1) { it.copy(publicIp = "203.0.113.77", isp = "VNPT") })
            assertEquals("203.0.113.77", repo.wanTelemetry.value.publicIp)
            assertFalse("Stale epoch must be rejected by updateWanTelemetryTransform", repo.updateWanTelemetryTransform(expectedEpoch = epoch1 + 99) { it.copy(publicIp = "9.9.9.9") })
            assertEquals("203.0.113.77", repo.wanTelemetry.value.publicIp)

            assertTrue(repo.addFirewallRule(RuleType.BLOCK_PORT, "8080-8090", "Test range", expectedEpoch = epoch1))
            assertFalse("Stale epoch must reject addFirewallRule", repo.addFirewallRule(RuleType.BLOCK_PORT, "9090", "Stale", expectedEpoch = epoch1 + 99))
            val addedRule = repo.rules.value.first { it.value == "8080-8090" }
            assertTrue(repo.setFirewallRuleEnabled(addedRule.id, false))
            assertFalse(repo.rules.value.first { it.id == addedRule.id }.enabled)
            assertTrue(repo.setFirewallRuleEnabled(addedRule.id, true))
            assertTrue(repo.rules.value.first { it.id == addedRule.id }.enabled)

            // 4. ConfigBackupRecord content capped at 64 KB
            repo.addConfigBackup("192.168.10.1", "GW", "SSH", "X".repeat(100_000), expectedEpoch = epoch1)
            assertTrue(
                "ConfigBackupRecord content must be capped <= 64 KB",
                repo.configBackups.value.first().content.toByteArray(Charsets.UTF_8).size <= 64 * 1024
            )

            // 5. enqueuePendingHighRiskCommand requires non-blank sessionId & positive epoch, and deduplicates WITH targetRouterId
            val blankSessCmd = AiAppCommand(
                id = "c-bad1", target = AiAppCommandTarget.ROUTER_REBOOT, action = "REBOOT", payload = "gw",
                description = "bad", sessionId = "", profileId = prof1Id, profileEpoch = epoch1
            )
            repo.enqueuePendingHighRiskCommand(blankSessCmd)
            assertTrue("Blank sessionId command must be rejected", repo.pendingHighRiskCommands.value.isEmpty())

            val rtr1Cmd = AiAppCommand(
                id = "c-r1", target = AiAppCommandTarget.ROUTER_REBOOT, action = "REBOOT", payload = "gw",
                description = "Reboot R1", sessionId = repo.sessionId, profileId = prof1Id, profileEpoch = epoch1, targetRouterId = "rtr-1"
            )
            val rtr2Cmd = rtr1Cmd.copy(id = "c-r2", description = "Reboot R2", targetRouterId = "rtr-2")
            repo.enqueuePendingHighRiskCommand(rtr1Cmd)
            repo.enqueuePendingHighRiskCommand(rtr2Cmd)
            assertEquals("Commands for distinct targetRouterIds must NOT overwrite each other", 2, repo.pendingHighRiskCommands.value.size)

            // 6. Packet recording ring buffer throttles StateFlow for bursts of safe packets, flushes immediately on BLOCKED
            repo.clearPackets()
            repeat(20) { idx ->
                repo.recordPacket(
                    PacketRecord(id = repo.nextPacketId(), srcIp = "192.168.10.5", srcPort = 50000 + idx, dstIp = "1.1.1.1", dstPort = 443, sizeBytes = 100),
                    expectedEpoch = epoch1
                )
            }
            // First safe packet emitted immediately; subsequent rapid safe packets buffered (fewer than 20 in immediate StateFlow)
            assertTrue("Rapid safe packets should be throttled instead of emitting every packet", repo.packets.value.size < 20)
            repo.recordPacket(
                PacketRecord(id = repo.nextPacketId(), srcIp = "192.168.10.5", srcPort = 51000, dstIp = "185.220.1.1", dstPort = 23, sizeBytes = 64, action = PacketAction.BLOCKED, risk = RiskLevel.HIGH),
                expectedEpoch = epoch1
            )
            assertEquals("BLOCKED threat packet must flush immediately with all 21 packets", 21, repo.packets.value.size)

            // 7. PersistedState does NOT duplicate active-profile devices/alerts at top level when networkProfiles exists
            repo.flushPersistenceSync()
            val rawPersisted = File(stateDir, "sentinel_state_v2.json").readText()
            val stateObj = Json.parseToJsonElement(rawPersisted).jsonObject
            assertTrue("Top-level devices must be empty when networkProfiles is populated", stateObj["devices"]?.jsonArray?.isEmpty() == true)
            assertTrue("Top-level alerts must be empty when networkProfiles is populated", stateObj["alerts"]?.jsonArray?.isEmpty() == true)
            assertTrue("networkProfiles must contain the saved profile", stateObj["networkProfiles"]?.jsonArray?.isNotEmpty() == true)

            // 8. Vault failure MUST NOT mutate in-memory _aiConfig
            assertTrue(repo.updateAiConfig(AiProviderConfig(apiKey = "sk-good")))
            kp.deleteKey(CredentialVault.KEY_ALIAS_AI)
            kp.getOrCreateKey(CredentialVault.KEY_ALIAS_AI, forceRecreate = true)
            vault.loadAiProviderResult() // triggers DecryptError lock on ai-provider.enc
            assertFalse("updateAiConfig must fail when vault file is locked", repo.updateAiConfig(AiProviderConfig(apiKey = "sk-should-not-stick")))
            assertEquals("In-memory _aiConfig must NOT diverge when vault save fails", "sk-good", repo.aiConfig.value.apiKey)

            // 9. Switch profile -> bumps epoch; stale epoch recordPacket/updateAiAutoObserver rejected; recomputeCorrelation wires activeProfileId
            val prof2 = repo.createNewProfile("Clean Profile 2", bindCurrentNetwork = false)
            assertNotEquals(prof1Id, prof2.id)
            assertNotEquals(epoch1, repo.currentProfileEpoch())
            repo.recordPacket(
                PacketRecord(id = repo.nextPacketId(), srcIp = "192.168.10.5", srcPort = 55555, dstIp = "8.8.8.8", dstPort = 53, sizeBytes = 60, action = PacketAction.BLOCKED),
                expectedEpoch = epoch1
            )
            assertTrue("Stale epoch packet must be rejected after profile switch", repo.packets.value.isEmpty())
            val corr = repo.recomputeCorrelation()
            assertEquals("Fresh profile correlation must be clean 100", 100, corr.healthScore)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    @Test
    fun test_21_ota_download_downgrade_guard_content_length_cap_and_old_apk_pruning() = runTest {
        val outDir = Files.createTempDirectory("ns_ota_t3_").toFile()
        try {
            val apkBytes = ("PK\u0003\u0004" + "NetSentinelOtaPayload").repeat(100).toByteArray()
            val apkSha = MessageDigest.getInstance("SHA-256").digest(apkBytes).joinToString("") { "%02x".format(it) }
            val hugeHeaderMode = AtomicBoolean(false)

            withLocalHttpsServer(
                handler = { req ->
                    if (req.path == "/downloads/NetSentinelOS.apk") {
                        if (hugeHeaderMode.get()) {
                            LocalHttpResponse(200, "x", headers = mapOf("Content-Length" to (150L * 1024L * 1024L).toString()))
                        } else {
                            LocalHttpResponse(200, String(apkBytes, Charsets.ISO_8859_1))
                        }
                    } else LocalHttpResponse(404, "{}")
                }
            ) { baseUrl ->
                // 1. Downgrade / same-version check rejected BEFORE network
                val downgrade = OtaUpdater.downloadAndVerifyApkToDir(
                    outDir = outDir,
                    info = OtaUpdateInfo(versionCode = 21, versionName = "2.6.0", apkUrl = "$baseUrl/downloads/NetSentinelOS.apk", sha256 = apkSha),
                    currentVersionCode = 21,
                    onProgress = {}
                )
                assertTrue("Same/lower versionCode MUST fail with SecurityException", downgrade.exceptionOrNull() is SecurityException)

                // 2. Content-Length > 120MB rejected upfront
                hugeHeaderMode.set(true)
                val tooBig = OtaUpdater.downloadAndVerifyApkToDir(
                    outDir = outDir,
                    info = OtaUpdateInfo(versionCode = 25, versionName = "2.6.5", apkUrl = "$baseUrl/downloads/NetSentinelOS.apk", sha256 = apkSha),
                    currentVersionCode = 21,
                    onProgress = {}
                )
                assertTrue("Oversized Content-Length must fail upfront", tooBig.isFailure)
                assertTrue("Temp file must be cleaned up on failure", outDir.listFiles().orEmpty().none { it.name.endsWith(".tmp") })

                // 3. Valid download verifies SHA-256 and prunes older NetSentinelOS_v*.apk files
                hugeHeaderMode.set(false)
                val staleOldApk = File(outDir, "NetSentinelOS_v19.apk").apply { writeText("old-apk") }
                val res = OtaUpdater.downloadAndVerifyApkToDir(
                    outDir = outDir,
                    info = OtaUpdateInfo(versionCode = 25, versionName = "2.6.5", apkUrl = "$baseUrl/downloads/NetSentinelOS.apk", sha256 = apkSha),
                    currentVersionCode = 21,
                    onProgress = {}
                )
                assertTrue("Valid OTA download should succeed: $res", res.isSuccess)
                assertEquals("NetSentinelOS_v25.apk", res.getOrThrow().name)
                assertFalse("Older NetSentinelOS_v19.apk must be pruned after verified download", staleOldApk.exists())
                assertTrue("No leftover .tmp files", outDir.listFiles().orEmpty().none { it.name.endsWith(".tmp") })
            }
        } finally {
            outDir.deleteRecursively()
        }
    }

    @Test
    fun test_22_review_round1_tls_pin_no_clobber_and_webview_digit_suffixed_keywords() = runTest {
        // Finding 2: Failed TLS pin mismatch MUST NOT clobber observedCertSha256[host]
        LanTlsPinning.clearObservedPins()
        withLocalHttpsServer(
            handler = { LocalHttpResponse(200, """{"servers":"1.1.1.1"}""") }
        ) { baseUrl ->
            // On a cold host, connecting with a mismatched pin fails AND leaves lastObservedCertSha256 null
            val wrongPin = "f".repeat(64)
            val coldMismatch = MikroTikRestClient.fetchDnsServers(
                baseUrl, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = wrongPin
            )
            assertTrue("Mismatched pin must fail closed", coldMismatch.isFailure)
            assertNull(
                "Failed TLS pin mismatch MUST NOT record unverified cert into observedCertSha256!",
                MikroTikRestClient.lastObservedCertSha256("127.0.0.1")
            )

            // First valid TOFU connect records the real cert SHA-256
            val tofuOk = MikroTikRestClient.fetchDnsServers(
                baseUrl, "admin", "pw", allowSelfSignedLan = true
            )
            assertTrue("TOFU connect should succeed: $tofuOk", tofuOk.isSuccess)
            val trustedSha = MikroTikRestClient.lastObservedCertSha256("127.0.0.1")
            assertNotNull(trustedSha)
            assertEquals(64, trustedSha!!.length)

            // Subsequent mismatch with a different expected pin must NOT overwrite trustedSha
            val mismatchAfterTofu = MikroTikRestClient.fetchDnsServers(
                baseUrl, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = "0".repeat(64)
            )
            assertTrue(mismatchAfterTofu.isFailure)
            assertEquals(
                "Previously verified observedCertSha256 must remain intact after failed pin mismatch",
                trustedSha,
                MikroTikRestClient.lastObservedCertSha256("127.0.0.1")
            )
        }

        // Finding 3: WebViewAiBridge digit-suffixed 3-letter security keywords (#wpa2_mode, #wpa3, #dns1, #wan1, #ssh2, #dmz0)
        // must be flagged high-risk for SELECT/TOGGLE while keeping "want" safe!
        val highRiskDigitTargets = listOf(
            WebDomAction(type = WebDomActionType.SELECT, selectorOrTarget = "#wpa2_mode", value = "none", description = "Set mode"),
            WebDomAction(type = WebDomActionType.SELECT, selectorOrTarget = "#wpa3", value = "off", description = "Mode"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#dns1", value = "false", description = "Toggle"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#wan1", value = "true", description = "Toggle"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#ssh2", value = "true", description = "Toggle"),
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#dmz0", value = "true", description = "Toggle")
        )
        highRiskDigitTargets.forEach { act ->
            assertTrue(
                "Digit-suffixed security target '${act.selectorOrTarget}' MUST be high-risk",
                WebViewAiBridge.isHighRiskWebAction(act)
            )
        }

        val safeWantActions = listOf(
            WebDomAction(type = WebDomActionType.TOGGLE, selectorOrTarget = "#want_notifications", value = "true", description = "User preference"),
            WebDomAction(type = WebDomActionType.SELECT, selectorOrTarget = "#theme", value = "dark", description = "I want dark theme")
        )
        safeWantActions.forEach { act ->
            assertFalse(
                "Benign 'want' token MUST NOT false-positive as high-risk: ${act.selectorOrTarget} / ${act.description}",
                WebViewAiBridge.isHighRiskWebAction(act)
            )
        }
    }

    private suspend fun withSwitchableLocalHttpsServer(
        sslContextRef: AtomicReference<SSLContext>,
        handler: (LocalHttpRequest) -> LocalHttpResponse,
        block: suspend (baseUrl: String, port: Int) -> Unit
    ) {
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
                        val sslSock = sslContextRef.get().socketFactory.createSocket(
                            rawClient,
                            rawClient.inetAddress.hostAddress,
                            rawClient.port,
                            true
                        ) as SSLSocket
                        sslSock.useClientMode = false
                        sslSock.soTimeout = 10_000
                        sslSock.use { sock ->
                            sock.startHandshake()
                            val req = readHttpRequest(BufferedInputStream(sock.inputStream)) ?: return@execute
                            val resp = try {
                                handler(req)
                            } catch (e: Exception) {
                                LocalHttpResponse(500, """{"error":"${e.message}"}""")
                            }
                            val bodyBytes = resp.body.toByteArray(Charsets.UTF_8)
                            val sb = StringBuilder()
                            sb.append("HTTP/1.1 ").append(resp.status).append(" OK\r\n")
                            sb.append("Content-Type: application/json; charset=utf-8\r\n")
                            sb.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
                            sb.append("Connection: close\r\n")
                            resp.headers.forEach { (k, v) -> sb.append(k).append(": ").append(v).append("\r\n") }
                            sb.append("\r\n")
                            val out = sock.outputStream
                            out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
                            out.write(bodyBytes)
                            out.flush()
                        }
                    } catch (_: Exception) {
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

    @Test
    fun test_23_lan_tls_session_tofu_host_port_isolation_and_router_profile_pin_wiring() = runTest {
        LanTlsPinning.clearObservedPins()
        val ctxRef1 = AtomicReference(testSslContext)
        val ctxRef2 = AtomicReference(secondTestSslContext)

        withSwitchableLocalHttpsServer(
            sslContextRef = ctxRef1,
            handler = { LocalHttpResponse(200, """{"servers":"1.1.1.1"}""") }
        ) { baseUrl1, port1 ->
            // 1. First-contact automatic session TOFU succeeds when allowSelfSignedLan=true and pinnedCertSha256=""
            val firstConnect = MikroTikRestClient.fetchDnsServers(
                baseUrl1, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = ""
            )
            assertTrue("First-contact session TOFU should succeed: $firstConnect", firstConnect.isSuccess)
            val shaA = LanTlsPinning.lastObservedCertSha256("127.0.0.1", port1)
            assertNotNull("Observed SHA-256 must be recorded per host:port", shaA)
            assertEquals(64, shaA!!.length)
            assertEquals(shaA, MikroTikRestClient.lastObservedCertSha256("127.0.0.1", port1))

            // 2. Subsequent connect with same cert & empty pinnedCertSha256 succeeds
            val repeatConnect = MikroTikRestClient.fetchDnsServers(
                baseUrl1, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = ""
            )
            assertTrue("Repeat connect with matching session TOFU cert should succeed: $repeatConnect", repeatConnect.isSuccess)

            // 3. Swap cert on the SAME host:port (MITM simulation) -> automatic session TOFU MUST reject even when pinnedCertSha256 == ""!
            ctxRef1.set(secondTestSslContext)
            val mitmConnect = MikroTikRestClient.fetchDnsServers(
                baseUrl1, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = ""
            )
            assertTrue("Changed cert on same host:port MUST be rejected by automatic session TOFU!", mitmConnect.isFailure)
            val errMsg = mitmConnect.exceptionOrNull()?.let { ex ->
                generateSequence<Throwable>(ex) { it.cause }.joinToString(" | ") { it.message.orEmpty() }
            }.orEmpty()
            assertTrue(
                "MITM rejection should mention TLS MITM / SHA-256 change, got: $errMsg",
                errMsg.contains("TLS MITM suspected", ignoreCase = true) || errMsg.contains("SHA-256", ignoreCase = true)
            )
            assertEquals(
                "Rejected MITM cert MUST NOT overwrite existing session TOFU pin for $port1",
                shaA,
                LanTlsPinning.lastObservedCertSha256("127.0.0.1", port1)
            )

            // 4. Distinct port on the SAME host maintains an independent pin!
            withSwitchableLocalHttpsServer(
                sslContextRef = ctxRef2,
                handler = { LocalHttpResponse(200, """{"ok":true}""") }
            ) { baseUrl2, port2 ->
                assertNotEquals(port1, port2)
                val port2Connect = MikroTikRestClient.fetchDnsServers(
                    baseUrl2, "admin", "pw", allowSelfSignedLan = true, pinnedCertSha256 = ""
                )
                assertTrue("Distinct port on same host with different cert must succeed cleanly: $port2Connect", port2Connect.isSuccess)
                val shaB = LanTlsPinning.lastObservedCertSha256("127.0.0.1", port2)
                assertNotNull(shaB)
                assertNotEquals("Two distinct self-signed certs must have different SHA-256", shaA, shaB)
                assertEquals("Port 1 pin must remain untouched after port 2 TOFU", shaA, LanTlsPinning.lastObservedCertSha256("127.0.0.1", port1))

                // 5. RouterProfile.pinnedCertSha256 is wired through RouterAutomationEngine into MikroTikRestClient
                val blockAction = AiRouterAction(
                    id = "act-pin-1",
                    target = RouterCommandTarget.MIKROTIK_BLOCK_IP,
                    action = "ADD",
                    payload = "203.0.113.55",
                    description = "Block test IP",
                    riskLevel = CommandRiskLevel.SAFE
                )
                val mismatchedRouter = RouterProfile(
                    id = "rtr-pin-bad",
                    name = "TestMK",
                    connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
                    urlOrHost = baseUrl2,
                    port = port2,
                    username = "admin",
                    password = "pw",
                    allowSelfSignedLan = true,
                    pinnedCertSha256 = shaA
                )
                val badPinRes = RouterAutomationEngine.executeAction(blockAction, mismatchedRouter)
                assertTrue("RouterProfile with mismatched pinnedCertSha256 MUST fail closed!", badPinRes.isFailure)

                val matchedRouter = mismatchedRouter.copy(id = "rtr-pin-ok", pinnedCertSha256 = shaB!!)
                val goodPinRes = RouterAutomationEngine.executeAction(blockAction, matchedRouter)
                assertTrue("RouterProfile with matching pinnedCertSha256 must succeed: $goodPinRes", goodPinRes.isSuccess)
            }

            // 6. Explicit allowChangedPin=true permits deliberate re-pinning on port1
            val retrustCtx = LanTlsPinning.createSslContextIfNeeded(
                host = "127.0.0.1",
                allowSelfSignedLan = true,
                pinnedCertSha256 = "",
                port = port1,
                allowChangedPin = true
            )!!
            val retrustSock = retrustCtx.first.socketFactory.createSocket("127.0.0.1", port1) as SSLSocket
            retrustSock.use { sock ->
                sock.soTimeout = 5_000
                sock.startHandshake()
            }
            val updatedPin = LanTlsPinning.lastObservedCertSha256("127.0.0.1", port1)
            assertNotNull(updatedPin)
            assertNotEquals("Explicit allowChangedPin=true must update the stored host:port pin", shaA, updatedPin)
        }
    }
}
