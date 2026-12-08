package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.data.InMemoryTofuPinStore
import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.engine.mgmt.LanTlsPinning
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.SshClientManager
import com.lanwan.sentinel.engine.mgmt.WakeOnLanSender
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.security.KeyStore
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/**
 * NetSentinel OS v3.0.0 Task 4 TDD Suite:
 * - Important #8: OpenWrt UCI allowlist restrictions
 * - C4 / Review Focus #3: Persistent per-profile SSH & LAN TLS TOFU isolation
 * - Important #13: mW-domain SINR Wi-Fi 6/6E/7 planner, QBSS IE 11, MLE MLD-MAC, 6 GHz PSC & 320-2
 * - Mesh multi-octet / MLE clustering & DSATUR non-overlapping graph coloring
 * - Bayesian device identity fusion + M18 early-termination HTTP/RTSP banner reader
 * - D4 exact RFB readFully across chunked TCP streams
 * - WoL directed subnet broadcast + wake verify & UPnP SOAP DeletePortMapping
 * - M17 LAN NetworkInterface multicast helper, NIO Selector prober, mDNS AAAA & virtual DNS exclusion
 */
class LanWifiRouterHardeningV3Test {

    companion object {
        private fun createTestSslContext(alias: String): SSLContext {
            val keystoreFile = File.createTempFile("netsentinel-task4-tls-$alias-", ".p12").apply {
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

        private val certContextA: SSLContext by lazy { createTestSslContext("router-a") }
        private val certContextB: SSLContext by lazy { createTestSslContext("router-b") }
    }

    @Test
    fun openWrtUciAllowlistBlocksWifiPassphraseEncryptionNoneAndLanLockout() = runTest {
        val blockedCommands = listOf(
            "uci set wireless.@wifi-iface[0].key=12345678",
            "uci set wireless.@wifi-iface[0].key='SuperSecret123' && uci commit wireless",
            "uci set wireless.default_radio0.psk=\"12345678\"",
            "uci set wireless.@wifi-iface[0].encryption=none",
            "uci set wireless.@wifi-iface[0].encryption='none' && uci commit wireless && wifi reload",
            "uci set firewall.@defaults[0].input=ACCEPT",
            "uci set firewall.@defaults[0].input='ACCEPT' && uci commit",
            "uci set firewall.@zone[1].input='ACCEPT' && uci commit firewall",
            "uci set network.lan.ipaddr=10.99.99.1",
            "uci set network.lan.netmask='255.255.0.0' && uci commit network",
            "uci set dropbear.@dropbear[0].Interface='wan'",
            "uci set uhttpd.main.listen_http='0.0.0.0:80'"
        )
        val dummySshRouter = RouterProfile(
            id = "r-openwrt",
            name = "OpenWrt Lab",
            connectorType = RouterConnectorType.SSH_CLI,
            urlOrHost = "192.168.1.1",
            port = 22
        )
        for (cmd in blockedCommands) {
            assertFalse(
                "Unsafe OpenWrt UCI command MUST be rejected: $cmd",
                RouterAutomationEngine.isAllowlistedSshAdminCommand(cmd)
            )
            assertEquals(
                "classifySafety MUST classify unsafe OpenWrt UCI as BLOCKED: $cmd",
                CommandRiskLevel.BLOCKED,
                RouterAutomationEngine.classifySafety(RouterCommandTarget.SSH_CLI, "EXEC", cmd).first
            )
            val forged = AiRouterAction(
                id = "act-uci-forged",
                target = RouterCommandTarget.SSH_CLI,
                action = "EXEC",
                payload = cmd,
                description = "Forged UCI",
                riskLevel = CommandRiskLevel.SAFE
            )
            val execRes = RouterAutomationEngine.executeAction(forged, dummySshRouter)
            assertTrue("executeAction MUST fail closed for blocked UCI: $cmd", execRes.isFailure)
            assertTrue(
                "executeAction MUST fail with SecurityException: $cmd",
                execRes.exceptionOrNull() is SecurityException
            )
        }

        // Valid defensive hardening MUST remain allowlisted
        val allowedHardening = listOf(
            "uci set firewall.@defaults[0].input='REJECT' && uci commit",
            "uci set firewall.@zone[1].masq='1' && uci commit firewall && /etc/init.d/firewall reload",
            "uci set wireless.radio0.disabled='0' && uci commit wireless && wifi reload"
        )
        for (okCmd in allowedHardening) {
            assertTrue(
                "Safe OpenWrt hardening command MUST remain allowlisted: $okCmd",
                RouterAutomationEngine.isAllowlistedSshAdminCommand(okCmd)
            )
        }
    }

    @Test
    fun sshAndTlsTofuIsolateAcrossProfilesWithSameRouterIp() = runTest {
        val pinStore = InMemoryTofuPinStore()
        val fpHome = SshClientManager.computeHostKeySha256("router-home-ed25519".toByteArray())
        val fpOffice = SshClientManager.computeHostKeySha256("router-office-ed25519".toByteArray())
        val fpEvil = SshClientManager.computeHostKeySha256("mitm-attacker-key".toByteArray())

        // 1. SSH TOFU isolation across profiles sharing 192.168.1.1:22
        val homeFirst = SshClientManager.verifyHostKey(
            host = "192.168.1.1",
            port = 22,
            fingerprintSha256 = fpHome,
            networkProfileId = "profile-home",
            pinStore = pinStore
        )
        assertTrue(homeFirst is SshClientManager.HostKeyCheckResult.Trusted && homeFirst.firstSeen)

        val officeFirst = SshClientManager.verifyHostKey(
            host = "192.168.1.1",
            port = 22,
            fingerprintSha256 = fpOffice,
            networkProfileId = "profile-office",
            pinStore = pinStore
        )
        assertTrue(
            "Same gateway IP on Profile B MUST pin independently without MITM lockout",
            officeFirst is SshClientManager.HostKeyCheckResult.Trusted && officeFirst.firstSeen
        )

        val homeRepeat = SshClientManager.verifyHostKey("192.168.1.1", 22, fpHome, networkProfileId = "profile-home", pinStore = pinStore)
        assertTrue(homeRepeat is SshClientManager.HostKeyCheckResult.Trusted && !homeRepeat.firstSeen)
        val officeRepeat = SshClientManager.verifyHostKey("192.168.1.1", 22, fpOffice, networkProfileId = "profile-office", pinStore = pinStore)
        assertTrue(officeRepeat is SshClientManager.HostKeyCheckResult.Trusted && !officeRepeat.firstSeen)

        // Same-profile key change WITHOUT allowChangedHostKey MUST reject and keep original pin
        val homeMitm = SshClientManager.verifyHostKey(
            host = "192.168.1.1",
            port = 22,
            fingerprintSha256 = fpEvil,
            networkProfileId = "profile-home",
            allowChangedHostKey = false,
            pinStore = pinStore
        )
        assertTrue("Changed SSH key on same profile MUST be rejected", homeMitm is SshClientManager.HostKeyCheckResult.Mismatch)
        assertEquals(fpHome, SshClientManager.getPinnedHostKey("192.168.1.1", 22, "profile-home", pinStore))

        // Explicit allowChangedHostKey = true updates ONLY profile-home without touching profile-office
        val homeRetrust = SshClientManager.verifyHostKey(
            host = "192.168.1.1",
            port = 22,
            fingerprintSha256 = fpEvil,
            networkProfileId = "profile-home",
            allowChangedHostKey = true,
            pinStore = pinStore
        )
        assertTrue(homeRetrust is SshClientManager.HostKeyCheckResult.Trusted)
        assertEquals(fpEvil, SshClientManager.getPinnedHostKey("192.168.1.1", 22, "profile-home", pinStore))
        assertEquals(fpOffice, SshClientManager.getPinnedHostKey("192.168.1.1", 22, "profile-office", pinStore))

        val verifier = SshClientManager.StoreBackedTofuHostKeyVerifier(pinStore, "profile-home")
        assertEquals(fpEvil, verifier.getPinnedFingerprint("192.168.1.1", 22))
        assertTrue(verifier.verifyAndPin("192.168.1.1", 22, fpEvil) is SshClientManager.HostKeyCheckResult.Trusted)

        // 2. LAN TLS TOFU isolation across profiles on a live switchable HTTPS server at identical 127.0.0.1:port
        val ctxRef = AtomicReference(certContextA)
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val running = AtomicBoolean(true)
        val executor = Executors.newCachedThreadPool()
        val acceptThread = Thread {
            while (running.get()) {
                try {
                    val raw = server.accept()
                    executor.execute {
                        try {
                            val activeCtx = ctxRef.get()
                            val ssl = activeCtx.socketFactory.createSocket(
                                raw,
                                raw.inetAddress.hostAddress,
                                raw.port,
                                true
                            ) as SSLSocket
                            ssl.useClientMode = false
                            ssl.use { s ->
                                s.soTimeout = 3000
                                s.startHandshake()
                            }
                        } catch (_: Exception) {
                            runCatching { raw.close() }
                        }
                    }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            // Profile A connects to Cert A
            val sslA = LanTlsPinning.createSslContextIfNeeded(
                host = "127.0.0.1",
                allowSelfSignedLan = true,
                port = port,
                networkProfileId = "profile-home",
                pinStore = pinStore
            )!!.first
            (sslA.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use { s ->
                s.soTimeout = 3000
                s.startHandshake()
            }
            val pinA = LanTlsPinning.lastObservedCertSha256("127.0.0.1", port, "profile-home", pinStore)
            assertNotNull(pinA)

            // Switch server to Cert B (simulating roaming to Office router on identical IP:port)
            ctxRef.set(certContextB)

            // Profile B connects to SAME IP:port with Cert B -> MUST succeed cleanly!
            val sslB = LanTlsPinning.createSslContextIfNeeded(
                host = "127.0.0.1",
                allowSelfSignedLan = true,
                port = port,
                networkProfileId = "profile-office",
                pinStore = pinStore
            )!!.first
            (sslB.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use { s ->
                s.soTimeout = 3000
                s.startHandshake()
            }
            val pinB = LanTlsPinning.lastObservedCertSha256("127.0.0.1", port, "profile-office", pinStore)
            assertNotNull(pinB)
            assertNotEquals("Distinct router certs MUST produce distinct SHA-256 pins", pinA, pinB)

            // Profile A connecting to Cert B WITHOUT allowChangedPin MUST fail closed!
            val sslAMitm = LanTlsPinning.createSslContextIfNeeded(
                host = "127.0.0.1",
                allowSelfSignedLan = true,
                port = port,
                allowChangedPin = false,
                networkProfileId = "profile-home",
                pinStore = pinStore
            )!!.first
            val mitmFailed = runCatching {
                (sslAMitm.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use { s ->
                    s.soTimeout = 3000
                    s.startHandshake()
                }
            }.isFailure
            assertTrue("Changed TLS cert on same profile MUST reject without allowChangedPin=true", mitmFailed)
            assertEquals(pinA, LanTlsPinning.lastObservedCertSha256("127.0.0.1", port, "profile-home", pinStore))

            // Profile A with explicit allowChangedPin=true updates pin cleanly
            val sslARetrust = LanTlsPinning.createSslContextIfNeeded(
                host = "127.0.0.1",
                allowSelfSignedLan = true,
                port = port,
                allowChangedPin = true,
                networkProfileId = "profile-home",
                pinStore = pinStore
            )!!.first
            (sslARetrust.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use { s ->
                s.soTimeout = 3000
                s.startHandshake()
            }
            assertEquals(pinB, LanTlsPinning.lastObservedCertSha256("127.0.0.1", port, "profile-home", pinStore))
            assertEquals(pinB, LanTlsPinning.lastObservedCertSha256("127.0.0.1", port, "profile-office", pinStore))
        } finally {
            running.set(false)
            runCatching { server.close() }
            executor.shutdownNow()
            acceptThread.join(500)
        }
    }

    @Test
    fun wifiAnalyzerUsesMwDomainSinrQbssLoadIe11And6GhzPsc320Grids() {
        // 1. Linear mW SINR: 1 strong AP at -42 dBm on CH 1 MUST outweigh 5 distant APs at -90 dBm on CH 6!
        val aps24 = mutableListOf(
            WifiApRecord("LoudWall", "AA:BB:CC:00:01:01", "Vendor", -42, 2412, 1, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false),
            WifiApRecord("LoudWall11", "AA:BB:CC:00:01:02", "Vendor", -42, 2462, 11, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false)
        )
        for (i in 1..5) {
            aps24 += WifiApRecord("Far$i", "AA:BB:CC:00:02:0$i", "Vendor", -90, 2437, 6, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false)
        }
        val plan24 = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(aps24, band = "2.4 GHz", widthMhz = 20)
        assertEquals("5 distant -90 dBm APs on CH 6 MUST beat single -42 dBm APs on CH 1 & CH 11", 6, plan24.recommendedChannel)
        val ch1Score = plan24.candidates.first { it.channel == 1 }
        val ch6Score = plan24.candidates.first { it.channel == 6 }
        assertTrue("CH 1 interference in mW must far exceed CH 6", ch1Score.interferenceMw > ch6Score.interferenceMw * 1000.0)

        // 2. centerFreq1Mhz fix: width 80 MHz with stale non-zero centerFreq1Mhz MUST NOT emit 80+80 intervals
        val ap80StaleCenter1 = WifiApRecord(
            "Stale80", "AA:BB:CC:00:03:01", "Vendor", -55, 5180, 36, "5 GHz", 80, "[WPA2]", "WPA2-PSK", false,
            centerFreq0Mhz = 5210, centerFreq1Mhz = 5290
        )
        assertEquals(listOf(5170..5250), WifiSpectrumAnalyzer.rfSpectrumIntervals(ap80StaleCenter1))

        val ap80Plus80 = ap80StaleCenter1.copy(channelWidthMhz = 160, centerFreq1Mhz = 5775)
        assertEquals(
            listOf(5170..5250, 5735..5815),
            WifiSpectrumAnalyzer.rfSpectrumIntervals(ap80Plus80)
        )

        // 3. QBSS Load IE 11 parser: stationCount=12 (0x0C, 0x00), util=128 (0x80 -> 50%), availCap=0x0000
        val qbssBytes = byteArrayOf(0x0C, 0x00, 0x80.toByte(), 0x00, 0x00)
        val qbssParsed = WifiSpectrumAnalyzer.parseQbssLoadIe(qbssBytes)
        assertEquals(12 to 50, qbssParsed)
        assertNull(WifiSpectrumAnalyzer.parseQbssLoadIe(byteArrayOf(0x0C, 0x00)))

        // 4. Wi-Fi 7 MLE (ID 255 Ext 107) MLD MAC parser
        val mleBytes = byteArrayOf(
            107.toByte(), // Ext ID 107
            0x00, 0x00,   // Basic Multi-Link Control (type = 0)
            0x07,         // Common Info Length
            0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0x11, 0x22, 0x33
        )
        assertEquals("AA:BB:CC:11:22:33", WifiSpectrumAnalyzer.parseMleMldMac(mleBytes))

        // 5. 6 GHz PSC channels (5, 21, 37, ..., 213) & IEEE 802.11be 320-2 grid
        val pscSet = (0..13).map { 5 + it * 16 }.toSet()
        val plan6g80 = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(
            aps = listOf(
                WifiApRecord("6E_A", "AA:BB:CC:00:04:01", "Vendor", -45, 5975, 5, "6 GHz", 80, "[WPA3]", "WPA3 (Mạnh)", false, centerFreq0Mhz = 5985)
            ),
            band = "6 GHz",
            widthMhz = 80
        )
        assertTrue("6 GHz 80 MHz recommendation must be a PSC channel", plan6g80.recommendedChannel in pscSet)
        assertNotEquals(5, plan6g80.recommendedChannel)

        // Occupy all 320-1 blocks partially ([5945..6105], [6425..6585], [6585..6905]) leaving 320-2 [6105..6425] (center 6265) completely clean!
        val aps320 = listOf(
            WifiApRecord("G7_1", "AA:BB:CC:00:05:01", "Vendor", -44, 5975, 5, "6 GHz", 160, "[WPA3]", "WPA3 (Mạnh)", false, centerFreq0Mhz = 6025),
            WifiApRecord("G7_2", "AA:BB:CC:00:05:02", "Vendor", -44, 6455, 101, "6 GHz", 160, "[WPA3]", "WPA3 (Mạnh)", false, centerFreq0Mhz = 6505),
            WifiApRecord("G7_3", "AA:BB:CC:00:05:03", "Vendor", -44, 6615, 133, "6 GHz", 320, "[WPA3]", "WPA3 (Mạnh)", false, centerFreq0Mhz = 6745)
        )
        val plan320 = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(aps320, band = "6 GHz", widthMhz = 320)
        assertEquals("320-2", plan320.gridLabel)
        assertEquals(6265, plan320.recommendedCenterFreqMhz)
        assertEquals(6105, plan320.recommendedLowMhz)
        assertEquals(6425, plan320.recommendedHighMhz)
        assertTrue("320-2 primary recommendation must be PSC inside 6105..6425", plan320.recommendedChannel in setOf(37, 53, 69, 85))

        // 6. 5 GHz mild DFS penalty: clean UNII-1/3 beats DFS; congested UNII-1/3 yields to clean DFS; QBSS weights airtime
        val clean5g = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(emptyList(), band = "5 GHz", widthMhz = 80)
        assertTrue("Clean 5 GHz 80 MHz should prefer non-DFS (36 or 149)", clean5g.recommendedChannel in setOf(36, 149))

        val congestedNonDfs = listOf(
            WifiApRecord("U1", "AA:BB:CC:00:06:01", "Vendor", -42, 5180, 36, "5 GHz", 80, "[WPA2]", "WPA2-PSK", false, centerFreq0Mhz = 5210),
            WifiApRecord("U3", "AA:BB:CC:00:06:02", "Vendor", -42, 5745, 149, "5 GHz", 80, "[WPA2]", "WPA2-PSK", false, centerFreq0Mhz = 5775)
        )
        val dfsFallback = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(congestedNonDfs, band = "5 GHz", widthMhz = 80)
        assertTrue("Congested UNII-1/3 MUST fall back to clean DFS 80 MHz channel", dfsFallback.recommendedChannel in setOf(52, 100, 116, 132))

        val qbssAps = listOf(
            WifiApRecord("BusyCh1", "AA:BB:CC:00:07:01", "Vendor", -60, 2412, 1, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false, qbssUtilizationPct = 90),
            WifiApRecord("QuietCh6", "AA:BB:CC:00:07:02", "Vendor", -60, 2437, 6, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false, qbssUtilizationPct = 10),
            WifiApRecord("LoudCh11", "AA:BB:CC:00:07:03", "Vendor", -42, 2462, 11, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false)
        )
        val qbssPlan = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(qbssAps, band = "2.4 GHz", widthMhz = 20)
        assertEquals("QBSS 10% channel must beat equal-RSSI 90% channel", 6, qbssPlan.recommendedChannel)
    }

    @Test
    fun meshAnalyzerClustersMultiOctetVendorsAndDsaturAssignsNonOverlappingChannels() {
        // Node 1: Asus AiMesh with +16 step across 2.4G (:01) / 5G (:11) / 6G (:21)
        // Node 2: Wi-Fi 7 MLO node with unrelated BSSIDs linked by identical mleMldMac + 4th-octet Huawei/Cisco style step
        val aps = listOf(
            WifiApRecord("FlagshipMesh", "24:4B:FE:10:20:01", "ASUS ZenWiFi / AiMesh", -52, 2412, 1, "2.4 GHz", 20, "[WPA3][802.11R]", "WPA3 (Mạnh)", false),
            WifiApRecord("FlagshipMesh", "24:4B:FE:10:20:11", "ASUS ZenWiFi / AiMesh", -50, 5180, 36, "5 GHz", 80, "[WPA3][802.11R]", "WPA3 (Mạnh)", false, isCurrentAp = true),
            WifiApRecord("FlagshipMesh", "24:4B:FE:10:20:21", "ASUS ZenWiFi / AiMesh", -54, 5975, 5, "6 GHz", 160, "[WPA3][802.11R]", "WPA3 (Mạnh)", false),
            WifiApRecord("FlagshipMesh", "26:4B:FE:88:11:01", "ASUS ZenWiFi / AiMesh", -64, 2437, 6, "2.4 GHz", 20, "[WPA3][802.11R]", "WPA3 (Mạnh)", false, mleMldMac = "DE:CA:FF:00:00:02"),
            WifiApRecord("FlagshipMesh", "2E:4B:FE:99:22:09", "ASUS ZenWiFi / AiMesh", -62, 5745, 149, "5 GHz", 80, "[WPA3][802.11R]", "WPA3 (Mạnh)", false, mleMldMac = "DE:CA:FF:00:00:02")
        )
        val localNet = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            wifiSsid = "FlagshipMesh",
            wifiBssid = "24:4B:FE:10:20:11",
            gatewayIp = "192.168.1.1",
            gatewayMac = "24:4B:FE:10:20:00"
        )
        val report = MeshNetworkAnalyzer.analyzeMeshTopology(localNet, WifiScanSnapshot(accessPoints = aps), emptyList())
        assertTrue("Multi-node +16 + MLE cluster MUST be detected as Mesh", report.isMeshDetected)
        assertEquals("5 radios across 2 physical units MUST cluster into exactly 2 nodes", 2, report.nodeCount)
        assertEquals(3, report.nodes.first { it.primaryBssid.startsWith("24:4B:FE") }.radios.size)
        assertEquals(2, report.nodes.first { it.radios.any { r -> r.mleMldMac == "DE:CA:FF:00:00:02" } }.radios.size)

        // DSATUR coloring on a 3-node mesh triangle
        val triangleNodes = listOf(
            MeshNodeInfo(nodeId = "m1", label = "Main", vendor = "Asus", role = "Node Chính", primaryBssid = "24:4B:FE:10:20:11", bestRssiDbm = -48, bands = listOf("2.4 GHz", "5 GHz"), channels = listOf(1, 36)),
            MeshNodeInfo(nodeId = "m2", label = "Sat1", vendor = "Asus", role = "Node Vệ tinh #1", primaryBssid = "24:4B:FE:10:30:11", bestRssiDbm = -58, bands = listOf("2.4 GHz", "5 GHz"), channels = listOf(1, 36)),
            MeshNodeInfo(nodeId = "m3", label = "Sat2", vendor = "Asus", role = "Node Vệ tinh #2", primaryBssid = "24:4B:FE:10:40:11", bestRssiDbm = -64, bands = listOf("2.4 GHz", "5 GHz"), channels = listOf(1, 36))
        )
        val plan5g = MeshNetworkAnalyzer.computeDsaturChannelPlan(triangleNodes, band = "5GHz")
        assertEquals(3, plan5g.size)
        assertEquals("3-node mesh triangle MUST receive 3 distinct non-overlapping 5 GHz channels", 3, plan5g.values.toSet().size)

        val plan24g = MeshNetworkAnalyzer.computeDsaturChannelPlan(triangleNodes, band = "2.4GHz")
        assertEquals(setOf(1, 6, 11), plan24g.values.toSet())
    }

    @Test
    fun bayesianFingerprintScoresSignalsWithConfidenceAndEarlyTerminatesHttpBanner() {
        // 1. MacBook with AirPlay port 7000 + SSH port 22 -> PC_WORKSTATION with high confidence
        val macRes = DeviceFingerprintEngine.scoreCategoryBayesian(
            ouiVendor = "Apple",
            openPorts = listOf(
                PortFinding(port = 22, service = "SSH"),
                PortFinding(port = 7000, service = "AirPlay")
            ),
            services = listOf("mDNS: _airplay._tcp", "mDNS: _ssh._tcp"),
            httpBanner = "Server: AirTunes/740.25.1",
            tlsOrg = "",
            hostname = "MacBook-Pro-Admin",
            isGateway = false
        )
        assertEquals(DeviceCategory.PC_WORKSTATION, macRes.category)
        assertTrue("Expected confidence >= 75, got ${macRes.confidence}", macRes.confidence >= 75)
        assertTrue("Evidence list must be non-empty", macRes.evidence.isNotEmpty())

        // 2. ONVIF / Hikvision Camera
        val camRes = DeviceFingerprintEngine.scoreCategoryBayesian(
            ouiVendor = "Hikvision",
            openPorts = listOf(
                PortFinding(port = 80, service = "HTTP"),
                PortFinding(port = 554, service = "RTSP")
            ),
            services = listOf("ONVIF Camera (http://192.168.1.64/onvif/device_service)"),
            httpBanner = "Server: DNVRS-Webs | Title: Hikvision IPC",
            tlsOrg = "Hikvision",
            hostname = "IPC-Gate-01",
            isGateway = false
        )
        assertEquals(DeviceCategory.CAMERA_NVR, camRes.category)
        assertTrue("Expected confidence >= 85, got ${camRes.confidence}", camRes.confidence >= 85)

        // 3. Mesh AP node
        val meshRes = DeviceFingerprintEngine.scoreCategoryBayesian(
            ouiVendor = "TP-Link Deco Mesh",
            openPorts = listOf(PortFinding(port = 80, service = "HTTP")),
            services = listOf("802.11r Mesh Node"),
            httpBanner = "Title: Deco X50 Mesh",
            tlsOrg = "",
            hostname = "Deco-Tang2",
            isGateway = false
        )
        assertEquals(DeviceCategory.MESH_NODE, meshRes.category)
        assertTrue(meshRes.confidence >= 75)

        // 3b. Unknown device with no signals stays UNKNOWN with low confidence; IoT with lighttpd Server header stays IOT
        val unknownRes = DeviceFingerprintEngine.scoreCategoryBayesian(
            ouiVendor = "Không xác định",
            openPorts = listOf(PortFinding(port = 80, service = "HTTP")),
            services = emptyList(),
            httpBanner = "",
            tlsOrg = "",
            hostname = "",
            isGateway = false
        )
        assertEquals(DeviceCategory.UNKNOWN, unknownRes.category)
        assertTrue("Expected low confidence <= 45 for unknown device, got ${unknownRes.confidence}", unknownRes.confidence <= 45)

        val iotLighttpdRes = DeviceFingerprintEngine.scoreCategoryBayesian(
            ouiVendor = "Philips Hue",
            openPorts = listOf(PortFinding(port = 80, service = "HTTP")),
            services = listOf("HTTP/80: Server: lighttpd/1.4"),
            httpBanner = "Server: lighttpd/1.4 | Title: Hue Bridge",
            tlsOrg = "",
            hostname = "Philips-hue",
            isGateway = false
        )
        assertNotEquals(DeviceCategory.SERVER_NAS, iotLighttpdRes.category)

        // 4. Early termination on </title> without waiting for EOF (M18)
        runBlocking {
            val pipedIn = PipedInputStream()
            val pipedOut = PipedOutputStream(pipedIn)
            val writerJob = launch(Dispatchers.IO) {
                pipedOut.write(
                    "HTTP/1.1 200 OK\r\nServer: MikroTik\r\n\r\n<html><head><title>RouterOS</title></head><body>waiting_forever"
                        .toByteArray(Charsets.ISO_8859_1)
                )
                pipedOut.flush()
                // Intentionally DO NOT close pipedOut -> simulates Keep-Alive hang!
            }
            val banner = withTimeout(500L) {
                DeviceFingerprintEngine.readBannerEarlyTerminate(pipedIn, maxBytes = 4096)
            }
            assertTrue("Banner must contain <title>RouterOS</title>", banner.contains("<title>RouterOS</title>"))
            writerJob.cancel()
            runCatching { pipedOut.close() }
            runCatching { pipedIn.close() }
        }

        // 5. Early termination on \r\n\r\n for RTSP / header-only HTTP without waiting for EOF
        runBlocking {
            val pipedIn = PipedInputStream()
            val pipedOut = PipedOutputStream(pipedIn)
            pipedOut.write("RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
            pipedOut.flush()
            val rtspBanner = withTimeout(500L) {
                DeviceFingerprintEngine.readBannerEarlyTerminate(pipedIn, maxBytes = 2048)
            }
            assertTrue(rtspBanner.contains("401 Unauthorized"))
            runCatching { pipedOut.close() }
            runCatching { pipedIn.close() }
        }
    }

    @Test
    fun rfbSecurityTypesReadHandlesSplitTcpChunks() {
        // Custom stream returning 1 byte per read() call (worst-case TCP segmentation)
        fun oneBytePerRead(data: ByteArray): InputStream = object : InputStream() {
            private var idx = 0
            override fun read(): Int = if (idx < data.size) data[idx++].toInt() and 0xFF else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (idx >= data.size) return -1
                if (len <= 0) return 0
                b[off] = data[idx++]
                return 1
            }
        }

        val fullRead = ActiveServiceExploitAuditor.readFully(oneBytePerRead(byteArrayOf(10, 20, 30, 40)), 4)
        assertArrayEquals(byteArrayOf(10, 20, 30, 40), fullRead)

        // RFB 3.8 security types: numTypes=3, types=[2 (VNC Auth), 16 (Tight), 1 (None)]
        val rfb38Payload = byteArrayOf(0x03, 0x02, 0x10, 0x01)
        val parsed38 = ActiveServiceExploitAuditor.readRfbSecurityTypes(oneBytePerRead(rfb38Payload), isRfb33 = false)
        assertEquals(listOf(2, 16, 1), parsed38)
        assertTrue("Security type 1 (None) MUST be recovered across 1-byte TCP chunks", 1 in parsed38)

        // RFB 3.3 security type: 4-byte big-endian int = 1 (None)
        val rfb33Payload = byteArrayOf(0x00, 0x00, 0x00, 0x01)
        val parsed33 = ActiveServiceExploitAuditor.readRfbSecurityTypes(oneBytePerRead(rfb33Payload), isRfb33 = true)
        assertEquals(listOf(1), parsed33)
    }

    @Test
    fun wolComputesDirectedSubnetBroadcastAndUpnpBuildsDeleteSoapEnvelope() = runTest {
        assertEquals("192.168.10.255", WakeOnLanSender.computeSubnetBroadcast("192.168.10.5/24"))
        assertEquals("10.20.255.255", WakeOnLanSender.computeSubnetBroadcast("10.20.30.40/16"))
        assertEquals("172.16.3.255", WakeOnLanSender.computeSubnetBroadcast("172.16.0.5/22"))
        assertEquals("255.255.255.255", WakeOnLanSender.computeSubnetBroadcast("invalid-cidr"))

        var verifiedIp = ""
        val wakeRes = WakeOnLanSender.sendAndVerifyWake(
            mac = "AA:BB:CC:11:22:33",
            subnetCidr = "192.168.10.5/24",
            targetIp = "192.168.10.50"
        ) { ip ->
            verifiedIp = ip
            true
        }
        assertTrue("sendAndVerifyWake should succeed: $wakeRes", wakeRes.isSuccess)
        assertEquals("192.168.10.50", verifiedIp)
        assertTrue(wakeRes.getOrNull().orEmpty().contains("192.168.10.255"))

        val soap = UpnpIgdAuditor.buildDeletePortMappingSoap(
            serviceType = "urn:schemas-upnp-org:service:WANIPConnection:1",
            externalPort = 3389,
            protocol = "tcp"
        )
        assertTrue(soap.contains("<u:DeletePortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"))
        assertTrue(soap.contains("<NewExternalPort>3389</NewExternalPort>"))
        assertTrue(soap.contains("<NewProtocol>TCP</NewProtocol>"))

        val publicReject = UpnpIgdAuditor.deletePortMapping(
            controlUrl = "http://8.8.8.8:5000/ctl",
            serviceType = "urn:schemas-upnp-org:service:WANIPConnection:1",
            externalPort = 3389,
            protocol = "TCP"
        )
        assertTrue("Public controlUrl MUST be rejected", publicReject.isFailure)

        val loopbackReject = UpnpIgdAuditor.deletePortMapping(
            controlUrl = "http://127.0.0.1:5000/ctl",
            serviceType = "urn:schemas-upnp-org:service:WANIPConnection:1",
            externalPort = 3389,
            protocol = "TCP"
        )
        assertTrue("Loopback controlUrl MUST be rejected", loopbackReject.isFailure)

        val badPortReject = UpnpIgdAuditor.deletePortMapping(
            controlUrl = "http://192.168.1.1:5000/ctl",
            serviceType = "urn:schemas-upnp-org:service:WANIPConnection:1",
            externalPort = 0,
            protocol = "TCP"
        )
        assertTrue("Invalid port 0 MUST be rejected", badPortReject.isFailure)
    }

    @Test
    fun nioSelectorLanProberVirtualDnsExclusionAndMdnsAaaaHarvest() = runTest {
        // 1. Task 3 dual-stack virtual DNS exclusion
        val mixedDns = listOf(
            "10.215.0.53",
            "fd00:215::53",
            "fd00:215:0:0:0:0:0:53",
            "10.215.0.2",
            "192.168.1.1",
            "1.1.1.1"
        )
        assertTrue(LocalNetworkInfoProvider.isVirtualVpnDnsIp("10.215.0.53"))
        assertTrue(LocalNetworkInfoProvider.isVirtualVpnDnsIp("fd00:215::53"))
        assertTrue(LocalNetworkInfoProvider.isVirtualVpnDnsIp("fd00:215:0:0:0:0:0:53"))
        assertTrue(LocalNetworkInfoProvider.isVirtualVpnDnsIp("10.215.0.2"))
        assertFalse(LocalNetworkInfoProvider.isVirtualVpnDnsIp("192.168.1.1"))
        assertEquals(listOf("192.168.1.1", "1.1.1.1"), LocalNetworkInfoProvider.filterLanDnsServers(mixedDns))
        assertEquals("192.168.1.1,1.1.1.1", NetworkContextManager.buildDnsSignature(mixedDns))

        // 2. Adaptive connect timeout scaled within [120..350] ms
        assertEquals(120, LanDiscoveryEngine.computeAdaptiveConnectTimeoutMs(0L).coerceAtMost(130).coerceAtLeast(120))
        assertTrue(LanDiscoveryEngine.computeAdaptiveConnectTimeoutMs(-1L) in 120..350)
        assertEquals(350, LanDiscoveryEngine.computeAdaptiveConnectTimeoutMs(100L))

        // 3. Single-Selector non-blocking TCP prober against real local ServerSocket
        ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")).use { srv ->
            val openPort = srv.localPort
            val results = LanDiscoveryEngine.probePortsNioSelector(
                targets = listOf("127.0.0.1" to openPort),
                maxConcurrent = 192,
                connectTimeoutMs = 250
            )
            val hits = results["127.0.0.1"].orEmpty()
            assertTrue("NIO Selector prober MUST detect open local port $openPort", hits.any { it.first == openPort })
        }

        // 4. mDNS AAAA record harvesting attaches IPv6 alongside IPv4 A record
        val mdnsPkt = ByteArrayOutputStream().apply {
            // Header: ID=0, Flags=0x8400, QD=0, AN=2, NS=0, AR=0
            write(byteArrayOf(0, 0, 0x84.toByte(), 0, 0, 0, 0, 2, 0, 0, 0, 0))
            val hostLabel = "nas-box".toByteArray()
            val localLabel = "local".toByteArray()
            // RR1: A record -> 192.168.1.40
            write(hostLabel.size); write(hostLabel); write(localLabel.size); write(localLabel); write(0)
            write(byteArrayOf(0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192.toByte(), 168.toByte(), 1, 40))
            // RR2: AAAA record (28) -> fe80::1234
            write(hostLabel.size); write(hostLabel); write(localLabel.size); write(localLabel); write(0)
            write(
                byteArrayOf(
                    0, 28, 0, 1, 0, 0, 0, 120, 0, 16,
                    0xFE.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0x12, 0x34
                )
            )
        }.toByteArray()
        val parsed = DeviceFingerprintEngine.parseMdnsResponseByIp(mdnsPkt, mdnsPkt.size, senderIp = "192.168.1.40")
        assertTrue(
            "mDNS AAAA record MUST attach IPV6:fe80::1234 to 192.168.1.40, got $parsed",
            parsed["192.168.1.40"]?.contains("IPV6:fe80::1234") == true
        )
    }

    @Test
    fun openWrtUciAllowlistBlocksShellQuotingBackslashAndPositionalBypasses() = runTest {
        val bypassCommands = listOf(
            "uci set wireless.@wifi-iface[0].encryption=n\\one",
            "uci set wireless.@wifi-iface[0].encryption='no''ne'",
            "uci set wireless.@wifi-iface[0].encryption=\"no\"\"ne\"",
            "uci set firewall.@defaults[0].input=A\\CCEPT",
            "uci set firewall.@defaults[0].input='ACC''EPT'",
            "uci set wireless.@wifi-iface[0].encryption='none'\\",
            "uci set firewall.@defaults[0].input='REJECT'\\",
            "uci set firewall.@defaults[0].input='REJECT' extra=arg",
            "uci set wireless.radio0.disabled=0 --force",
            "uci set wireless.radio0.disabled='0' wireless.@wifi-iface[0].encryption=none",
            "uci set wireless.@wifi-iface[0].encryption=' NONE '",
            "uci set firewall.@defaults[0].input=' ACCEPT '",
            "uci set network.@interface[1].ipaddr=10.99.99.1",
            "uci set network.@interface[0].netmask='255.255.0.0'",
            "uci set network.@interface[0].proto='dhcp'",
            "uci set network.@interface[0].disabled=1",
            "uci set network.lan.disabled=1",
            "uci set network.lan.disabled='1' && uci commit network"
        )
        val dummySshRouter = RouterProfile(
            id = "r-openwrt-bypass",
            name = "OpenWrt Lab",
            connectorType = RouterConnectorType.SSH_CLI,
            urlOrHost = "192.168.1.1",
            port = 22
        )
        for (cmd in bypassCommands) {
            assertFalse(
                "Bypass OpenWrt UCI command MUST be rejected: $cmd",
                RouterAutomationEngine.isAllowlistedSshAdminCommand(cmd)
            )
            assertEquals(
                "classifySafety MUST BLOCK OpenWrt bypass command: $cmd",
                CommandRiskLevel.BLOCKED,
                RouterAutomationEngine.classifySafety(RouterCommandTarget.SSH_CLI, "EXEC", cmd).first
            )
            val forged = AiRouterAction(
                id = "act-uci-bypass",
                target = RouterCommandTarget.SSH_CLI,
                action = "EXEC",
                payload = cmd,
                description = "Bypass UCI",
                riskLevel = CommandRiskLevel.SAFE
            )
            val execRes = RouterAutomationEngine.executeAction(forged, dummySshRouter)
            assertTrue("executeAction MUST fail closed for bypass UCI: $cmd", execRes.isFailure)
            assertTrue(execRes.exceptionOrNull() is SecurityException)
        }

        val validCommands = listOf(
            "uci set firewall.@defaults[0].input='REJECT' && uci commit",
            "uci set firewall.@zone[1].masq='1' && uci commit firewall && /etc/init.d/firewall reload",
            "uci set wireless.radio0.disabled='0' && uci commit wireless && wifi reload",
            "uci set dhcp.lan.leasetime=12h && uci commit dhcp"
        )
        for (ok in validCommands) {
            assertTrue("Valid OpenWrt hardening UCI MUST pass: $ok", RouterAutomationEngine.isAllowlistedSshAdminCommand(ok))
        }
    }

    @Test
    fun lanTlsPinningPreservesFirstSeenAvoidsWriteChurnAndIsolatesStores() = runTest {
        class CountingPinStore(private val delegate: TofuPinStore = InMemoryTofuPinStore()) : TofuPinStore by delegate {
            var saveTlsCalls: Int = 0
                private set

            override fun saveLanTlsPin(pin: LanTlsCertPin) {
                saveTlsCalls++
                delegate.saveLanTlsPin(pin)
            }
        }

        // (a) Repeat matching TOFU pins cause 0 extra saveLanTlsPin writes and preserve firstSeenMs
        val countingStoreA = CountingPinStore()
        val shaA = "a".repeat(64)
        assertTrue(
            LanTlsPinning.verifyAndPinCertSha256(
                host = "192.168.1.1",
                port = 443,
                actualSha256 = shaA,
                networkProfileId = "profile-home",
                pinStore = countingStoreA
            )
        )
        assertEquals(1, countingStoreA.saveTlsCalls)
        val firstSeen0 = countingStoreA.getLanTlsPin("profile-home", "192.168.1.1:443")!!.firstSeenMs

        Thread.sleep(20L)
        repeat(8) {
            assertTrue(
                LanTlsPinning.verifyAndPinCertSha256(
                    host = "192.168.1.1",
                    port = 443,
                    actualSha256 = shaA,
                    networkProfileId = "profile-home",
                    pinStore = countingStoreA
                )
            )
        }
        assertEquals("Matching repeat TOFU checks MUST cause 0 extra store writes", 1, countingStoreA.saveTlsCalls)
        assertEquals(
            "Matching repeat TOFU checks MUST preserve original firstSeenMs",
            firstSeen0,
            countingStoreA.getLanTlsPin("profile-home", "192.168.1.1:443")!!.firstSeenMs
        )

        // (a2) Explicit pinnedCertSha256 on TLS socket handshake also preserves firstSeenMs without write churn
        val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        val running = AtomicBoolean(true)
        val executor = Executors.newCachedThreadPool()
        val acceptThread = Thread {
            while (running.get()) {
                try {
                    val raw = server.accept()
                    executor.execute {
                        try {
                            val ssl = certContextA.socketFactory.createSocket(
                                raw, raw.inetAddress.hostAddress, raw.port, true
                            ) as SSLSocket
                            ssl.useClientMode = false
                            ssl.use { s ->
                                s.soTimeout = 3000
                                s.startHandshake()
                            }
                        } catch (_: Exception) {
                            runCatching { raw.close() }
                        }
                    }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val countingLiveStore = CountingPinStore()
            val tofuSsl = LanTlsPinning.createSslContextIfNeeded(
                host = "127.0.0.1",
                allowSelfSignedLan = true,
                port = port,
                networkProfileId = "live-prof",
                pinStore = countingLiveStore
            )!!.first
            (tofuSsl.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use { s ->
                s.soTimeout = 3000
                s.startHandshake()
            }
            assertEquals(1, countingLiveStore.saveTlsCalls)
            val livePin = LanTlsPinning.lastObservedCertSha256("127.0.0.1", port, "live-prof", countingLiveStore)!!
            val liveFirstSeen0 = countingLiveStore.getLanTlsPin("live-prof", "127.0.0.1:$port")!!.firstSeenMs

            Thread.sleep(20L)
            val explicitSsl = LanTlsPinning.createSslContextIfNeeded(
                host = "127.0.0.1",
                allowSelfSignedLan = true,
                pinnedCertSha256 = livePin,
                port = port,
                networkProfileId = "live-prof",
                pinStore = countingLiveStore
            )!!.first
            (explicitSsl.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use { s ->
                s.soTimeout = 3000
                s.startHandshake()
            }
            assertEquals("Explicit matching pinnedCertSha256 handshake MUST NOT rewrite stored pin", 1, countingLiveStore.saveTlsCalls)
            assertEquals(liveFirstSeen0, countingLiveStore.getLanTlsPin("live-prof", "127.0.0.1:$port")!!.firstSeenMs)
        } finally {
            running.set(false)
            runCatching { server.close() }
            executor.shutdownNow()
            acceptThread.join(500)
        }

        // (b) Separate InMemoryTofuPinStore instances MUST NOT leak pins via lastObservedCertSha256 or clearObservedPins
        val storeB = InMemoryTofuPinStore()
        assertNull(
            "Empty storeB MUST NOT observe storeA's pin via static cache",
            LanTlsPinning.lastObservedCertSha256("192.168.1.1", 443, "profile-home", storeB)
        )

        LanTlsPinning.clearObservedPins()
        val shaDefault = "d".repeat(64)
        assertTrue(LanTlsPinning.verifyAndPinCertSha256("10.10.10.1", 443, shaDefault))
        val customStore = InMemoryTofuPinStore()
        assertTrue(LanTlsPinning.verifyAndPinCertSha256("10.10.10.2", 443, "e".repeat(64), pinStore = customStore))
        LanTlsPinning.clearObservedPins(null, customStore)
        assertNull(
            "clearObservedPins(null, customStore) MUST clear customStore's default profile pin",
            LanTlsPinning.lastObservedCertSha256("10.10.10.2", 443, pinStore = customStore)
        )
        assertEquals(
            "clearObservedPins(null, customStore) MUST NOT wipe defaultPinStore",
            shaDefault,
            LanTlsPinning.lastObservedCertSha256("10.10.10.1", 443)
        )
        LanTlsPinning.clearObservedPins()
    }
}
