package com.lanwan.sentinel

import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.engine.lan.DeviceFingerprintEngine
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.LanDiscoveryEngine
import com.lanwan.sentinel.engine.lan.MeshNetworkAnalyzer
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.lan.PortVulnerabilityScanner
import com.lanwan.sentinel.engine.lan.UpnpIgdAuditor
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * Superpowers Task 4 TDD Suite:
 * Locks in fixes for LAN/WAN, Mesh/SmartTV, Forensics, Vuln & Wi-Fi Spectrum algorithms
 * (C1-C7, Important #1-#11, Minor #1-#9).
 */
class SuperpowersTask4LanWanMeshTest {

    // ==================== 1. WanMonitorEngine (C1 + Important #4 + Minor #5) ====================

    @Test
    fun t01_pingOnce_defaultDoesNotMaskIcmpFailureWithTcpFallback() = runBlocking {
        // Without /system/bin/ping on JVM (or ICMP blocked on device), default allowTcpFallback=false
        // MUST return -1L rather than falling back to TCP/InetAddress.isReachable on loopback!
        val rtt = WanMonitorEngine.pingOnce("127.0.0.1", timeoutSec = 1)
        assertEquals("ICMP failure must not be masked as reachable by default TCP/isReachable fallback", -1L, rtt)
    }

    // ==================== 2. DnsWhoisSubnetTools (C7 + Important #9 + Minor #6) ====================

    @Test
    fun t02_dnsDig_blankOrMalformedOrPortDomainDoesNotThrow() = runBlocking {
        val blankRes = DnsWhoisSubnetTools.dnsDig("", "A", "127.0.0.1", timeoutMs = 150)
        assertNotNull("Blank domain must return DnsDigResult with error instead of throwing", blankRes.error)

        val dotsRes = DnsWhoisSubnetTools.dnsDig("...", "A", "127.0.0.1", timeoutMs = 150)
        assertNotNull("Malformed dots-only domain must return DnsDigResult with error", dotsRes.error)

        val longLabelRes = DnsWhoisSubnetTools.dnsDig("${"a".repeat(64)}.example.com", "A", "127.0.0.1", timeoutMs = 150)
        assertNotNull("Overlong DNS label (>63B) must return error without throwing", longLabelRes.error)

        val withPort = DnsWhoisSubnetTools.dnsDig("https://example.com:8443/path", "A", "127.0.0.1", timeoutMs = 100)
        assertEquals("Port must be stripped cleanly from domain", "example.com", withPort.domain)
    }

    @Test
    fun t03_calculateSubnet_classD_classE_loopback_cgnat_reserved_areReachable() {
        val classD = DnsWhoisSubnetTools.calculateSubnet("224.0.0.1/24").getOrThrow()
        assertTrue("224.0.0.1 must be Multicast Class D, got: ${classD.addressClass}", classD.addressClass.contains("Multicast Class D"))

        val classE = DnsWhoisSubnetTools.calculateSubnet("240.0.0.1/24").getOrThrow()
        assertTrue("240.0.0.1 must be Reserved Class E, got: ${classE.addressClass}", classE.addressClass.contains("Reserved Class E"))

        val loopback = DnsWhoisSubnetTools.calculateSubnet("127.0.0.1/8").getOrThrow()
        assertTrue("127.0.0.1 must be Loopback, got: ${loopback.addressClass}", loopback.addressClass.contains("Loopback", ignoreCase = true))

        val cgnat = DnsWhoisSubnetTools.calculateSubnet("100.64.10.1/10").getOrThrow()
        assertTrue("100.64.10.1 must be CGNAT, got: ${cgnat.addressClass}", cgnat.addressClass.contains("CGNAT", ignoreCase = true))

        val zeroNet = DnsWhoisSubnetTools.calculateSubnet("0.0.0.1/8").getOrThrow()
        assertTrue("0.0.0.1 must be Reserved, got: ${zeroNet.addressClass}", zeroNet.addressClass.contains("Reserved", ignoreCase = true))

        val privateLan = DnsWhoisSubnetTools.calculateSubnet("192.168.1.10/24").getOrThrow()
        assertTrue("192.168.1.10 must be Private LAN, got: ${privateLan.addressClass}", privateLan.addressClass.contains("Private LAN", ignoreCase = true))
    }

    @Test
    fun t04_parseDnsDigResponse_txtMultiStringConcatenatesWithZeroSeparatorPerRfc7208() {
        // Multi-string SPF TXT record split across 2 character-strings:
        // "v=spf1 include:_spf." + "example.com ~all" -> must join with "" (NO inserted space!)
        val s1 = "v=spf1 include:_spf.".toByteArray(Charsets.UTF_8)
        val s2 = "example.com ~all".toByteArray(Charsets.UTF_8)
        val rdata = ByteArrayOutputStream().apply {
            write(s1.size); write(s1)
            write(s2.size); write(s2)
        }.toByteArray()

        val pkt = ByteArrayOutputStream().apply {
            // Header: ID=0x1122, Flags=0x8180, QD=0, AN=1, NS=0, AR=0
            write(byteArrayOf(0x11, 0x22, 0x81.toByte(), 0x80.toByte(), 0, 0, 0, 1, 0, 0, 0, 0))
            // Name: example.com
            write(byteArrayOf(7)); write("example".toByteArray())
            write(byteArrayOf(3)); write("com".toByteArray())
            write(0)
            // Type TXT(16), Class IN(1), TTL 300, RDLENGTH
            write(byteArrayOf(0, 16, 0, 1, 0, 0, 1, 44, (rdata.size ushr 8).toByte(), (rdata.size and 0xFF).toByte()))
            write(rdata)
        }.toByteArray()

        val res = DnsWhoisSubnetTools.parseDnsDigResponse("example.com", "TXT", "1.1.1.1", 10L, pkt)
        assertEquals(1, res.answers.size)
        assertEquals("v=spf1 include:_spf.example.com ~all", res.answers[0].value)
    }

    // ==================== 3. RTSP C2 + OuiDatabase + DeviceFingerprintEngine ====================

    @Test
    fun t05_rtspOptions200Ok_isNotClassifiedAsUnauthenticatedCameraFeed() {
        val optionsBanner = "RTSP/1.0 200 OK | CSeq: 1 | Public: OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY"
        val syn = DeviceFingerprintEngine.synthesizeIdentity(
            ip = "192.168.1.64",
            mac = "44:19:B6:11:22:33",
            isGateway = false,
            isLocalDevice = false,
            netbiosName = "",
            rdnsName = "",
            mdnsTokens = emptyList(),
            upnpMeta = null,
            onvifName = "",
            onvifHardware = "",
            httpIdentity = null,
            tlsIdentity = null,
            sshBanner = "",
            rtspBanner = optionsBanner,
            snmpIdentity = null,
            openPorts = listOf(PortVulnerabilityScanner.classifyOpenPort(554, optionsBanner)),
            baseServices = emptyList()
        )
        assertFalse(
            "RTSP OPTIONS 200 OK must NOT emit false unauthenticated camera stream CRITICAL fault",
            syn.detectedFaults.any { it.contains("không yêu cầu xác thực", ignoreCase = true) || it.contains("rò rỉ hình ảnh", ignoreCase = true) }
        )

        // Real DESCRIBE 200 OK with SDP (v=0 / m=video) MUST emit the unauth fault!
        val describeSdpBanner = "RTSP/1.0 200 OK | Content-Type: application/sdp | v=0 | m=video 0 RTP/AVP 96"
        val synUnauth = DeviceFingerprintEngine.synthesizeIdentity(
            ip = "192.168.1.64",
            mac = "44:19:B6:11:22:33",
            isGateway = false,
            isLocalDevice = false,
            netbiosName = "",
            rdnsName = "",
            mdnsTokens = emptyList(),
            upnpMeta = null,
            onvifName = "",
            onvifHardware = "",
            httpIdentity = null,
            tlsIdentity = null,
            sshBanner = "",
            rtspBanner = describeSdpBanner,
            snmpIdentity = null,
            openPorts = listOf(PortVulnerabilityScanner.classifyOpenPort(554, describeSdpBanner)),
            baseServices = emptyList()
        )
        assertTrue(
            "DESCRIBE 200 OK with SDP v=0/m=video MUST trigger unauthenticated camera feed fault",
            synUnauth.detectedFaults.any { it.contains("không yêu cầu xác thực", ignoreCase = true) }
        )
    }

    @Test
    fun t06_ouiDatabase_normalizesCiscoAndUnpaddedMacs_clearsLaaForAp_andAvoidsFalseClassifications() {
        // Cisco dot notation & unpadded octets
        assertEquals("00:0C:42:11:22:33", OuiDatabase.normalizeMac("000c.4211.2233"))
        assertEquals("00:0C:42:01:02:03", OuiDatabase.normalizeMac("0:c:42:1:2:3"))
        assertEquals("MikroTik", OuiDatabase.lookup("000c.4211.2233").first)
        assertEquals("MikroTik", OuiDatabase.lookup("0:c:42:1:2:3").first)

        // LAA virtual BSSID of TP-Link Deco (1C -> 1E) resolves to base OUI instead of generic random
        val (laaVendor, laaCat) = OuiDatabase.lookup("1E:61:B4:10:20:01")
        assertEquals("TP-Link Deco Mesh", laaVendor)
        assertEquals(DeviceCategory.MESH_NODE, laaCat)

        // MacBook with AirPlay port 7000 + _airplay._tcp MUST classify as PC_WORKSTATION (not SMART_TV_MEDIA or MOBILE!)
        val macCat = OuiDatabase.inferCategoryFromSignals(
            vendorCategory = DeviceCategory.MOBILE,
            openPorts = setOf(7000, 22),
            services = listOf("mDNS: MacBook-Pro, _airplay._tcp"),
            hostname = "MacBook-Pro-Admin",
            isGateway = false
        )
        assertEquals("MacBook with AirPlay 7000 must be PC_WORKSTATION", DeviceCategory.PC_WORKSTATION, macCat)

        // Node/Grafana/Django dev box on ports 3000 & 8000 MUST NOT classify as CAMERA_NVR or SMART_TV_MEDIA
        val devCat = OuiDatabase.inferCategoryFromSignals(
            vendorCategory = DeviceCategory.UNKNOWN,
            openPorts = setOf(3000, 8000),
            services = listOf("HTTP/8000: Title: Django Admin"),
            hostname = "dev-box",
            isGateway = false
        )
        assertNotEquals("Port 8000 must NOT force CAMERA_NVR", DeviceCategory.CAMERA_NVR, devCat)
        assertNotEquals("Port 3000 must NOT force SMART_TV_MEDIA", DeviceCategory.SMART_TV_MEDIA, devCat)

        // HTTP IoT device with "HTTP/80: Server: lighttpd" MUST NOT be misclassified as SERVER_NAS!
        val iotCat = OuiDatabase.inferCategoryFromSignals(
            vendorCategory = DeviceCategory.IOT,
            openPorts = setOf(80),
            services = listOf("HTTP/80: Server: lighttpd/1.4"),
            hostname = "smart-plug-01",
            isGateway = false
        )
        assertEquals("HTTP/80 Server header must NOT turn IoT device into SERVER_NAS", DeviceCategory.IOT, iotCat)

        // Synthesize with random LAA MAC + UPnP vendor: wire-verified vendor wins over "MAC Ngẫu nhiên"
        val synRandomMac = DeviceFingerprintEngine.synthesizeIdentity(
            ip = "192.168.1.80",
            mac = "AA:BB:CC:11:22:33", // 0xAA has LAA bit 0x02 set!
            isGateway = false,
            isLocalDevice = false,
            netbiosName = "",
            rdnsName = "",
            mdnsTokens = emptyList(),
            upnpMeta = DeviceFingerprintEngine.UpnpDeviceMeta("Living Room Lamp", "Philips Hue", "Bridge v2", "BSB002"),
            onvifName = "",
            onvifHardware = "",
            httpIdentity = DeviceFingerprintEngine.HttpIdentityResult(80, serverHeader = "lighttpd/1.4", title = "Hue Bridge"),
            tlsIdentity = null,
            sshBanner = "",
            rtspBanner = "",
            snmpIdentity = null,
            openPorts = listOf(PortVulnerabilityScanner.classifyOpenPort(80, "")),
            baseServices = emptyList()
        )
        assertEquals("Wire-verified UPnP manufacturer must win over MAC Ngẫu nhiên", "Philips Hue", synRandomMac.vendor)
        assertNotEquals("HTTP Server header must NOT turn Hue Bridge into SERVER_NAS", DeviceCategory.SERVER_NAS, synRandomMac.category)

        // Bare port 8000 must NOT force Hikvision vendor in synthesizeIdentity
        val synPort8000 = DeviceFingerprintEngine.synthesizeIdentity(
            ip = "192.168.1.90",
            mac = "",
            isGateway = false,
            isLocalDevice = false,
            netbiosName = "",
            rdnsName = "",
            mdnsTokens = emptyList(),
            upnpMeta = null,
            onvifName = "",
            onvifHardware = "",
            httpIdentity = DeviceFingerprintEngine.HttpIdentityResult(8000, serverHeader = "uvicorn", title = "FastAPI"),
            tlsIdentity = null,
            sshBanner = "",
            rtspBanner = "",
            snmpIdentity = null,
            openPorts = listOf(PortVulnerabilityScanner.classifyOpenPort(8000, "")),
            baseServices = emptyList()
        )
        assertNotEquals("Bare port 8000 must NOT label FastAPI as Hikvision", "Hikvision", synPort8000.vendor)
        assertNotEquals("Bare port 8000 must NOT label FastAPI as CAMERA_NVR", DeviceCategory.CAMERA_NVR, synPort8000.category)
    }

    @Test
    fun t07_mdnsParser_rejectsOver16QuestionsAndCycles_andPortScannerNeutralOn3000And8000() {
        // Packet claiming QDCOUNT = 20 -> must bail out cleanly with emptyList()
        val overQd = ByteArray(24)
        overQd[5] = 20 // qdCount = 20
        assertTrue("mDNS parser must bail out when qdCount > 16", DeviceFingerprintEngine.parseMdnsResponseNames(overQd, overQd.size).isEmpty())

        // Port scanner must NOT unconditionally label bare 3000/3001/8000 as LG webOS / Hikvision without banner
        val p3000 = PortVulnerabilityScanner.classifyOpenPort(3000, "")
        assertFalse("Bare 3000 without banner must not claim LG webOS", p3000.service.contains("LG webOS", ignoreCase = true))
        val p8000 = PortVulnerabilityScanner.classifyOpenPort(8000, "")
        assertFalse("Bare 8000 without banner must not claim Hikvision", p8000.service.contains("Hikvision", ignoreCase = true))

        // HTTP Basic auth detection includes ports 8899 and 9090
        val basic8899 = DeviceFingerprintEngine.parseHttpIdentityResponse(
            8899,
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Admin\"\r\n\r\n"
        )
        assertTrue("Port 8899 Basic auth must be flagged cleartext", basic8899?.usesCleartextBasicAuth == true)
        val basic9090 = DeviceFingerprintEngine.parseHttpIdentityResponse(
            9090,
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Cockpit\"\r\n\r\n"
        )
        assertTrue("Port 9090 Basic auth must be flagged cleartext", basic9090?.usesCleartextBasicAuth == true)
    }

    // ==================== 4. MeshNetworkAnalyzer & WifiSpectrumAnalyzer (C3, C6 + Important #10 + Minor #9) ====================

    @Test
    fun t08_meshClustering_3NodeSequentialDecoKit_stays3NodesWithSingleMainAndCleanSatelliteNumbers() {
        val localNet = LocalNetworkSnapshot(
            isConnected = true,
            localIp = "192.168.1.50",
            gatewayIp = "192.168.1.1",
            gatewayMac = "1C:61:B4:10:20:00",
            wifiSsid = "DecoHome",
            wifiBssid = "1C:61:B4:10:20:02",
            rssiDbm = -52,
            transportType = "WI-FI"
        )
        // Realistic 3-node TP-Link Deco factory kit with sequential MACs (stride 8)
        val aps = listOf(
            // Node 1 (Main)
            WifiApRecord("DecoHome", "1C:61:B4:10:20:01", "TP-Link Deco Mesh", -54, 2437, 6, "2.4 GHz", 20, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            WifiApRecord("DecoHome", "1C:61:B4:10:20:02", "TP-Link Deco Mesh", -52, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false, isCurrentAp = true),
            // Node 2 (Sat 1) — within delta 8 of Node 1!
            WifiApRecord("DecoHome", "1C:61:B4:10:20:09", "TP-Link Deco Mesh", -62, 2412, 1, "2.4 GHz", 20, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            WifiApRecord("DecoHome", "1C:61:B4:10:20:0A", "TP-Link Deco Mesh", -60, 5260, 52, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            // Node 3 (Sat 2) — within delta 8 of Node 2!
            WifiApRecord("DecoHome", "1C:61:B4:10:20:11", "TP-Link Deco Mesh", -70, 2462, 11, "2.4 GHz", 20, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            WifiApRecord("DecoHome", "1C:61:B4:10:20:12", "TP-Link Deco Mesh", -68, 5745, 149, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false)
        )
        val devices = listOf(
            NetworkDevice(ip = "192.168.1.1", mac = "1C:61:B4:10:20:00", hostname = "Deco-Main", vendor = "TP-Link Deco Mesh", category = DeviceCategory.ROUTER, isGateway = true, isOnline = true),
            NetworkDevice(ip = "192.168.1.2", mac = "1C:61:B4:10:20:08", hostname = "Deco-Tang2", vendor = "TP-Link Deco Mesh", category = DeviceCategory.MESH_NODE, isOnline = true),
            NetworkDevice(ip = "192.168.1.3", mac = "1C:61:B4:10:20:10", hostname = "Deco-Tang3", vendor = "TP-Link Deco Mesh", category = DeviceCategory.MESH_NODE, isOnline = true)
        )

        val report = MeshNetworkAnalyzer.analyzeMeshTopology(localNet, WifiScanSnapshot(accessPoints = aps), devices)
        assertTrue("3-node kit MUST be detected as Mesh", report.isMeshDetected)
        assertEquals("3-node sequential kit MUST cluster into 3 distinct nodes", 3, report.nodeCount)
        assertEquals("Exactly ONE node must be Node Chính", 1, report.nodes.count { it.role.startsWith("Node Chính") })
        assertTrue("Main Router must be sorted to index 0", report.nodes[0].role.startsWith("Node Chính"))
        assertEquals("192.168.1.1", report.nodes[0].matchedLanIp)
        assertEquals("Node Vệ tinh #1", report.nodes[1].role)
        assertEquals("Node Vệ tinh #2", report.nodes[2].role)
        assertEquals("Adjacent non-overlapping 80MHz blocks (CH36/52/149) and 2.4GHz CH1/6/11 must have 0 overlap", 0, report.backhaulOverlapCount)
    }

    @Test
    fun t09_meshEvilTwin_wpa2AlienOuiSingleBandNo11rFlagged_whileLaaSameBaseOuiNotFlagged() {
        val localNet = LocalNetworkSnapshot(
            isConnected = true,
            localIp = "192.168.1.50",
            gatewayIp = "192.168.1.1",
            gatewayMac = "1C:61:B4:10:20:00",
            wifiSsid = "CorpMesh",
            wifiBssid = "1C:61:B4:10:20:02",
            rssiDbm = -50,
            transportType = "WI-FI"
        )
        val aps = listOf(
            // Legitimate Main (universal OUI 1C:61:B4, dual-band + 802.11r)
            WifiApRecord("CorpMesh", "1C:61:B4:10:20:01", "TP-Link Deco Mesh", -52, 2412, 1, "2.4 GHz", 20, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            WifiApRecord("CorpMesh", "1C:61:B4:10:20:02", "TP-Link Deco Mesh", -50, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false, isCurrentAp = true),
            // Legitimate Satellite using LAA virtual BSSID (1E:61:B4 -> base OUI 1C:61:B4!)
            WifiApRecord("CorpMesh", "1E:61:B4:99:88:01", "TP-Link Deco Mesh", -60, 2437, 6, "2.4 GHz", 20, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            WifiApRecord("CorpMesh", "1E:61:B4:99:88:02", "TP-Link Deco Mesh", -58, 5745, 149, "5 GHz", 80, "[WPA2-PSK-CCMP][802.11R]", "WPA2-PSK", false),
            // WPA2 Evil Twin: alien OUI, single-band 2.4 GHz, no 802.11r/k/v (same WPA2 security!)
            WifiApRecord("CorpMesh", "DE:AD:BE:EF:11:22", "Không xác định", -45, 2462, 11, "2.4 GHz", 20, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false)
        )
        val report = MeshNetworkAnalyzer.analyzeMeshTopology(localNet, WifiScanSnapshot(accessPoints = aps), emptyList())
        assertEquals("WPA2 Evil Twin with alien OUI + single-band 2.4GHz + no 802.11r must be flagged", 1, report.rogueMeshCount)
        assertEquals("Legitimate Main + LAA Satellite must count as 2 valid nodes", 2, report.nodeCount)
        assertTrue(report.nodes.first { it.primaryBssid == "DE:AD:BE:EF:11:22" }.suspectedRogue)
        assertFalse(report.nodes.first { it.primaryBssid.startsWith("1E:61:B4") }.suspectedRogue)
    }

    @Test
    fun t10_wifiSpectrum_true5Ghz80MhzOverlapAndRecommendation_plus6GhzCh2AndOwe() {
        // 6 GHz Channel 2 (5935 MHz) & OWE Enhanced Open
        assertEquals("6 GHz" to 2, WifiSpectrumAnalyzer.frequencyToBandAndChannel(5935))
        val (oweLabel, oweInsecure) = WifiSpectrumAnalyzer.classifyWifiSecurity("[RSN-OWE-CCMP][ESS]")
        assertTrue("OWE must be labeled OWE (Enhanced Open), got: $oweLabel", oweLabel.contains("OWE", ignoreCase = true))
        assertFalse("OWE (Enhanced Open) must not be flagged insecure", oweInsecure)

        // Single 80 MHz AP on primary CH 36 (5180 MHz, covers 5170..5250 = CH 36, 40, 44, 48!)
        // Recommendation MUST NOT pick CH 40, 44, or 48 inside the 80 MHz spectrum!
        val ap80OnCh36 = WifiApRecord(
            ssid = "Neighbor5G", bssid = "AA:BB:CC:00:00:01", vendor = "TP-Link",
            rssiDbm = -45, frequencyMhz = 5180, channel = 36, band = "5 GHz",
            channelWidthMhz = 80, capabilities = "[WPA2-PSK-CCMP]", securitySummary = "WPA2-PSK", isInsecure = false
        )
        val (congestion, _, best5) = WifiSpectrumAnalyzer.analyzeChannelOverlap(listOf(ap80OnCh36))
        assertTrue("Recommended 5GHz channel must avoid CH 36..48 occupied by 80MHz AP (got CH $best5)", best5 >= 149)
        val ch48Info = congestion.firstOrNull { it.band == "5 GHz" && it.channel == 48 }
        if (ch48Info != null) {
            assertTrue("CH 48 must register overlap with 80MHz AP on CH 36", ch48Info.overlappingCount >= 1)
        }

        // MeshNetworkAnalyzer backhaul overlap: Node A on CH 36 (80 MHz -> 5170..5250) + Node B on CH 48 (20 MHz -> 5230..5250) MUST detect overlap!
        val meshAps = listOf(
            WifiApRecord("M5", "1C:61:B4:10:20:01", "TP-Link Deco Mesh", -50, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP]", "WPA2-PSK", false, isCurrentAp = true),
            WifiApRecord("M5", "1C:61:B4:99:88:01", "TP-Link Deco Mesh", -52, 5240, 48, "5 GHz", 20, "[WPA2-PSK-CCMP]", "WPA2-PSK", false)
        )
        val overlapReport = MeshNetworkAnalyzer.analyzeMeshTopology(
            LocalNetworkSnapshot(isConnected = true, transportType = "WI-FI", wifiSsid = "M5", wifiBssid = "1C:61:B4:10:20:01"),
            WifiScanSnapshot(accessPoints = meshAps),
            emptyList()
        )
        assertEquals("CH 36 (80 MHz) and CH 48 (20 MHz) share 5230..5250 MHz and MUST count as 1 overlap", 1, overlapReport.backhaulOverlapCount)
    }

    // ==================== 5. NetworkContextManager (C5 + Minor #3) ====================

    @Test
    fun t11_networkContext_survivesSnmpDropAndCertRenewalOnL2Match_andIsolatesLocationOffCafe() {
        val homeProfile = NetworkProfile(
            id = "prof-home",
            name = "Home Wi-Fi",
            transportType = "WI-FI",
            ssid = "MyHome_5G",
            bssid = "AA:BB:CC:11:22:33",
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            gatewayMac = "AA:BB:CC:11:22:00",
            dnsSignature = "192.168.1.1",
            lastPublicIp = "113.161.10.5",
            wanIpPrefix = "113.161.0.0/16",
            ispAsn = "AS45899",
            gatewayVendor = "MikroTik",
            gatewayModel = "MikroTik RB4011",
            gatewayHardwareSig = "mikrotik|mikrotik rb4011|routeros 7.14",
            gatewayCertThumbprint = "11112222333344445555666677778888"
        )
        val homeSnap = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            wifiSsid = "MyHome_5G",
            wifiBssid = "AA:BB:CC:11:22:33",
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            gatewayMac = "AA:BB:CC:11:22:00",
            dnsServers = listOf("192.168.1.1")
        )

        // 1) Transient SNMP drop changes compositeHardwareId -> MUST NOT hard-veto Home profile!
        val snmpDroppedSig = GatewayHardwareSignature(
            gatewayIp = "192.168.1.1",
            vendor = "MikroTik",
            modelHint = "MikroTik RB4011",
            tlsCertThumbprint = "11112222333344445555666677778888"
        )
        val matchAfterSnmpDrop = NetworkContextManager.findBestProfileForNetwork(
            listOf(homeProfile), homeSnap, "113.161.99.88", "AS45899", snmpDroppedSig
        )
        assertEquals("Home profile MUST survive a transient SNMP drop", "prof-home", matchAfterSnmpDrop?.id)

        // 2) Router TLS cert renewal while SSID + BSSID/gwMac still match -> MUST NOT hard-veto Home profile!
        val renewedCertSig = snmpDroppedSig.copy(tlsCertThumbprint = "fedcba9876543210fedcba9876543210")
        val matchAfterCertRenew = NetworkContextManager.findBestProfileForNetwork(
            listOf(homeProfile), homeSnap, "113.161.99.88", "AS45899", renewedCertSig
        )
        assertEquals("Home profile MUST survive router TLS cert renewal when L2 anchors match", "prof-home", matchAfterCertRenew?.id)

        // 3) Location-OFF Café isolation: same ISP ASN + DNS + 192.168.1.0/24 + generic HTTP modem sig (NO cert/MAC/SSID/exact IP)
        // MUST NOT cross MIN_MATCH_SCORE!
        val anonHomeProfile = NetworkProfile(
            id = "prof-anon-home",
            name = "Home VNPT",
            transportType = "WI-FI",
            networkKey = "wifi-anon|hw=vnpt technology|vnpt igate gw040|AS45899|192.168.1.0/24|192.168.1.1",
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            dnsSignature = "192.168.1.1",
            lastPublicIp = "113.161.10.5",
            wanIpPrefix = "113.161.0.0/16",
            ispAsn = "AS45899",
            gatewayVendor = "VNPT Technology",
            gatewayModel = "VNPT iGate GW040",
            gatewayHardwareSig = "vnpt technology|vnpt igate gw040"
        )
        val anonCafeSnap = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            dnsServers = listOf("192.168.1.1")
        )
        val genericOntSig = GatewayHardwareSignature(
            gatewayIp = "192.168.1.1",
            vendor = "VNPT Technology",
            modelHint = "VNPT iGate GW040"
        )
        // Case 3a: WAN IP not yet loaded -> generic ASN + DNS + CIDR + generic hwSig MUST NOT match Home!
        assertNull(
            "Location-OFF Café with only generic ASN+DNS+CIDR+hwSig must NOT falsely match Home profile",
            NetworkContextManager.findBestProfileForNetwork(listOf(anonHomeProfile), anonCafeSnap, "", "AS45899", genericOntSig)
        )
        // Case 3b: Different WAN IP on same VNPT /16 pool with same generic HTTP ONT model -> MUST NOT match Home!
        assertNull(
            "Location-OFF Café with different WAN IP and generic ONT model (no cert) must NOT match Home profile",
            NetworkContextManager.findBestProfileForNetwork(listOf(anonHomeProfile), anonCafeSnap, "113.161.88.99", "AS45899", genericOntSig)
        )
    }

    @Test
    fun t12_networkContext_minor3_unboundRouterIsolation_extractHostCaseAndIpv6_strictIpv4() {
        // Unbound legacy router must NOT match unrelated active profile via generic 192.168.1.1
        val unboundLegacy = RouterProfile(
            id = "rtr-legacy",
            name = "Legacy Home Router",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.1.1",
            networkProfileId = ""
        )
        val cafeSnap = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            localIp = "192.168.1.50",
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1"
        )
        assertNull(
            "Unbound legacy router must NOT be matched by generic 192.168.1.1 when an active profile exists",
            NetworkContextManager.matchRouterForNetwork(listOf(unboundLegacy), cafeSnap, activeProfileId = "prof-cafe")
        )

        // extractHost handles uppercase schemes & IPv6 literals
        assertEquals("192.168.1.1", NetworkContextManager.extractHost("HTTPS://192.168.1.1:8443/web"))
        assertEquals("fe80::1", NetworkContextManager.extractHost("https://[fe80::1]:8443/admin"))
        assertEquals("2001:db8::1", NetworkContextManager.extractHost("2001:db8::1"))

        // isValidIpv4 strictly rejects signed/octal IPv4 via PacketCodec.parseIpv4Bytes
        assertFalse(NetworkContextManager.isValidIpv4("+192.168.01.1"))
        assertFalse(NetworkContextManager.isValidIpv4("192.168.01.1"))
        assertTrue(NetworkContextManager.isValidIpv4("192.168.1.1"))
    }

    // ==================== 6. DeepNetworkForensicsEngine & UpnpIgdAuditor ====================

    @Test
    fun t13_forensics_bottleneckNotApplicableDns_and6GhzBand() {
        val gwGood = LayerLatencyMetric("GW", "192.168.1.1", 5, 0, 3.0, 2, 4, 1.0)
        val wanGood = LayerLatencyMetric("CF", "1.1.1.1", 5, 0, 18.0, 15, 21, 2.0)

        // -2L means localDns was blank (not queried) -> MUST NOT falsely report DNS_BOTTLENECK!
        val (originNotQueried, _) = DeepNetworkForensicsEngine.classifyBottleneck(
            isCellular = true,
            gatewayLatency = gwGood,
            cloudflareLatency = wanGood,
            googleLatency = wanGood,
            localDnsLookupMs = -2L,
            cloudflareDnsLookupMs = 20L,
            dnsHijack = false
        )
        assertEquals("Unqueried local DNS (-2L) must NOT trigger DNS_BOTTLENECK", BottleneckOrigin.HEALTHY, originNotQueried)

        // -1L means localDns WAS queried and timed out -> MUST report DNS_BOTTLENECK
        val (originTimeout, _) = DeepNetworkForensicsEngine.classifyBottleneck(
            isCellular = false,
            gatewayLatency = gwGood,
            cloudflareLatency = wanGood,
            googleLatency = wanGood,
            localDnsLookupMs = -1L,
            cloudflareDnsLookupMs = 20L,
            dnsHijack = false
        )
        assertEquals("Timed-out local DNS (-1L) MUST trigger DNS_BOTTLENECK", BottleneckOrigin.DNS_BOTTLENECK, originTimeout)

        // 6 GHz frequency (5955 MHz) must map to "6 GHz", NOT "5 GHz"
        val (_, summary6g) = DeepNetworkForensicsEngine.computeWifiContentionScore(
            LocalNetworkSnapshot(isConnected = true, transportType = "WI-FI", frequencyMhz = 5955, rssiDbm = -55),
            WifiScanSnapshot(
                accessPoints = listOf(
                    WifiApRecord("Other", "00:11:22:33:44:55", "Vendor", -60, 5180, 36, "5 GHz", 80, "[WPA2]", "WPA2-PSK", false)
                )
            )
        )
        assertTrue("6 GHz must be reported as 6 GHz, got: $summary6g", summary6g.contains("6 GHz"))
    }

    @Test
    fun t14_upnpIgd_wordBoundaryRiskAndStrictXmlTagMatch() {
        val campaignMap = UpnpPortMapping(45000, "UDP", "192.168.1.50", 45000, true, "campaign-game-sync", 3600)
        assertFalse("'campaign' must NOT falsely match 'cam' in isRiskyMapping", UpnpIgdAuditor.isRiskyMapping(campaignMap))

        val adblockMap = UpnpPortMapping(45001, "UDP", "192.168.1.50", 45001, true, "adblock-sync", 3600)
        assertFalse("'adblock' must NOT falsely match 'adb' in isRiskyMapping", UpnpIgdAuditor.isRiskyMapping(adblockMap))

        val realCamMap = UpnpPortMapping(45002, "TCP", "192.168.1.64", 45002, true, "Home_Cam_1", 0)
        assertTrue("'Home_Cam_1' MUST still be flagged risky", UpnpIgdAuditor.isRiskyMapping(realCamMap))

        val xmlWithPrefixCollision = "<NewExternalPortExtra>9999</NewExternalPortExtra><NewExternalPort>8080</NewExternalPort>"
        assertEquals("extractXmlTag must not match prefix-colliding tag name", "8080", UpnpIgdAuditor.extractXmlTag(xmlWithPrefixCollision, "NewExternalPort"))
    }

    // ==================== 7. Extracted Pure Helpers Coverage (C1, C4, C6, Important #1-#8, Minor #5-#6) ====================

    @Test
    fun t15_wanMonitor_tracerouteFooterBug_dnsIntegrity_sslIpv6AndFloorDiv_wanReset() {
        // C1: Timed-out hop with "ping statistics" footer MUST NOT false-reach target!
        val timeoutOutput = """
            PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

            --- 1.1.1.1 ping statistics ---
            1 packets transmitted, 0 received, 100% packet loss, time 0ms
        """.trimIndent()
        val (hop1, meta1) = WanMonitorEngine.parseTraceroutePingOutput(timeoutOutput, "1.1.1.1", 1005L)
        assertEquals("*", hop1)
        assertEquals(-1L, meta1.first)
        assertFalse("Footer containing target IP must NEVER set reached=true", meta1.second)

        // Intermediate hop Time to live exceeded -> hopIp extracted, reached=false
        val ttlExceededOutput = """
            PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
            From 192.168.1.1 icmp_seq=1 Time to live exceeded

            --- 1.1.1.1 ping statistics ---
            1 packets transmitted, 0 received, +1 errors, 100% packet loss, time 0ms
        """.trimIndent()
        val (hop2, meta2) = WanMonitorEngine.parseTraceroutePingOutput(ttlExceededOutput, "1.1.1.1", 4L)
        assertEquals("192.168.1.1", hop2)
        assertEquals(4L, meta2.first)
        assertFalse("Time to live exceeded must set reached=false", meta2.second)

        // Even if hopIp == targetIp on a Time to live exceeded line, reached MUST be false!
        val ttlExceededFromTarget = """
            PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
            From 1.1.1.1 icmp_seq=1 Time to live exceeded
            --- 1.1.1.1 ping statistics ---
        """.trimIndent()
        val (_, metaTargetTtl) = WanMonitorEngine.parseTraceroutePingOutput(ttlExceededFromTarget, "1.1.1.1", 12L)
        assertFalse("Time to live exceeded from targetIp must still be reached=false", metaTargetTtl.second)

        // Genuine ICMP Echo Reply -> reached=true with parsed RTT
        val echoReplyOutput = """
            PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
            64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=14.6 ms

            --- 1.1.1.1 ping statistics ---
            1 packets transmitted, 1 received, 0% packet loss, time 0ms
        """.trimIndent()
        val (hop3, meta3) = WanMonitorEngine.parseTraceroutePingOutput(echoReplyOutput, "1.1.1.1", 25L)
        assertEquals("1.1.1.1", hop3)
        assertEquals(14L, meta3.first)
        assertTrue("Genuine echo reply must set reached=true", meta3.second)

        // Important #4: verifyDnsIntegrity / evaluateDnsIntegrity when localDns returns empty -> MUST be false!
        val (localEmptyOk, localEmptyNote) = WanMonitorEngine.evaluateDnsIntegrity(
            cfAnswers = listOf("1.1.1.1", "1.0.0.1"),
            localDns = "192.168.1.1",
            localAnswers = emptyList(),
            localError = "TIMEOUT"
        )
        assertFalse("Empty localDns answer must NOT return true (DNS toàn vẹn)", localEmptyOk)
        assertTrue(localEmptyNote.contains("192.168.1.1"))

        val (noLocalOk, _) = WanMonitorEngine.evaluateDnsIntegrity(
            cfAnswers = listOf("1.1.1.1"),
            localDns = null,
            localAnswers = null
        )
        assertTrue("When no localDns queried and 1.1.1.1 matches, integrity is true", noLocalOk)

        // Minor #5: Bracketed IPv6 host/port parsing & Math.floorDiv expired cert (<24h ago -> -1, NOT 0!)
        assertEquals("2001:db8::1" to 8443, WanMonitorEngine.parseHostAndPort("https://[2001:db8::1]:8443/login"))
        assertEquals("::1" to 443, WanMonitorEngine.parseHostAndPort("[::1]"))
        assertEquals("2001:db8::1" to 443, WanMonitorEngine.parseHostAndPort("2001:db8::1"))
        val nowMs = 1_700_000_000_000L
        assertEquals(-1L, WanMonitorEngine.computeCertDaysRemaining(nowMs - 3_600_000L, nowMs))
        assertEquals(0L, WanMonitorEngine.computeCertDaysRemaining(nowMs + 3_600_000L, nowMs))

        // Important #4: fetchPublicWanInfo stale ISP reset across network switch or failure
        val oldWan = WanTelemetry(publicIp = "113.161.10.5", isp = "VNPT", asn = "AS45899", country = "VN", city = "Hanoi")
        val switchedWan = WanMonitorEngine.applyFallbackPublicIp(oldWan, "27.72.99.10")
        assertEquals("27.72.99.10", switchedWan.publicIp)
        assertEquals("—", switchedWan.isp)
        assertEquals("—", switchedWan.asn)
        assertEquals("—", switchedWan.country)
        assertEquals("—", switchedWan.city)

        val failedWan = WanMonitorEngine.applyFailedPublicWanInfo(oldWan)
        assertEquals("—", failedWan.isp)
        assertEquals("—", failedWan.asn)
        assertEquals("—", failedWan.country)
        assertEquals("—", failedWan.city)
    }

    @Test
    fun t16_dnsWhoisSubnet_whoisReferGuardAndMarkdownEscaping() {
        assertFalse(DnsWhoisSubnetTools.isSafeWhoisReferHost("127.0.0.1"))
        assertFalse(DnsWhoisSubnetTools.isSafeWhoisReferHost("192.168.1.1"))
        assertFalse(DnsWhoisSubnetTools.isSafeWhoisReferHost("10.0.0.1"))
        assertFalse(DnsWhoisSubnetTools.isSafeWhoisReferHost("100.64.0.1"))
        assertFalse(DnsWhoisSubnetTools.isSafeWhoisReferHost("::1"))
        assertFalse(DnsWhoisSubnetTools.isSafeWhoisReferHost("localhost"))
        assertFalse(DnsWhoisSubnetTools.isSafeWhoisReferHost("router.local"))
        assertTrue(DnsWhoisSubnetTools.isSafeWhoisReferHost("whois.verisign-grs.com"))

        assertEquals("Router \\| Home Floor 2", DnsWhoisSubnetTools.escapeMarkdownCell("Router | Home\nFloor 2"))
        val md = DnsWhoisSubnetTools.buildSecurityAuditMarkdown(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.10", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(),
            devices = listOf(NetworkDevice(ip = "192.168.1.50", hostname = "Evil|Host\nInject")),
            alerts = emptyList()
        )
        assertTrue("Pipe and newline inside table cell must be escaped", md.contains("Evil\\|Host Inject"))
    }

    @Test
    fun t17_lanDiscovery_gatewayAlwaysFirstOnWideSubnet_andMdnsSleepProxyAttribution_andSnmpReqIdGuard() {
        // Important #1: Gateway is ALWAYS index 0 even on /16 subnet where gateway is in another /24
        val hosts16 = LanDiscoveryEngine.computeScanHosts("10.10.50.10", prefixLength = 16, maxHosts = 512, gatewayIp = "10.10.0.1")
        assertEquals("Gateway MUST be placed first in scan targets on /16", "10.10.0.1", hosts16.first())
        assertTrue(hosts16.size <= 512)

        // Important #2: Bonjour Sleep Proxy mDNS A-record attribution maps tokens to A-record IP (192.168.1.77), NOT Sleep Proxy (192.168.1.50)!
        val mdnsPkt = ByteArrayOutputStream().apply {
            // Header: ID=0, Flags=0x8400, QD=0, AN=2, NS=0, AR=0
            write(byteArrayOf(0, 0, 0x84.toByte(), 0, 0, 0, 0, 2, 0, 0, 0, 0))
            // RR1: A record macbook-pro.local -> 192.168.1.77
            val h1 = "macbook-pro".toByteArray()
            val loc = "local".toByteArray()
            write(h1.size); write(h1); write(loc.size); write(loc); write(0)
            write(byteArrayOf(0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192.toByte(), 168.toByte(), 1, 77))
            // RR2: TXT record model=MacBookPro18,3
            write(h1.size); write(h1); write(loc.size); write(loc); write(0)
            val txt = "model=MacBookPro18,3".toByteArray()
            write(byteArrayOf(0, 16, 0, 1, 0, 0, 0, 120, 0, (txt.size + 1).toByte(), txt.size.toByte()))
            write(txt)
        }.toByteArray()
        val byIp = DeviceFingerprintEngine.parseMdnsResponseByIp(mdnsPkt, mdnsPkt.size, senderIp = "192.168.1.50")
        assertTrue("A-record IP 192.168.1.77 must receive HOST token", byIp["192.168.1.77"]?.contains("HOST:macbook-pro") == true)
        assertTrue("A-record IP 192.168.1.77 must receive MODEL token", byIp["192.168.1.77"]?.contains("MODEL:MacBookPro18,3") == true)
        assertNull("Sleep Proxy IP 192.168.1.50 must NOT receive MacBook's tokens", byIp["192.168.1.50"])

        // Important #2: SNMP quick identity rejects mismatched requestId & NoSuchObject exception values
        val oidBytes = com.lanwan.sentinel.engine.mgmt.SnmpClient.encodeOid("1.3.6.1.2.1.1.1.0")
        fun tlv(tag: Int, v: ByteArray): ByteArray = ByteArrayOutputStream().apply { write(tag); write(v.size); write(v) }.toByteArray()
        fun buildSnmpReply(reqIdByte: Byte, valTag: Int, valBytes: ByteArray): ByteArray {
            val vb = tlv(0x30, tlv(0x06, oidBytes) + tlv(valTag, valBytes))
            val pduBody = tlv(0x02, byteArrayOf(reqIdByte)) + tlv(0x02, byteArrayOf(0)) + tlv(0x02, byteArrayOf(0)) + tlv(0x30, vb)
            return tlv(0x30, tlv(0x02, byteArrayOf(1)) + tlv(0x04, "public".toByteArray()) + tlv(0xA2, pduBody))
        }
        val validReply = buildSnmpReply(0x2A, 0x04, "RouterOS RB4011".toByteArray())
        assertEquals("RouterOS RB4011", DeviceFingerprintEngine.extractSnmpQuickValue(validReply, expectedReqId = 0x2A))
        assertNull("Mismatched SNMP requestId must be rejected", DeviceFingerprintEngine.extractSnmpQuickValue(validReply, expectedReqId = 0x2B))
        val noSuchObjReply = buildSnmpReply(0x2A, 0x80, ByteArray(0))
        assertNull("SNMP NoSuchObject exception must be rejected", DeviceFingerprintEngine.extractSnmpQuickValue(noSuchObjReply, expectedReqId = 0x2A))
    }

    @Test
    fun t18_wifiSpectrum_centerFreq0OverlapAndNonOverlapAdjacent80MhzBlocks() {
        // Explicit centerFreq0Mhz field on WifiApRecord: CH 48 (5240 MHz, 80 MHz, centerFreq0=5210 -> [5170..5250])
        // vs CH 52 (5260 MHz, 80 MHz, centerFreq0=5290 -> [5250..5330]) -> ZERO overlap!
        val ap48 = WifiApRecord(
            "A", "AA:BB:CC:00:00:01", "Vendor", -50, 5240, 48, "5 GHz", 80, "[WPA2]", "WPA2-PSK", false,
            centerFreq0Mhz = 5210
        )
        val ap52 = WifiApRecord(
            "B", "AA:BB:CC:00:00:02", "Vendor", -50, 5260, 52, "5 GHz", 80, "[WPA2]", "WPA2-PSK", false,
            centerFreq0Mhz = 5290
        )
        assertFalse(
            "Adjacent 80MHz blocks [5170..5250] and [5250..5330] must NOT overlap",
            WifiSpectrumAnalyzer.intervalsOverlap(
                WifiSpectrumAnalyzer.rfSpectrumIntervals(ap48),
                WifiSpectrumAnalyzer.rfSpectrumIntervals(ap52)
            )
        )

        // 6 GHz 160 MHz AP on CH 1 (5955 MHz, centerFreq0=6025 -> [5945..6105]) vs CH 29 (6095 MHz, 20 MHz -> [6085..6105]) -> OVERLAPS!
        val ap6g160 = WifiApRecord(
            "G6A", "AA:BB:CC:00:01:01", "Vendor", -50, 5955, 1, "6 GHz", 160, "[WPA3]", "WPA3 (Mạnh)", false,
            centerFreq0Mhz = 6025
        )
        val ap6g20 = WifiApRecord(
            "G6B", "AA:BB:CC:00:01:02", "Vendor", -55, 6095, 29, "6 GHz", 20, "[WPA3]", "WPA3 (Mạnh)", false,
            centerFreq0Mhz = 6095
        )
        assertTrue(
            "6 GHz 160 MHz [5945..6105] MUST overlap CH 29 [6085..6105]",
            WifiSpectrumAnalyzer.intervalsOverlap(
                WifiSpectrumAnalyzer.rfSpectrumIntervals(ap6g160),
                WifiSpectrumAnalyzer.rfSpectrumIntervals(ap6g20)
            )
        )
    }

    @Test
    fun t19_localNetworkInfo_android12CallbackPrecedenceAndCellularInterfaceExclusion() {
        // C4: Callback WifiInfo (with FLAG_INCLUDE_LOCATION_INFO) MUST beat redacted caps.transportInfo!
        val ssid = com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider.resolveFirstValidSsid(
            "\"Office_5G\"", "<unknown ssid>", "<unknown ssid>"
        )
        assertEquals("Office_5G", ssid)
        val bssid = com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider.resolveFirstValidBssid(
            "aa:bb:cc:11:22:33", "02:00:00:00:00:00", "00:00:00:00:00:00"
        )
        assertEquals("AA:BB:CC:11:22:33", bssid)

        // Important #8: Cellular / tunnel / dummy interfaces MUST be excluded from findLanInterface
        for (bad in listOf("tun0", "rmnet_data0", "ccmni0", "v4-rmnet0", "pdp0", "svnet0", "wwan0", "clat4", "dummy0", "epdg0", "ipsec0")) {
            assertTrue("Interface $bad must be excluded from LAN fallback", com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider.isExcludedLanInterfaceName(bad))
        }
        assertFalse(com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider.isExcludedLanInterfaceName("wlan0"))
        assertFalse(com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider.isExcludedLanInterfaceName("eth0"))
    }

    @Test
    fun t20_forensics_pppoeMtu1492_andIpv6InterfaceFilter() {
        // Important #5: Vietnamese FTTH PPPoE MTU 1492 (1472 fails, 1464 succeeds) MUST report mtuProbeOk=true!
        val (pppoeOk, pppoeNote) = DeepNetworkForensicsEngine.classifyPathMtu(mtu1472Ok = false, mtu1300Ok = true, mtu1464Ok = true)
        assertTrue("PPPoE MTU 1492 (1464 DF ok) MUST NOT flag MTU fault", pppoeOk)
        assertTrue("Note must identify PPPoE MTU 1492 chuẩn, got: $pppoeNote", pppoeNote.contains("PPPoE MTU 1492 chuẩn"))

        // True fragmentation: both 1472 and 1464 fail, 1300 succeeds -> MUST flag false!
        val (fragOk, _) = DeepNetworkForensicsEngine.classifyPathMtu(mtu1472Ok = false, mtu1300Ok = true, mtu1464Ok = false)
        assertFalse("Real MTU fragmentation (1464 fails, 1300 ok) MUST flag false", fragOk)

        // Important #5: Dual-SIM VoLTE cellular IPv6 must NOT trigger IPv6 VPN leak when active interface is wlan0!
        val filtered = DeepNetworkForensicsEngine.filterIpv6Interfaces(
            entries = listOf(
                "rmnet_data0" to "2402:800:6300::1234",
                "ccmni0" to "2405:4802::abcd",
                "wlan0" to "fe80::1"
            ),
            activeInterfaceName = "wlan0"
        )
        val (v6Active, v6Warn) = DeepNetworkForensicsEngine.classifyIpv6DualStack(filtered, vpnRunning = true)
        assertFalse("Cellular VoLTE IPv6 must be ignored when active interface is wlan0", v6Active)
        assertTrue("No false IPv6 leak warning on IPv4-only wlan0", v6Warn.isEmpty())
    }

    @Test
    fun t21_activeExploitAuditor_envHtmlReject_localLanNotOnt_ftpMultiline_rfbNegotiate() {
        // Important #6: HTML 200 OK catch-all page mentioning SECRET/API_KEY must NOT trigger /.env leak!
        val htmlCatchAll = "<!doctype html><html><head><title>App</title></head><body><script>const API_KEY = 'demo';</script></body></html>"
        assertFalse("HTML SPA catch-all must NOT match /.env leak", com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.isRealEnvLeakBody(htmlCatchAll))

        val realEnv = "APP_ENV=production\nAPP_KEY=base64:AbCdEf1234567890=\nDB_PASSWORD=supersecret\n"
        assertTrue("Real .env assignment MUST trigger /.env leak", com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.isRealEnvLeakBody(realEnv))

        // Important #6: Normal local LAN host at 192.168.1.254 on 192.168.1.0/24 must NOT be probed as hidden upstream ONT!
        val localNet = LocalNetworkSnapshot(
            isConnected = true, transportType = "WI-FI",
            localIp = "192.168.1.50", prefixLength = 24,
            subnetCidr = "192.168.1.0/24", gatewayIp = "192.168.1.1"
        )
        val ontCandidates = com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.selectUpstreamModemCandidates(localNet, "")
        assertFalse("192.168.1.254 is on local LAN /24 and must NOT be an upstream ONT candidate", ontCandidates.containsKey("192.168.1.254"))
        assertTrue("192.168.100.1 is off-subnet and SHOULD remain an upstream ONT candidate", ontCandidates.containsKey("192.168.100.1"))

        // Important #6: RFC 959 multi-line FTP reply must consume until "220 " (not stop on line 2!)
        val multiLineFtp = "220-Welcome to Enterprise NAS\r\nAuthorized users only\r\nAll sessions logged\r\n220 Ready for login.\r\n331 Password required\r\n"
        val br = java.io.BufferedReader(java.io.StringReader(multiLineFtp))
        val greeting = com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.readFtpReply(br)
        assertEquals("220 Ready for login.", greeting)
        val nextReply = com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.readFtpReply(br)
        assertEquals("331 Password required", nextReply)

        // Important #6: VNC RFB version negotiation handles <= 3.6 as 3.3, 3.7 as 3.7, >= 3.8 as 3.8
        assertEquals("RFB 003.003\n" to true, com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.negotiateRfbVersion("RFB 003.005"))
        assertEquals("RFB 003.003\n" to true, com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.negotiateRfbVersion("RFB 003.006"))
        assertEquals("RFB 003.007\n" to false, com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.negotiateRfbVersion("RFB 003.007"))
        assertEquals("RFB 003.008\n" to false, com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.negotiateRfbVersion("RFB 003.008"))
        assertEquals("RFB 003.008\n" to false, com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor.negotiateRfbVersion("RFB 003.009"))
    }

    @Test
    fun t22_upnpIgd_rejectsNonGatewayLanSpoofLocations() {
        // Important #7: Gateway IGD audit MUST strictly filter locations to URL(loc).host == gatewayIp
        val locs = listOf(
            "http://192.168.1.99:5000/fake-igd.xml",
            "http://192.168.1.1:1900/rootDesc.xml",
            "http://127.0.0.1:5000/loopback.xml",
            "http://8.8.8.8:80/evil.xml"
        )
        val filtered = UpnpIgdAuditor.filterGatewayIgdLocations(locs, gatewayIp = "192.168.1.1")
        assertEquals(listOf("http://192.168.1.1:1900/rootDesc.xml"), filtered)
    }

    // ==================== 8. Task 4 Review Round 1 Regression Tests (5 Important Fixes) ====================

    @Test
    fun t23_rtspBanner_prependsDescribeMarkerAgainstTruncation_andUsesStrict401StatusRegex() {
        // Defect #1a: Long OPTIONS headers (>105 chars) must NEVER truncate off the DESCRIBE SDP marker!
        val longOptions = "RTSP/1.0 200 OK | CSeq: 1 | Server: Hikvision-Embedded-RTSP-Server/5.7.12 | Date: Mon, 07 Dec 2026 12:00:00 GMT | Public: OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN"
        val marker = "DESCRIBE 200 OK SDP (v=0/m=video)"
        val combined = DeviceFingerprintEngine.combineRtspProbeBanner(longOptions, marker, maxLen = 140)
        assertTrue("Long OPTIONS headers must NOT truncate off DESCRIBE 200 OK SDP marker: $combined", DeviceFingerprintEngine.isConfirmedUnauthRtspBanner(combined))

        // Defect #1b: Unrelated "401" digits (e.g. Content-Length: 401 or timestamp) must NOT suppress real unauth RTSP 200 OK + SDP!
        val unauthWithContentLen401 = "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: 401\r\n\r\nv=0\r\nm=video 0 RTP/AVP 96"
        assertTrue("Content-Length: 401 must NOT falsely suppress RTSP 200 OK + SDP", DeviceFingerprintEngine.isConfirmedUnauthRtspBanner(unauthWithContentLen401))

        // Genuine RTSP/1.0 401 Unauthorized status MUST still be rejected!
        val real401 = "RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Digest realm=\"cam\"\r\n"
        assertFalse("RTSP/1.0 401 Unauthorized must NOT be flagged unauth", DeviceFingerprintEngine.isConfirmedUnauthRtspBanner(real401))
    }

    @Test
    fun t24_whoisQueryNormalization_preservesIpv6Literals() {
        // Defect #3: IPv6 WHOIS queries must NOT be truncated at the first colon!
        assertEquals("2001:4860:4860::8888", DnsWhoisSubnetTools.normalizeWhoisQuery("2001:4860:4860::8888"))
        assertEquals("2001:4860:4860::8888", DnsWhoisSubnetTools.normalizeWhoisQuery("https://[2001:4860:4860::8888]:443/path"))
        assertEquals("example.com", DnsWhoisSubnetTools.normalizeWhoisQuery("https://example.com:8443/login"))
        assertEquals("8.8.8.8", DnsWhoisSubnetTools.normalizeWhoisQuery("8.8.8.8:53"))
    }

    @Test
    fun t25_wifiSpectrum_zeroOrInvalidBeaconTimestampsDoNotOverflowToLongMaxValue() {
        // Defect #4: When all ScanResult.timestamp <= 0L, age must be null (NEVER Long.MAX_VALUE / 9223372036854775s!)
        val ageNull = WifiSpectrumAnalyzer.computeNewestBeaconAgeMs(listOf(0L, -5L, 0L), nowBootUs = 10_000_000L)
        assertNull("All non-positive timestamps must yield null age, not Long.MAX_VALUE", ageNull)

        val (isStaleFreshTrigger, noteFreshTrigger) = WifiSpectrumAnalyzer.evaluateScanStaleness(
            triggerAccepted = true,
            receiverRegistered = true,
            scanCallbackUpdated = true,
            newestBeaconAgeMs = ageNull,
            apCount = 5,
            insecureCount = 1
        )
        assertFalse("Fresh scan with missing platform timestamps must not overflow to stale", isStaleFreshTrigger)
        assertFalse("Status note must NEVER contain Long.MAX_VALUE seconds", noteFreshTrigger.contains("922337"))

        val (isStaleThrottled, noteThrottled) = WifiSpectrumAnalyzer.evaluateScanStaleness(
            triggerAccepted = false,
            receiverRegistered = true,
            scanCallbackUpdated = false,
            newestBeaconAgeMs = ageNull,
            apCount = 5,
            insecureCount = 1
        )
        assertTrue("Throttled startScan() must still mark stale", isStaleThrottled)
        assertFalse("Throttled note with unknown age must omit bogus tuổi string", noteThrottled.contains("tuổi"))

        // Valid recent timestamp -> computes real age cleanly
        val ageValid = WifiSpectrumAnalyzer.computeNewestBeaconAgeMs(listOf(0L, 9_500_000L), nowBootUs = 10_000_000L)
        assertEquals(500L, ageValid)
    }

    @Test
    fun t26_airPlay7000_macBookAirTunesIsNotMisclassifiedAsAppleTv_whileRealAppleTvMatches() {
        // Defect #5: macOS AirPlay Receiver responds `Server: AirTunes/740.25.1` on port 7000 -> MUST NOT become Apple TV!
        val macAirTunesHeader = DeviceFingerprintEngine.HttpIdentityResult(
            port = 7000,
            serverHeader = "AirTunes/740.25.1"
        )
        val bareAirTunes = DeviceFingerprintEngine.parseAirPlay7000Identity(
            httpIdentity = macAirTunesHeader,
            infoBody = ""
        )
        assertNull("Bare AirTunes header without AppleTV model confirmation must NOT classify as Apple TV", bareAirTunes)

        val macBookInfo = DeviceFingerprintEngine.parseAirPlay7000Identity(
            httpIdentity = macAirTunesHeader,
            infoBody = "bplist00...model_MacBookPro18,3...osBuildVersion..."
        )
        assertNull("MacBookPro /info payload must NOT classify as Apple TV", macBookInfo)

        val macWithWorkstationHints = DeviceFingerprintEngine.parseAirPlay7000Identity(
            httpIdentity = macAirTunesHeader,
            infoBody = "AppleTV",
            workstationHints = "MacBook-Pro-Admin SSH-2.0-OpenSSH_9.6"
        )
        assertNull("Workstation hints (MacBook/SSH) must block Apple TV SmartTV attribution", macWithWorkstationHints)

        // Genuine Apple TV with explicit AppleTV model in /info and no workstation hints MUST match!
        val realAppleTv = DeviceFingerprintEngine.parseAirPlay7000Identity(
            httpIdentity = macAirTunesHeader,
            infoBody = "bplist00...model_AppleTV14,1...name_Living Room Apple TV..."
        )
        assertNotNull("Genuine AppleTV14,1 /info payload MUST be identified as Apple TV", realAppleTv)
        assertEquals("Apple", realAppleTv!!.vendor)
        assertTrue(realAppleTv.osHint.contains("tvOS", ignoreCase = true))
    }

    @Test
    fun t27_deviceFingerprintEngine_multicastSocketAssignsRefBeforeBindAndJoin() {
        // Defect #2 regression check: verify source hygiene on probeMdns (mcastSock assigned before bind/joinGroup)
        // AND verify parseMdnsResponseByIp still works cleanly on valid packet
        val probeSrc = java.io.File("src/main/java/com/lanwan/sentinel/engine/lan/DeviceFingerprintEngine.kt")
            .takeIf { it.exists() }
            ?: java.io.File("app/src/main/java/com/lanwan/sentinel/engine/lan/DeviceFingerprintEngine.kt")
        assertTrue("DeviceFingerprintEngine.kt must be readable", probeSrc.exists())
        val src = probeSrc.readText()
        val mcastIdx = src.indexOf("mcastSock = ms")
        val bindIdx = src.indexOf("ms.bind(InetSocketAddress(5353))")
        assertTrue("mcastSock must be assigned BEFORE bind() so joinGroup failure closes the bound socket!", mcastIdx in 1 until bindIdx)
    }
}

