package com.lanwan.sentinel

import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.lan.DeviceFingerprintEngine
import com.lanwan.sentinel.engine.lan.MeshNetworkAnalyzer
import com.lanwan.sentinel.engine.lan.PortVulnerabilityScanner
import com.lanwan.sentinel.model.*
import org.junit.Assert.*
import org.junit.Test

/**
 * Exhaustive verification suite for v2.4.0 upgrades:
 * - Zero-Blindspot Smart TV / Streaming Box / Wi-Fi Mesh OUI, port & API fingerprinting
 * - Enterprise Wi-Fi Mesh Topology, Sticky Client, Backhaul Overlap, 802.11r/k/v & Rogue Mesh detection
 * - APEX AI ReAct live tool-call parser, control-tag stripping, 9-sensor coverage & Mesh/TV snapshot visibility
 */
class ApexMeshSmartTvAiTest {

    @Test
    fun `Smart TV and Wi-Fi Mesh OUI plus API fingerprinting identify devices accurately`() {
        val (tvVendor, tvCat) = OuiDatabase.lookup("24:4B:03:11:22:33")
        assertTrue(tvVendor.contains("Samsung", ignoreCase = true))
        assertEquals(DeviceCategory.SMART_TV_MEDIA, tvCat)

        val (meshVendor, meshCat) = OuiDatabase.lookup("1C:61:B4:AA:BB:CC")
        assertTrue(meshVendor.contains("Deco", ignoreCase = true))
        assertEquals(DeviceCategory.MESH_NODE, meshCat)

        val samsung = DeviceFingerprintEngine.parseSamsungTvJson(
            8001,
            """{"device":{"name":"TV Phong Khach 65","modelName":"QA65Q80C","OS":"Tizen 7.0"}}"""
        )
        assertNotNull(samsung)
        assertEquals("TV Phong Khach 65", samsung!!.friendlyName)
        assertEquals("QA65Q80C", samsung.modelName)
        assertTrue(samsung.osHint.contains("Tizen", ignoreCase = true))

        val cast = DeviceFingerprintEngine.parseGoogleCastJson(
            8008,
            """{"name":"Sony Bravia Living Room","model_name":"BRAVIA 4K VH2","cast_build_revision":"1.56"}"""
        )
        assertNotNull(cast)
        assertEquals("Sony Bravia Living Room", cast!!.friendlyName)
        assertEquals("BRAVIA 4K VH2", cast.modelName)

        val roku = DeviceFingerprintEngine.parseRokuXml(
            8060,
            "<device-info><user-device-name>Roku Bedroom</user-device-name><model-name>Roku Ultra</model-name><vendor-name>Roku</vendor-name></device-info>"
        )
        assertNotNull(roku)
        assertEquals("Roku Bedroom", roku!!.friendlyName)

        // Synthesize Android TV with ADB 5555 exposed -> must classify SMART_TV_MEDIA + CRITICAL ADB fault
        val adbPort = PortVulnerabilityScanner.classifyOpenPort(5555, "")
        val castPort = PortVulnerabilityScanner.classifyOpenPort(8008, "")
        val synth = DeviceFingerprintEngine.synthesizeIdentity(
            ip = "192.168.1.45",
            mac = "54:60:09:AA:BB:CC",
            isGateway = false,
            isLocalDevice = false,
            netbiosName = "",
            rdnsName = "",
            mdnsTokens = listOf("HOST:AndroidTV-Room", "MODEL:MiBox4"),
            upnpMeta = null,
            onvifName = "",
            onvifHardware = "",
            httpIdentity = null,
            tlsIdentity = null,
            sshBanner = "",
            rtspBanner = "",
            snmpIdentity = null,
            openPorts = listOf(castPort, adbPort),
            baseServices = emptyList(),
            smartTvIdentity = cast
        )
        assertEquals(DeviceCategory.SMART_TV_MEDIA, synth.category)
        assertEquals("Sony Bravia Living Room", synth.hostname)
        assertTrue(synth.detectedFaults.any { it.contains("5555") })
    }

    @Test
    fun `MeshNetworkAnalyzer clusters multi-band radios detects sticky client backhaul overlap and rogue mesh`() {
        val localNet = LocalNetworkSnapshot(
            isConnected = true,
            localIp = "192.168.1.50",
            gatewayIp = "192.168.1.1",
            gatewayMac = "1C:61:B4:10:20:00",
            wifiSsid = "HomeMesh_Pro",
            wifiBssid = "1C:61:B4:10:20:01",
            rssiDbm = -75,
            transportType = "WI-FI"
        )
        val aps = listOf(
            // Main Node (2.4GHz CH6 + 5GHz CH36, sequential MAC 01 & 02) — phone stuck here at -75 dBm!
            WifiApRecord("HomeMesh_Pro", "1C:61:B4:10:20:01", "TP-Link Deco Mesh", -75, 2437, 6, "2.4 GHz", 20, "[WPA2-PSK-CCMP][WI-FI 6/11AX][802.11R][802.11K][802.11V]", "WPA2-PSK", false, isCurrentAp = true),
            WifiApRecord("HomeMesh_Pro", "1C:61:B4:10:20:02", "TP-Link Deco Mesh", -76, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][WI-FI 6/11AX][802.11R]", "WPA2-PSK", false, isCurrentAp = false),
            // Satellite Node (stronger -48 dBm, ALSO on CH6 & CH36 -> co-channel backhaul overlap + sticky client!)
            WifiApRecord("HomeMesh_Pro", "1C:61:B4:99:88:01", "TP-Link Deco Mesh", -50, 2437, 6, "2.4 GHz", 20, "[WPA2-PSK-CCMP][WI-FI 6/11AX][802.11R]", "WPA2-PSK", false, isCurrentAp = false),
            WifiApRecord("HomeMesh_Pro", "1C:61:B4:99:88:02", "TP-Link Deco Mesh", -48, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][WI-FI 6/11AX][802.11R]", "WPA2-PSK", false, isCurrentAp = false),
            // Evil Twin / Rogue Mesh AP (same SSID, OPEN security, unrelated OUI)
            WifiApRecord("HomeMesh_Pro", "DE:AD:BE:EF:00:01", "Không xác định", -55, 2412, 1, "2.4 GHz", 20, "[ESS]", "OPEN (Không mã hóa!)", true, isCurrentAp = false)
        )
        val devices = listOf(
            NetworkDevice(ip = "192.168.1.1", mac = "1C:61:B4:10:20:00", hostname = "Deco-Main", vendor = "TP-Link Deco Mesh", category = DeviceCategory.ROUTER, isGateway = true, isOnline = true),
            NetworkDevice(ip = "192.168.1.2", mac = "1C:61:B4:99:88:00", hostname = "Deco-Tang2", vendor = "TP-Link Deco Mesh", category = DeviceCategory.MESH_NODE, isOnline = true)
        )

        val report = MeshNetworkAnalyzer.analyzeMeshTopology(
            localNet = localNet,
            wifiScan = WifiScanSnapshot(accessPoints = aps),
            devices = devices
        )

        assertTrue(report.isMeshDetected)
        assertEquals(2, report.nodeCount)
        assertEquals(5, report.radioCount)
        assertEquals(1, report.rogueMeshCount)
        assertTrue("Sticky client should be detected (+27 dB delta)", report.stickyClientDetected)
        assertEquals(27, report.stickyClientDeltaDbm)
        assertEquals(2, report.backhaulOverlapCount)
        assertTrue(report.nodes.any { it.role.startsWith("Node Chính") && it.matchedLanIp == "192.168.1.1" })
        assertTrue(report.nodes.any { it.matchedLanIp == "192.168.1.2" && it.supports80211r })
        assertTrue(report.nodes.any { it.suspectedRogue })
        assertTrue(report.meshHealthScore < 70)
    }

    @Test
    fun `APEX AI tool-calling extraction control-tag stripping 9-sensor coverage and snapshot work cleanly`() {
        val rawAi = """
            Đang điều tra Smart TV và cụm Mesh:
            [AI_TOOL:SCAN_PORTS|192.168.1.45|SMART_TV_IOT_MESH]
            [AI_TOOL:INSPECT_MESH|full]
            [AI_TOOL:RENAME_DEVICE|192.168.1.45|Smart TV Samsung Phòng Khách]
            [AI_TOOL:SCAN_PORTS|192.168.1.45|SMART_TV_IOT_MESH]
            [READY_FOR_SYNTHESIS]
        """.trimIndent()

        val tools = AiNetworkAnalyzer.extractAiToolCalls(rawAi)
        assertEquals(3, tools.size)
        assertEquals("SCAN_PORTS", tools[0].toolName)
        assertEquals("192.168.1.45", tools[0].arg1)
        assertEquals("SMART_TV_IOT_MESH", tools[0].arg2)
        assertEquals("RENAME_DEVICE", tools[2].toolName)
        assertEquals("Smart TV Samsung Phòng Khách", tools[2].arg2)

        val cleaned = AiUserReportParser.stripAllControlTags(rawAi)
        assertFalse(cleaned.contains("[AI_TOOL:"))
        assertFalse(cleaned.contains("[READY_FOR_SYNTHESIS]"))
        assertTrue(cleaned.contains("Đang điều tra Smart TV"))

        val meshReport = MeshTopologyReport(
            analyzedAtMs = 1_700_000_000_000L,
            ssid = "OfficeMesh",
            isMeshDetected = true,
            nodeCount = 3,
            radioCount = 6,
            meshHealthScore = 92,
            roamingScore = 95,
            fastRoamingSummary = "Cụm Mesh 3 Node (6 radio) • 802.11r: BẬT"
        )
        val sensors = AiAutoSentinelEngine.computeSensorCoverage(
            localNet = LocalNetworkSnapshot(isConnected = true),
            devices = listOf(NetworkDevice(ip = "192.168.1.45", category = DeviceCategory.SMART_TV_MEDIA, isOnline = true)),
            wifiScan = WifiScanSnapshot(),
            vpnRunning = false,
            collectorRunning = false,
            wan = WanTelemetry(),
            hasRouterData = false,
            meshReport = meshReport
        )
        assertEquals(10, sensors.size)
        val meshSensor = sensors.firstOrNull { it.key == "MESH" }
        assertNotNull(meshSensor)
        assertTrue(meshSensor!!.active)

        val snapText = AiNetworkAnalyzer.buildRedactedSnapshot(
            siteName = "Home",
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.10", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(),
            wifiScan = WifiScanSnapshot(),
            roamingHistory = emptyList(),
            correlation = CorrelationReport(),
            devices = listOf(
                NetworkDevice(ip = "192.168.1.45", hostname = "TV Samsung", vendor = "Samsung Smart TV", category = DeviceCategory.SMART_TV_MEDIA),
                NetworkDevice(ip = "192.168.1.2", hostname = "Deco-2", vendor = "TP-Link Deco Mesh", category = DeviceCategory.MESH_NODE)
            ),
            alerts = emptyList(),
            dlpStats = emptyList(),
            recentRiskyPackets = emptyList(),
            pingTargets = emptyList(),
            mikrotikRest = null,
            mikrotikBinary = null,
            meshReport = meshReport
        )
        assertTrue(snapText.contains("KIỂM TOÁN HỆ THỐNG WI-FI MESH & ROAMING"))
        assertTrue(snapText.contains("PHÂN NHÓM SMART TV / MEDIA & NODE MESH TRÊN LAN"))
        assertTrue(snapText.contains("TV Samsung"))
        assertTrue(snapText.contains("Deco-2"))
    }
}
