package com.lanwan.sentinel

import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.lan.ActiveServiceExploitAuditor
import com.lanwan.sentinel.engine.lan.LanDiscoveryEngine
import com.lanwan.sentinel.engine.lan.PortVulnerabilityScanner
import com.lanwan.sentinel.engine.lan.PrivilegedKernelBridge
import com.lanwan.sentinel.engine.lan.UpnpIgdAuditor
import com.lanwan.sentinel.model.*
import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class DeepOffensiveAuditTest {

    @Test
    fun test_01_adb_smb_mqtt_dns_wire_parsers() {
        // 1. ADB CNXN packet builder & handshake parser
        val cnxnPkt = ActiveServiceExploitAuditor.buildAdbCnxnPacket()
        assertTrue(cnxnPkt.size > 24)
        assertEquals("CNXN", String(cnxnPkt, 0, 4, Charsets.US_ASCII))

        val deviceBanner = "device::ro.product.model=MiBoxS;ro.product.device=oneday\u0000".toByteArray(Charsets.US_ASCII)
        val fakeCnxnResp = ByteBuffer.allocate(24 + deviceBanner.size).order(ByteOrder.LITTLE_ENDIAN).apply {
            put("CNXN".toByteArray(Charsets.US_ASCII))
            putInt(0x01000000)
            putInt(4096)
            putInt(deviceBanner.size)
            putInt(0)
            putInt(0)
            put(deviceBanner)
        }.array()
        val (adbCmd, adbBanner) = ActiveServiceExploitAuditor.parseAdbHandshakeResponse(fakeCnxnResp, fakeCnxnResp.size)
        assertEquals("CNXN", adbCmd)
        assertTrue(adbBanner.contains("MiBoxS"))

        // 2. SMB multi-protocol negotiate builder + SMBv1 & SMB2 signing-disabled parsing
        val smbReq = ActiveServiceExploitAuditor.buildSmbMultiProtocolNegotiate()
        assertTrue(smbReq.size > 40)
        assertEquals(0xFF, smbReq[4].toInt() and 0xFF)

        // Simulated SMBv1 response (WordCount = 17, dialectIdx = 0, signing not required)
        val smb1Resp = ByteArray(48)
        smb1Resp[4] = 0xFF.toByte(); smb1Resp[5] = 'S'.code.toByte(); smb1Resp[6] = 'M'.code.toByte(); smb1Resp[7] = 'B'.code.toByte()
        smb1Resp[36] = 17 // WordCount = 17 (NT LM 0.12 negotiate response)
        smb1Resp[37] = 0x00; smb1Resp[38] = 0x00 // DialectIndex = 0
        smb1Resp[39] = 0x03 // signing not required (bit 0x08 clear)
        val smb1Parsed = ActiveServiceExploitAuditor.parseSmbNegotiateResponse(smb1Resp, smb1Resp.size)
        assertNotNull(smb1Parsed)
        assertTrue(smb1Parsed!!.smb1Supported)
        assertFalse(smb1Parsed.signingRequired)

        // Rejected SMBv1 response (DialectIndex = 0xFFFF) MUST return null (no false positive!)
        val smb1Rejected = smb1Resp.copyOf()
        smb1Rejected[37] = 0xFF.toByte(); smb1Rejected[38] = 0xFF.toByte()
        assertNull(ActiveServiceExploitAuditor.parseSmbNegotiateResponse(smb1Rejected, smb1Rejected.size))

        // Simulated SMB 3.1.1 response with signing disabled (secMode = 0x0001 enabled, 0x0002 required clear)
        val smb2Resp = ByteArray(80)
        smb2Resp[4] = 0xFE.toByte(); smb2Resp[5] = 'S'.code.toByte(); smb2Resp[6] = 'M'.code.toByte(); smb2Resp[7] = 'B'.code.toByte()
        ByteBuffer.wrap(smb2Resp, 70, 2).order(ByteOrder.LITTLE_ENDIAN).putShort(0x0001) // signing enabled only, NOT required
        ByteBuffer.wrap(smb2Resp, 72, 2).order(ByteOrder.LITTLE_ENDIAN).putShort(0x0311) // SMB 3.1.1
        val smb2Parsed = ActiveServiceExploitAuditor.parseSmbNegotiateResponse(smb2Resp, smb2Resp.size)
        assertNotNull(smb2Parsed)
        assertFalse(smb2Parsed!!.smb1Supported)
        assertEquals("SMB 3.1.1", smb2Parsed.smb2Dialect)
        assertFalse(smb2Parsed.signingRequired)

        // 3. MQTT v3.1.1 CONNECT packet + CONNACK return code parsing
        val mqttPkt = ActiveServiceExploitAuditor.buildMqttConnectPacket()
        assertEquals(0x10, mqttPkt[0].toInt() and 0xFF)
        assertEquals(0, ActiveServiceExploitAuditor.parseMqttConnAckReturnCode(byteArrayOf(0x20, 0x02, 0x00, 0x00), 4))
        assertEquals(5, ActiveServiceExploitAuditor.parseMqttConnAckReturnCode(byteArrayOf(0x20, 0x02, 0x00, 0x05), 4))

        // 4. DNS CHAOS TXT version.bind query
        val dnsChaos = ActiveServiceExploitAuditor.buildDnsChaosVersionQuery()
        assertTrue(dnsChaos.size >= 28)
        assertEquals(0x00, dnsChaos[dnsChaos.size - 2].toInt() and 0xFF)
        assertEquals(0x03, dnsChaos[dnsChaos.size - 1].toInt() and 0xFF) // QCLASS CH=3
    }

    @Test
    fun test_02_upnp_igd_soap_and_snmp_arp_harvester() {
        val igdXml = """
            <root>
              <device>
                <serviceList>
                  <service>
                    <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
                    <controlURL>/ctl/CmnIfCfg</controlURL>
                  </service>
                  <service>
                    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                    <controlURL>/ctl/IPConn</controlURL>
                  </service>
                </serviceList>
              </device>
            </root>
        """.trimIndent()

        val wanSvc = UpnpIgdAuditor.extractIgdControlService(igdXml, "http://192.168.1.1:5000/rootDesc.xml")
        assertNotNull(wanSvc)
        assertEquals("http://192.168.1.1:5000/ctl/IPConn", wanSvc!!.second)

        // SSRF protection: reject external public URL in controlURL
        val evilXml = igdXml.replace("/ctl/IPConn", "http://8.8.8.8/evil")
        assertNull(UpnpIgdAuditor.extractIgdControlService(evilXml, "http://192.168.1.1:5000/rootDesc.xml"))

        val mapSoap = """
            <u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
              <NewExternalPort>3389</NewExternalPort>
              <NewProtocol>TCP</NewProtocol>
              <NewInternalPort>3389</NewInternalPort>
              <NewInternalClient>192.168.1.50</NewInternalClient>
              <NewEnabled>1</NewEnabled>
              <NewPortMappingDescription>Office-RDP</NewPortMappingDescription>
              <NewLeaseDuration>0</NewLeaseDuration>
            </u:GetGenericPortMappingEntryResponse>
        """.trimIndent()
        val mapping = UpnpIgdAuditor.parsePortMappingSoapXml(mapSoap)
        assertNotNull(mapping)
        assertEquals(3389, mapping!!.externalPort)
        assertEquals("192.168.1.50", mapping.internalClient)
        assertTrue(UpnpIgdAuditor.isRiskyMapping(mapping))

        val igdReport = UpnpIgdAuditReport(
            gatewayIp = "192.168.1.1",
            controlUrl = "http://192.168.1.1:5000/ctl/IPConn",
            serviceType = "urn:schemas-upnp-org:service:WANIPConnection:1",
            externalIp = "113.161.44.10",
            connectionStatus = "Connected",
            portMappings = listOf(mapping),
            riskyMappingsCount = 1,
            auditedAtMs = 1_700_000_000_000L
        )
        val findings = UpnpIgdAuditor.evaluateRiskyPortMappings(igdReport)
        assertTrue(findings.any { it.severity == RiskLevel.CRITICAL && it.port == 3389 })

        // SNMP Router ARP table harvester
        val snmpBinds = listOf(
            SnmpVarBind("1.3.6.1.2.1.4.22.1.2.2.192.168.1.1", "arp", "HexString", "B0:BE:76:11:22:33"),
            SnmpVarBind("1.3.6.1.2.1.4.22.1.2.2.192.168.1.45", "arp", "HexString", "CC:6E:A4:AA:BB:CC"),
            SnmpVarBind("1.3.6.1.2.1.4.22.1.2.2.192.168.1.255", "arp", "HexString", "FF:FF:FF:FF:FF:FF"),
            SnmpVarBind("1.3.6.1.2.1.4.22.1.2.2.192.168.1.99", "arp", "HexString", "00:00:00:00:00:00")
        )
        val harvested = ActiveServiceExploitAuditor.parseSnmpArpVarBinds(snmpBinds)
        assertEquals(2, harvested.size)
        assertEquals("B0:BE:76:11:22:33", harvested["192.168.1.1"])
        assertEquals("CC:6E:A4:AA:BB:CC", harvested["192.168.1.45"])
    }

    @Test
    fun test_03_kernel_parsers_wide_subnet_custom_ports_and_10_sensors() {
        // 1. Kernel parsers (/proc/net/arp, ip neigh, /proc/net/tcp, ss -tunap)
        val ipNeighSample = """
            192.168.1.1 dev wlan0 lladdr b0:be:76:11:22:33 REACHABLE
            192.168.1.50 dev wlan0 lladdr 00:11:22:33:44:55 STALE
            192.168.1.77 dev wlan0 FAILED
            192.168.1.78 dev wlan0 INCOMPLETE
        """.trimIndent()
        val parsedNeigh = PrivilegedKernelBridge.parseIpNeighText(ipNeighSample)
        assertEquals(2, parsedNeigh.size)
        assertEquals("B0:BE:76:11:22:33", parsedNeigh["192.168.1.1"])

        val procTcpSample = """
              sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
               0: 0101A8C0:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 12345
               1: 0A01A8C0:A000 01010101:01BB 01 00000000:00000000 00:00000000 00000000 10245        0 67890
        """.trimIndent()
        val procSocks = PrivilegedKernelBridge.parseProcNetSockets(procTcpSample, "TCP", isIpv6 = false)
        assertEquals(2, procSocks.size)
        assertEquals("192.168.1.1", procSocks[0].localAddr)
        assertEquals(5555, procSocks[0].localPort) // 0x15B3
        assertEquals("LISTEN", procSocks[0].state)
        assertEquals("1.1.1.1", procSocks[1].remoteAddr)
        assertEquals(443, procSocks[1].remotePort) // 0x01BB
        assertEquals("ESTABLISHED", procSocks[1].state)

        val ssSample = """
            Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
            tcp LISTEN 0 128 0.0.0.0:5555 0.0.0.0:* users:(("adbd",pid=812,fd=11))
        """.trimIndent()
        val ssParsed = PrivilegedKernelBridge.parseSsOutput(ssSample)
        assertEquals(1, ssParsed.size)
        assertEquals(5555, ssParsed[0].localPort)
        assertEquals("adbd(pid=812)", ssParsed[0].processName)

        // 2. Wide /22 subnet sweep (512 hosts) + custom port range parser (1-1024 & custom ranges)
        val hosts22 = LanDiscoveryEngine.computeScanHosts("10.10.2.45", prefixLength = 22, maxHosts = 512)
        assertEquals(512, hosts22.size)
        assertTrue(hosts22.contains("10.10.2.1"))
        assertTrue(hosts22.contains("10.10.0.1"))

        val range1024 = PortVulnerabilityScanner.parsePortRangeSpec("1-1024")
        assertEquals(1024, range1024.size)
        val customRange = PortVulnerabilityScanner.parsePortRangeSpec("80,443,8000-8002,8002-8000")
        assertEquals(listOf(80, 443, 8000, 8001, 8002), customRange)

        // 3. 10-sensor coverage, AI snapshot & offline fallback surfacing verified wire exploits
        val deepAudit = DeepSystemAuditReport(
            auditedAtMs = 1_700_000_000_000L,
            targetsAuditedCount = 8,
            exploitFindings = listOf(
                ExploitFinding(
                    id = "adb-1",
                    targetIp = "192.168.1.45",
                    targetName = "Android TV",
                    port = 5555,
                    protocol = "TCP",
                    title = "XÁC NHẬN ADB 5555 MỞ KHÔNG MẬT KHẨU",
                    severity = RiskLevel.CRITICAL,
                    cvssScore = 9.8,
                    wireProof = "ADB CNXN accepted without AUTH"
                )
            ),
            snmpHarvestedMacs = mapOf("192.168.1.45" to "CC:6E:A4:AA:BB:CC"),
            upstreamModems = listOf(
                UpstreamModemFinding(ip = "192.168.100.1", hopNumber = 2, reachableVia = "Upstream ONT Probe", notes = "Huawei GPON ONT")
            ),
            kernelReport = PrivilegedKernelReport(rootAvailable = true, privilegeLevel = "ROOT (uid=0)", probedAtMs = 1_700_000_000_000L),
            summaryLine = "Kiểm toán sâu 8 máy: 1 CRITICAL"
        )

        val sensors = AiAutoSentinelEngine.computeSensorCoverage(
            localNet = LocalNetworkSnapshot(isConnected = true),
            devices = listOf(NetworkDevice(ip = "192.168.1.45", isOnline = true)),
            wifiScan = WifiScanSnapshot(),
            vpnRunning = false,
            collectorRunning = false,
            wan = WanTelemetry(),
            hasRouterData = false,
            deepAudit = deepAudit
        )
        assertEquals(10, sensors.size)
        assertTrue(sensors.first { it.key == "DEEP_AUDIT" }.active)

        val snap = AiNetworkAnalyzer.buildRedactedSnapshot(
            siteName = "Lab",
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.10", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(),
            wifiScan = WifiScanSnapshot(),
            roamingHistory = emptyList(),
            correlation = CorrelationReport(),
            devices = emptyList(),
            alerts = emptyList(),
            dlpStats = emptyList(),
            recentRiskyPackets = emptyList(),
            pingTargets = emptyList(),
            mikrotikRest = null,
            mikrotikBinary = null,
            deepAudit = deepAudit
        )
        assertTrue(snap.contains("HỒ SƠ KIỂM TOÁN LỖ HỔNG THỰC CHIẾN"))
        assertTrue(snap.contains("CVSS 9.8"))
        assertTrue(snap.contains("192.168.100.1"))
        assertTrue(snap.contains("ROOT (uid=0)"))

        val fallback = AiUserReportParser.buildLocalFallbackUserReport(
            userRequest = "Kiểm toán sâu",
            localNet = LocalNetworkSnapshot(isConnected = true),
            wan = WanTelemetry(),
            devices = emptyList(),
            wifiScan = WifiScanSnapshot(),
            correlation = CorrelationReport(),
            deepAudit = deepAudit
        )
        assertTrue(fallback.foundIssues.any { it.title.contains("ADB 5555") && it.severity == AlertSeverity.CRITICAL })

        // Verify hardened v2.6 defensive ReAct tools parse cleanly
        val calls = AiNetworkAnalyzer.extractAiToolCalls(
            "[AI_TOOL:DEFENSIVE_POSTURE_AUDIT|all]\n[AI_TOOL:HOST_SERVICE_DIAGNOSTIC|192.168.1.45]\n[AI_TOOL:CUSTOM_PORT_SCAN|192.168.1.1|1-1024]\n[AI_TOOL:UPNP_NAT_DUMP|gateway]\n[AI_TOOL:SNMP_ARP_HARVEST|192.168.1.1]\n[AI_TOOL:KERNEL_SYS_PROBE|full]"
        )
        assertEquals(6, calls.size)
        assertEquals("DEFENSIVE_POSTURE_AUDIT", calls[0].toolName)
        assertEquals("HOST_SERVICE_DIAGNOSTIC", calls[1].toolName)
        assertEquals("192.168.1.45", calls[1].arg1)
        assertEquals("CUSTOM_PORT_SCAN", calls[2].toolName)
        assertEquals("1-1024", calls[2].arg2)

        // Removed / unknown tool names MUST be rejected by extractAiToolCalls
        val rejected = AiNetworkAnalyzer.extractAiToolCalls(
            "[AI_TOOL:FULL_NETWORK_SIEGE|all]\n[AI_TOOL:DEEP_HOST_AUDIT|192.168.1.45]\n[AI_TOOL:UNKNOWN_FAKE_TOOL|1.2.3.4]"
        )
        assertTrue("Unknown/removed tool names must be rejected by extractAiToolCalls", rejected.isEmpty())
    }
}
