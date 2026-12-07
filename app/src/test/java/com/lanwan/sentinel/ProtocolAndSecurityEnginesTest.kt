package com.lanwan.sentinel

import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.dpi.DpiInspector
import com.lanwan.sentinel.engine.dpi.FirewallDlpEngine
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.dpi.PcapWriter
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.DeviceFingerprintEngine
import com.lanwan.sentinel.engine.lan.LanDiscoveryEngine
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.mgmt.ConfigDiffEngine
import com.lanwan.sentinel.engine.mgmt.EnterpriseConnectors
import com.lanwan.sentinel.engine.mgmt.MikroTikApiClient
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.OnvifCameraClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.engine.mgmt.TelemetryParsers
import com.lanwan.sentinel.engine.mgmt.WakeOnLanSender
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.engine.soc.ThreatCorrelationEngine
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.AiAuthorityLevel
import com.lanwan.sentinel.model.AiAutoObserverConfig
import com.lanwan.sentinel.model.AiProviderConfig
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.BottleneckOrigin
import com.lanwan.sentinel.model.DeepSystemAuditReport
import com.lanwan.sentinel.model.MeshTopologyReport
import com.lanwan.sentinel.model.DeepForensicsReport
import com.lanwan.sentinel.model.GatewayHardwareSignature
import com.lanwan.sentinel.model.LayerLatencyMetric
import com.lanwan.sentinel.model.MikroTikRestSnapshot
import com.lanwan.sentinel.model.NetworkProfile
import kotlinx.coroutines.runBlocking
import com.lanwan.sentinel.model.WebDomActionType
import com.lanwan.sentinel.model.AlertCategory
import com.lanwan.sentinel.model.AlertSeverity
import com.lanwan.sentinel.model.CommandRiskLevel
import com.lanwan.sentinel.model.CorrelatedFinding
import com.lanwan.sentinel.model.CorrelationReport
import com.lanwan.sentinel.model.RouterCommandTarget
import com.lanwan.sentinel.model.SecurityAlert
import com.lanwan.sentinel.model.SimpleHealthStatus
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.DhcpLeaseEntry
import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.PacketProtocol
import com.lanwan.sentinel.model.PacketRecord
import com.lanwan.sentinel.model.PortFinding
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.RouterConnectorType
import com.lanwan.sentinel.model.RouterProfile
import com.lanwan.sentinel.model.RuleType
import com.lanwan.sentinel.model.TrafficDirection
import com.lanwan.sentinel.model.VpsSyncConfig
import com.lanwan.sentinel.model.WanTelemetry
import com.lanwan.sentinel.model.WifiApRecord
import com.lanwan.sentinel.model.WifiScanSnapshot
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ProtocolAndSecurityEnginesTest {

    @Test
    fun ipv4UdpAndTcpCodecRoundTripAndChecksumValid() {
        val src = byteArrayOf(10, 0, 0, 5)
        val dst = byteArrayOf(1, 1, 1, 1)
        val payload = "HELLO_SENTINEL".toByteArray()

        val udpPkt = PacketCodec.buildIpv4UdpPacket(src, 51234, dst, 53, payload, id = 42)
        val ip = PacketCodec.parseIpv4(udpPkt)!!
        assertEquals("10.0.0.5", ip.srcIp)
        assertEquals("1.1.1.1", ip.dstIp)
        assertEquals(PacketCodec.PROTO_UDP, ip.protocol)
        // RFC 1071 checksum over header including checksum field must equal 0
        assertEquals(0, PacketCodec.computeChecksum(udpPkt, 0, 20))
        // Transport checksum round-trip on even-length UDP payload (14 bytes) must equal 0
        assertEquals(0, PacketCodec.computeTransportChecksum(src, dst, PacketCodec.PROTO_UDP, udpPkt, 20, udpPkt.size - 20))

        val udp = PacketCodec.parseUdp(udpPkt, ip)!!
        assertEquals(51234, udp.srcPort)
        assertEquals(53, udp.dstPort)
        assertEquals("HELLO_SENTINEL", String(udpPkt, udp.payloadOffset, udp.payloadLength))

        // Transport checksum round-trip on odd-length UDP payload (15 bytes) must also equal 0
        val oddUdpPayload = "HELLO_SENTINEL!".toByteArray()
        assertEquals(1, oddUdpPayload.size % 2)
        val udpOddPkt = PacketCodec.buildIpv4UdpPacket(src, 51235, dst, 53, oddUdpPayload, id = 43)
        val udpOddIp = PacketCodec.parseIpv4(udpOddPkt)!!
        assertEquals(0, PacketCodec.computeChecksum(udpOddPkt, 0, 20))
        assertEquals(0, PacketCodec.computeTransportChecksum(src, dst, PacketCodec.PROTO_UDP, udpOddPkt, 20, udpOddPkt.size - 20))
        val udpOdd = PacketCodec.parseUdp(udpOddPkt, udpOddIp)!!
        assertEquals("HELLO_SENTINEL!", String(udpOddPkt, udpOdd.payloadOffset, udpOdd.payloadLength))

        val tcpPkt = PacketCodec.buildIpv4TcpPacket(
            srcIp = dst,
            srcPort = 443,
            dstIp = src,
            dstPort = 54321,
            seqNum = 1000L,
            ackNum = 2001L,
            flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
            mssOption = 1360
        )
        val tcpIp = PacketCodec.parseIpv4(tcpPkt)!!
        assertEquals(0, PacketCodec.computeChecksum(tcpPkt, 0, 20))
        assertEquals(0, PacketCodec.computeTransportChecksum(dst, src, PacketCodec.PROTO_TCP, tcpPkt, 20, tcpPkt.size - 20))
        val tcp = PacketCodec.parseTcp(tcpPkt, tcpIp)!!
        assertTrue(tcp.isSyn && tcp.isAck)
        assertEquals(24, tcp.headerLength)
        assertEquals(1000L, tcp.seqNum)
        assertEquals(2001L, tcp.ackNum)

        // Transport checksum round-trip on BOTH even (16B) and odd (17B) TCP payloads must equal 0
        val evenTcpPayload = "GET / HTTP/1.1\r\n".toByteArray()
        assertEquals(0, evenTcpPayload.size % 2)
        val tcpEvenPkt = PacketCodec.buildIpv4TcpPacket(
            srcIp = src, srcPort = 54321, dstIp = dst, dstPort = 80,
            seqNum = 10L, ackNum = 20L, flags = PacketCodec.TCP_ACK or PacketCodec.TCP_PSH,
            payload = evenTcpPayload
        )
        assertEquals(0, PacketCodec.computeChecksum(tcpEvenPkt, 0, 20))
        assertEquals(0, PacketCodec.computeTransportChecksum(src, dst, PacketCodec.PROTO_TCP, tcpEvenPkt, 20, tcpEvenPkt.size - 20))

        val oddTcpPayload = "GET /a HTTP/1.1\r\n".toByteArray()
        assertEquals(1, oddTcpPayload.size % 2)
        val tcpOddPkt = PacketCodec.buildIpv4TcpPacket(
            srcIp = src, srcPort = 54321, dstIp = dst, dstPort = 80,
            seqNum = 26L, ackNum = 20L, flags = PacketCodec.TCP_ACK or PacketCodec.TCP_PSH,
            payload = oddTcpPayload
        )
        assertEquals(0, PacketCodec.computeChecksum(tcpOddPkt, 0, 20))
        assertEquals(0, PacketCodec.computeTransportChecksum(src, dst, PacketCodec.PROTO_TCP, tcpOddPkt, 20, tcpOddPkt.size - 20))
        val tcpOddParsed = PacketCodec.parseTcp(tcpOddPkt, PacketCodec.parseIpv4(tcpOddPkt)!!)!!
        assertEquals(oddTcpPayload.size, tcpOddParsed.payloadLength)
    }

    @Test
    fun tlsClientHelloSniAndAlpnExtraction() {
        val hostname = "corp-vpn.example.com".toByteArray(Charsets.US_ASCII)
        // Build real TLS 1.2 ClientHello with SNI extension (0x0000)
        val sniEntry = ByteArrayOutputStream().apply {
            write(0x00) // host_name
            write((hostname.size ushr 8) and 0xFF)
            write(hostname.size and 0xFF)
            write(hostname)
        }.toByteArray()
        val sniExtData = ByteArrayOutputStream().apply {
            write((sniEntry.size ushr 8) and 0xFF)
            write(sniEntry.size and 0xFF)
            write(sniEntry)
        }.toByteArray()
        val extensions = ByteArrayOutputStream().apply {
            write(0x00); write(0x00) // ext type SNI
            write((sniExtData.size ushr 8) and 0xFF)
            write(sniExtData.size and 0xFF)
            write(sniExtData)
        }.toByteArray()

        val clientHelloBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // TLS 1.2
            write(ByteArray(32) { 0x11 }) // Random
            write(0x00) // Session ID len 0
            write(0x00); write(0x02); write(0x13); write(0x01) // 1 cipher suite
            write(0x01); write(0x00) // compression null
            write((extensions.size ushr 8) and 0xFF)
            write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((clientHelloBody.size ushr 16) and 0xFF)
            write((clientHelloBody.size ushr 8) and 0xFF)
            write(clientHelloBody.size and 0xFF)
            write(clientHelloBody)
        }.toByteArray()

        val tlsRecord = ByteArrayOutputStream().apply {
            write(0x16); write(0x03); write(0x01)
            write((handshake.size ushr 8) and 0xFF)
            write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()

        val tls = DpiInspector.extractTlsSni(tlsRecord)
        assertNotNull(tls)
        assertEquals("corp-vpn.example.com", tls!!.sni)
        assertEquals("1.2/1.3", tls.tlsVersion)
    }

    @Test
    fun httpCleartextAuthAndDnsTunnelingDetection() {
        val httpReq = "GET /admin HTTP/1.1\r\nHost: 192.168.1.1\r\nAuthorization: Basic YWRtaW46MTIzNA==\r\n\r\n".toByteArray()
        val httpVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "192.168.1.50", 50000, "192.168.1.1", 80, httpReq)
        assertEquals(PacketProtocol.HTTP, httpVerdict.protocol)
        assertEquals("192.168.1.1", httpVerdict.hostOrSni)
        assertEquals(RiskLevel.HIGH, httpVerdict.risk)

        val tunnelDomain = "a9f8k3m2p7q4x1z6c8v5b0n2w4e6r8t1y3u5.exfil-c2.example.org"
        val dnsQuery = DnsWhoisSubnetTools.buildDnsQueryPacket(tunnelDomain, 16, txId = 0x1234)
        val dnsParsed = DpiInspector.parseDnsPacket(dnsQuery)!!
        assertEquals(tunnelDomain, dnsParsed.qName)
        assertTrue("Expected DNS tunneling detection", dnsParsed.suspectedTunneling)

        val blocked = DpiInspector.buildDnsBlockedResponse(dnsQuery)!!
        val flags = PacketCodec.readU16(blocked, 2)
        assertEquals(3, flags and 0x0F) // NXDOMAIN
    }

    @Test
    fun firewallRulesDlpAndPortScanDetection() {
        val engine = FirewallDlpEngine()
        val rules = listOf(
            FirewallRule("r1", RuleType.BLOCK_DOMAIN, "*.pastebin.com"),
            FirewallRule("r2", RuleType.BLOCK_IP, "185.220.0.0/16"),
            FirewallRule("r3", RuleType.BLOCK_PORT, "6660-6669")
        )

        assertTrue(engine.evaluateRules(rules, "104.20.1.1", 443, "raw.pastebin.com").blocked)
        assertTrue(engine.evaluateRules(rules, "185.220.101.4", 443, "tor.node").blocked)
        assertFalse(engine.evaluateRules(rules, "185.221.101.4", 443, "safe.com").blocked)
        assertTrue(engine.evaluateRules(rules, "8.8.8.8", 6667, "").blocked)

        val dlp = engine.recordFlowTraffic("45.33.32.156", "unknown-drop.io", 30L * 1024 * 1024, 1024, thresholdMb = 25)
        assertNotNull("Expected DLP alert when outbound > 25MB", dlp)

        var scanTriggered = false
        for (port in 1001..1020) {
            if (engine.checkPortScanBurst("192.168.1.99", port, nowMs = 100_000L)) {
                scanTriggered = true
                break
            }
        }
        assertTrue("Expected port scan burst detection", scanTriggered)
    }

    @Test
    fun pcapWriterProducesValidWiresharkFormat() {
        val tmp = File.createTempFile("netsentinel_test_", ".pcap")
        try {
            val pkt = PacketCodec.buildIpv4UdpPacket(
                byteArrayOf(192.toByte(), 168.toByte(), 1, 10),
                12345,
                byteArrayOf(8, 8, 8, 8),
                53,
                byteArrayOf(1, 2, 3, 4)
            )
            PcapWriter(tmp).use { w ->
                w.writePacket(pkt, pkt.size, 1_700_000_000_500L)
                assertEquals(1L, w.packetCount)
            }
            val bytes = tmp.readBytes()
            assertEquals(24 + 16 + pkt.size, bytes.size)
            val bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            assertEquals(0xa1b2c3d4.toInt(), bb.int) // Magic
            assertEquals(2.toShort(), bb.short) // Major
            assertEquals(4.toShort(), bb.short) // Minor
            bb.int; bb.int; bb.int
            assertEquals(101, bb.int) // LINKTYPE_RAW
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun mikrotikSnmpOnvifNetFlowSyslogWolSubnetAndOui() {
        // MikroTik length roundtrip
        for (len in listOf(0, 1, 127, 128, 16383, 16384, 70000)) {
            val enc = MikroTikApiClient.encodeLength(len)
            val dec = MikroTikApiClient.decodeLength(ByteArrayInputStream(enc))
            assertEquals(len, dec)
        }

        // SNMP OID roundtrip & packet build
        val oid = "1.3.6.1.2.1.1.5.0"
        val encOid = SnmpClient.encodeOid(oid)
        assertEquals(oid, SnmpClient.decodeOid(encOid))
        val snmpPkt = SnmpClient.encodeSnmpPacket(1, "public", SnmpClient.PDU_GET_REQUEST, 101, oid)
        assertEquals(0x30.toByte(), snmpPkt[0])

        // ONVIF WS-Security & XML parsing
        val (nonce, created, digest) = OnvifCameraClient.createWsSecurityDigest("Secr3t!")
        assertTrue(nonce.isNotBlank() && created.endsWith("Z") && digest.isNotBlank())
        val sampleXml = "<tds:Manufacturer>Hikvision</tds:Manufacturer><d:XAddrs>http://192.168.1.64/onvif/device_service</d:XAddrs>"
        assertEquals("Hikvision", OnvifCameraClient.extractXmlTag(sampleXml, "Manufacturer"))
        assertEquals("http://192.168.1.64/onvif/device_service", LanDiscoveryEngine.extractOnvifXAddr(sampleXml))

        // NetFlow v5 binary parse (24B header + 48B record)
        val nf = ByteArray(72)
        PacketCodec.writeU16(nf, 0, 5) // version 5
        PacketCodec.writeU16(nf, 2, 1) // 1 flow
        nf[24] = 192.toByte(); nf[25] = 168.toByte(); nf[26] = 1; nf[27] = 25 // src
        nf[28] = 8; nf[29] = 8; nf[30] = 8; nf[31] = 8 // dst
        PacketCodec.writeU32(nf, 24 + 16, 120) // packets
        PacketCodec.writeU32(nf, 24 + 20, 96000) // bytes
        PacketCodec.writeU16(nf, 24 + 32, 55000) // srcPort
        PacketCodec.writeU16(nf, 24 + 34, 443) // dstPort
        nf[24 + 38] = 6 // TCP
        val parsedNf = TelemetryParsers.parseNetFlowV5(nf)
        assertEquals(1, parsedNf.size)
        assertEquals("192.168.1.25", parsedNf[0].srcIp)
        assertEquals("8.8.8.8", parsedNf[0].dstIp)
        assertEquals(96000L, parsedNf[0].bytes)

        // Syslog alert detection
        val sys = TelemetryParsers.parseSyslog("<36>Nov 28 08:10:00 fw sshd[12]: Failed password for root from 192.168.1.88")
        assertTrue(sys.isSecurityAlert)

        // Wake-on-LAN 102B magic packet
        val wol = WakeOnLanSender.buildMagicPacket("D4:CA:6D:11:22:33")
        assertEquals(102, wol.size)
        assertEquals(0xFF.toByte(), wol[0])
        assertEquals(0xD4.toByte(), wol[6])

        // Subnet / VLSM calculation
        val sub = DnsWhoisSubnetTools.calculateSubnet("192.168.10.55/24").getOrThrow()
        assertEquals("192.168.10.0", sub.networkAddress)
        assertEquals("192.168.10.255", sub.broadcastAddress)
        assertEquals("255.255.255.0", sub.subnetMask)
        assertEquals("0.0.0.255", sub.wildcardMask)
        assertEquals(254L, sub.usableHosts)

        // OUI Vendor lookup
        val (vendor, cat) = OuiDatabase.lookup("D4:CA:6D:AA:BB:CC")
        assertEquals("MikroTik", vendor)
        assertEquals(DeviceCategory.ROUTER, cat)
    }

    @Test
    fun aiProviderValidationModelScanAndRedactedSnapshot() {
        assertEquals("https://9r.nobihome.vn/v1", AiProviderConfig.DEFAULT_AI_BASE_URL)
        assertTrue(SecurityConfigValidator.validateAiProvider("https://9r.nobihome.vn/v1", "sk-test-token", "gpt-4o").ok)
        assertFalse(SecurityConfigValidator.validateAiProvider("http://9r.nobihome.vn/v1", "sk-test", "").ok)
        assertFalse(SecurityConfigValidator.validateAiProvider("https://user:pass@9r.nobihome.vn/v1", "sk-test", "").ok)
        assertFalse(SecurityConfigValidator.validateAiProvider("https://9r.nobihome.vn/v1?x=1", "sk-test", "").ok)
        assertFalse(SecurityConfigValidator.validateAiProvider("https://9r.nobihome.vn/v1#frag", "sk-test", "").ok)

        val validRouter = RouterProfile(
            id = "r1",
            name = "MikroTik Core",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.88.1",
            port = 443,
            mac = "D4:CA:6D:01:02:03"
        )
        assertTrue(SecurityConfigValidator.validateRouterProfile(validRouter).ok)
        assertFalse(SecurityConfigValidator.validateRouterProfile(validRouter.copy(urlOrHost = "http://192.168.88.1")).ok)
        assertFalse(SecurityConfigValidator.validateRouterProfile(validRouter.copy(mac = "INVALID-MAC")).ok)

        val modelsJson = """{"object":"list","data":[{"id":"gemini-2.5-pro"},{"id":"gpt-4o-mini"},{"id":"claude-3.7-sonnet"}]}"""
        val models = AiNetworkAnalyzer.parseModelsResponse(modelsJson)
        assertEquals(listOf("claude-3.7-sonnet", "gemini-2.5-pro", "gpt-4o-mini"), models)

        val completionJson = """{"choices":[{"message":{"role":"assistant","content":"Phát hiện cổng Telnet 23 mở."}}]}"""
        assertEquals("Phát hiện cổng Telnet 23 mở.", AiNetworkAnalyzer.extractCompletionContent(completionJson))

        val snap = AiNetworkAnalyzer.buildRedactedSnapshot(
            siteName = "HQ Hanoi",
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "203.0.113.5", isp = "VNPT"),
            wifiScan = WifiScanSnapshot(),
            roamingHistory = emptyList(),
            correlation = CorrelationReport(),
            devices = emptyList(),
            alerts = emptyList(),
            dlpStats = emptyList(),
            recentRiskyPackets = emptyList(),
            pingTargets = emptyList(),
            mikrotikRest = null,
            mikrotikBinary = null
        )
        assertTrue(snap.contains("HQ Hanoi"))
        assertTrue(snap.contains("192.168.1.50"))

        val aiResp = """
            ### Phát hiện tấn công
            - [RULE:BLOCK_IP|185.220.101.4|Nghi C2 độc hại]
            - [RULE:BLOCK_DOMAIN|*.evil-exfil.xyz|DNS Tunneling]
            - [RULE:BLOCK_PORT|23|Tắt Telnet cleartext]
        """.trimIndent()
        val parsedRules = AiNetworkAnalyzer.extractSuggestedRules(aiResp)
        assertEquals(3, parsedRules.size)
        assertEquals(RuleType.BLOCK_IP, parsedRules[0].type)
        assertEquals("185.220.101.4", parsedRules[0].value)
    }

    @Test
    fun threatCorrelationRouterFusionOpenWrtAndVpsSync() {
        // 1. Router DHCP lease fusion fills missing Android MAC + OUI Vendor
        val lanWithoutMac = listOf(NetworkDevice(ip = "192.168.1.64", mac = "", vendor = "Không xác định"))
        val leases = listOf(DhcpLeaseEntry("192.168.1.64", "44:19:B6:AA:BB:CC", "CAM-KHO-01", "bound"))
        val (fused, count) = ThreatCorrelationEngine.fuseRouterLeasesIntoDevices(lanWithoutMac, leases, "192.168.1.1")
        assertEquals(1, count)
        assertEquals("44:19:B6:AA:BB:CC", fused[0].mac)
        assertEquals("Hikvision", fused[0].vendor)
        assertEquals(DeviceCategory.CAMERA_NVR, fused[0].category)

        // 2. Cross-layer Evil Twin + Exposed Camera sending WAN traffic correlation
        val riskyCam = fused[0].copy(
            riskLevel = RiskLevel.HIGH,
            openPorts = listOf(PortFinding(554, "TCP", "RTSP Camera", risk = RiskLevel.HIGH))
        )
        val outPkt = PacketRecord(
            id = 1L,
            protocol = PacketProtocol.TCP,
            direction = TrafficDirection.OUTBOUND,
            srcIp = "192.168.1.64",
            srcPort = 51000,
            dstIp = "45.33.32.156",
            dstPort = 443,
            sizeBytes = 1200
        )
        val wifiWithEvilTwin = WifiScanSnapshot(
            accessPoints = listOf(
                WifiApRecord("CorpWiFi", "04:18:D6:00:00:01", "Ubiquiti Networks", -50, 5180, 36, "5 GHz", 80, "[WPA2]", "WPA2-PSK", false, true),
                WifiApRecord("CorpWiFi", "DE:AD:BE:EF:00:01", "Không xác định", -42, 2412, 1, "2.4 GHz", 20, "[ESS]", "OPEN (Không mã hóa!)", true, false)
            )
        )
        val report = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1", wifiSsid = "CorpWiFi"),
            wan = WanTelemetry(publicIp = "203.0.113.5", dnsIntegrityOk = true),
            wifiScan = wifiWithEvilTwin,
            devices = listOf(riskyCam),
            alerts = emptyList(),
            packets = listOf(outPkt),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null,
            fusedFromRouterCount = 1
        )
        assertEquals(1, report.evilTwinCount)
        assertEquals(1, report.exposedOutboundCount)
        assertTrue(report.healthScore < 65)

        // 3. OpenWrt DHCP lease parser
        val owrtRaw = "===LEASES===\n1732999999 d4:ca:6d:11:22:33 192.168.1.20 router-branch *\n===WIFI==="
        val owrtLeases = EnterpriseConnectors.parseOpenWrtDhcpLeases(owrtRaw)
        assertEquals(1, owrtLeases.size)
        assertEquals("192.168.1.20", owrtLeases[0].ip)
        assertEquals("D4:CA:6D:11:22:33", owrtLeases[0].mac)

        // 4. VPS Sync default URL, redacted JSON, OTA manifest & policy parsing
        assertEquals("https://soc.tuannguyenminh.com", VpsSyncConfig.DEFAULT_VPS_URL)
        val ota = OtaUpdater.parseUpdateManifest(
            """{"versionCode":5,"versionName":"1.4.0","apkUrl":"https://soc.tuannguyenminh.com/downloads/NetSentinelOS.apk","sha256":"abc123","releaseNotes":"Fix"}"""
        )
        assertEquals(5, ota.versionCode)
        assertEquals("1.4.0", ota.versionName)
        val riskyCamWithSecrets = riskyCam.copy(
            openPorts = listOf(
                PortFinding(
                    port = 554,
                    protocol = "TCP",
                    service = "RTSP Camera",
                    banner = "RTSP/1.0 Basic realm=cam password=CamBannerSecret99!",
                    risk = RiskLevel.HIGH,
                    note = "token=PortNoteSecret77"
                )
            )
        )
        val reportWithSecrets = report.copy(
            findings = report.findings + CorrelatedFinding(
                id = "f-secret",
                severity = AlertSeverity.HIGH,
                title = "Router Admin Leak",
                detail = "Router https://admin:RouterVaultPass88@192.168.1.1/rest api_key=sk-live-secret-555"
            )
        )
        val alertsWithSecrets = listOf(
            SecurityAlert(
                id = "a-secret",
                severity = AlertSeverity.HIGH,
                category = AlertCategory.EXFILTRATION_DLP,
                title = "HTTP Cleartext Credential",
                detail = "GET /login?password=SuperUserPass42&token=tok_secret_12345 Authorization: Bearer eyJhbGciOi.secretPayload.sig",
                sourceIp = "192.168.1.64"
            ),
            SecurityAlert(
                id = "a-secret-kv-json",
                severity = AlertSeverity.HIGH,
                category = AlertCategory.EXFILTRATION_DLP,
                title = "Extended KV & JSON Secret Leak",
                detail = """access_token=AccTokVal111 refresh_token=RefTokVal222 wifi_password=WifiPassVal333 client_secret=CliSecVal444 wpa_psk=WpaPskVal555 {"password": "JsonPassVal666", "api_token": "JsonApiTok777"}""",
                sourceIp = "192.168.1.65"
            )
        )
        val vpsJson = VpsSyncClient.buildRedactedTelemetryJson(
            agentName = "IT-Admin-Phone",
            siteName = "HQ",
            localNet = LocalNetworkSnapshot(localIp = "192.168.1.50"),
            wan = WanTelemetry(publicIp = "1.2.3.4"),
            correlation = reportWithSecrets,
            devices = listOf(riskyCamWithSecrets),
            alerts = alertsWithSecrets,
            wifiScan = wifiWithEvilTwin,
            networkProfileId = "prof-hq-sec",
            networkKey = "wifi|ssid=Corp_WiFi|wifi_password=NetKeyWifiPass888|access_token=NetKeyAccTok999"
        )
        assertTrue(vpsJson.contains("\"schema\":\"netsentinel-v1.2\""))
        assertFalse("Port banner secret must never leak to VPS JSON", vpsJson.contains("CamBannerSecret99!"))
        assertFalse("Port note secret must never leak to VPS JSON", vpsJson.contains("PortNoteSecret77"))
        assertFalse("Router URI password must be redacted in VPS JSON", vpsJson.contains("RouterVaultPass88"))
        assertFalse("Router API key must be redacted in VPS JSON", vpsJson.contains("sk-live-secret-555"))
        assertFalse("Alert query password must be redacted in VPS JSON", vpsJson.contains("SuperUserPass42"))
        assertFalse("Alert query token must be redacted in VPS JSON", vpsJson.contains("tok_secret_12345"))
        assertFalse("Alert Bearer token must be redacted in VPS JSON", vpsJson.contains("eyJhbGciOi.secretPayload.sig"))
        assertFalse("Underscore-prefixed access_token must be redacted", vpsJson.contains("AccTokVal111"))
        assertFalse("Underscore-prefixed refresh_token must be redacted", vpsJson.contains("RefTokVal222"))
        assertFalse("Underscore-prefixed wifi_password must be redacted", vpsJson.contains("WifiPassVal333"))
        assertFalse("Underscore-prefixed client_secret must be redacted", vpsJson.contains("CliSecVal444"))
        assertFalse("Underscore-prefixed wpa_psk must be redacted", vpsJson.contains("WpaPskVal555"))
        assertFalse("JSON-quoted password must be redacted", vpsJson.contains("JsonPassVal666"))
        assertFalse("JSON-quoted api_token must be redacted", vpsJson.contains("JsonApiTok777"))
        assertFalse("Secret-bearing networkKey wifi_password must be redacted", vpsJson.contains("NetKeyWifiPass888"))
        assertFalse("Secret-bearing networkKey access_token must be redacted", vpsJson.contains("NetKeyAccTok999"))
        assertTrue("Non-secret networkKey prefix must be preserved", vpsJson.contains("wifi|ssid=Corp_WiFi"))
        assertTrue("networkProfileId must be serialized", vpsJson.contains("\"networkProfileId\":\"prof-hq-sec\""))
        assertTrue("Inline secrets must be replaced with [REDACTED]", vpsJson.contains("[REDACTED]"))

        val polRules = VpsSyncClient.parsePolicyRules("""{"rules":[{"type":"BLOCK_DOMAIN","value":"*.malware.test","reason":"VPS Policy"}]}""")
        assertEquals(1, polRules.size)
        assertEquals("*.malware.test", polRules[0].value)
    }

    @Test
    fun adversarialMalformedPacketAndProtocolFuzzing() {
        // 1. Truncated / corrupt IPv4, TCP, UDP packets must return null safely without throwing
        assertNull(PacketCodec.parseIpv4(ByteArray(0)))
        assertNull(PacketCodec.parseIpv4(ByteArray(19)))
        assertNull(PacketCodec.parseIpv4(byteArrayOf(0x60, 0, 0, 20) + ByteArray(16))) // IPv6 version=6
        assertNull(PacketCodec.parseIpv4(byteArrayOf(0x40, 0, 0, 20) + ByteArray(16))) // IHL=0 invalid
        assertNull(PacketCodec.parseIpv4(byteArrayOf(0x4F, 0, 0, 20) + ByteArray(16))) // IHL=60 > totalLen=20

        val validIp = PacketCodec.parseIpv4(
            PacketCodec.buildIpv4UdpPacket(byteArrayOf(10, 0, 0, 1), 1000, byteArrayOf(8, 8, 8, 8), 53, byteArrayOf(1))
        )!!
        assertNull(PacketCodec.parseTcp(ByteArray(25), validIp)) // payload too short for TCP

        // 2. Infinite DNS pointer compression loop (0xC0 0x0C pointing back to offset 12!) must NOT hang or crash
        val dnsLoop = ByteArray(20)
        PacketCodec.writeU16(dnsLoop, 0, 0xABCD)
        PacketCodec.writeU16(dnsLoop, 4, 1) // QDCOUNT=1
        dnsLoop[12] = 0xC0.toByte()
        dnsLoop[13] = 0x0C.toByte()
        // Should terminate cleanly due to guard <= 64 and explicitly return null
        assertNull("Infinite DNS compression pointer loop must return null", DpiInspector.parseDnsPacket(dnsLoop))

        // 3. Truncated / hostile TLS record
        assertNull(DpiInspector.extractTlsSni(byteArrayOf(0x16, 0x03, 0x01, 0x7F, 0xFF.toByte()) + ByteArray(45)))

        // 4. Truncated / corrupt SNMP BER response
        assertTrue(SnmpClient.decodeSnmpResponse(byteArrayOf(0x30, 0x82.toByte(), 0xFF.toByte(), 0xFF.toByte())).isEmpty())
        assertTrue(SnmpClient.decodeSnmpResponse(ByteArray(0)).isEmpty())

        // 5. Bogus NetFlow v5 count=65535 on 30-byte packet must not throw ArrayIndexOutOfBounds
        val bogusNf = ByteArray(30)
        PacketCodec.writeU16(bogusNf, 0, 5)
        PacketCodec.writeU16(bogusNf, 2, 65535)
        assertTrue(TelemetryParsers.parseNetFlowV5(bogusNf).isEmpty())

        // 6. MikroTik truncated stream
        assertEquals(-1, MikroTikApiClient.decodeLength(ByteArrayInputStream(ByteArray(0))))
    }

    @Test
    fun wifiDuplicateBssidDeduplicationAndOtaValidation() {
        val dupAps = listOf(
            WifiApRecord("Corp", "AA:BB:CC:DD:EE:01", "Cisco", -72, 2412, 1, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false),
            WifiApRecord("Corp", "AA:BB:CC:DD:EE:01", "Cisco", -54, 2412, 1, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false),
            WifiApRecord("Guest", "AA:BB:CC:DD:EE:02", "Cisco", -66, 5180, 36, "5 GHz", 80, "[ESS]", "OPEN", true)
        )
        val deduped = WifiSpectrumAnalyzer.deduplicateAccessPoints(dupAps)
        assertEquals(2, deduped.size)
        assertEquals(-54, deduped.first { it.bssid == "AA:BB:CC:DD:EE:01" }.rssiDbm)

        // OTA manifest URL enforcement
        val manifest = OtaUpdater.parseUpdateManifest(
            """{"versionCode":6,"versionName":"1.5.0","apkUrl":"https://soc.tuannguyenminh.com/downloads/NetSentinelOS.apk","sha256":"deadbeef"}"""
        )
        assertTrue(SecurityConfigValidator.validateHttpsUrl(manifest.apkUrl).ok)
        assertFalse(SecurityConfigValidator.validateHttpsUrl("http://soc.tuannguyenminh.com/downloads/NetSentinelOS.apk").ok)
    }

    @Test
    fun bidirectionalEndToEndPipelineMatrix() {
        // FORWARD: LAN Asset -> Router Fusion -> DPI Exfil & Tunneling -> Correlation -> AI Rules -> Firewall Block
        val rawDevice = NetworkDevice(
            ip = "192.168.10.88",
            mac = "",
            riskLevel = RiskLevel.HIGH,
            openPorts = listOf(PortFinding(554, "TCP", "RTSP Camera", risk = RiskLevel.HIGH))
        )
        val (fusedDevs, fusedCnt) = ThreatCorrelationEngine.fuseRouterLeasesIntoDevices(
            listOf(rawDevice),
            listOf(DhcpLeaseEntry("192.168.10.88", "44:19:B6:11:22:33", "CAM-GATE-1", "bound")),
            "192.168.10.1"
        )
        assertEquals(1, fusedCnt)

        val suspiciousDns = DnsWhoisSubnetTools.buildDnsQueryPacket("x9k2m8p4q1w7e3r5t6y8u2i4o6a1s3d5f7g9.c2-drop.invalid", 16)
        val dpiVerdict = DpiInspector.inspect(PacketCodec.PROTO_UDP, "192.168.10.88", 53000, "8.8.8.8", 53, suspiciousDns)
        assertEquals(RiskLevel.HIGH, dpiVerdict.risk)

        val outPkt = PacketRecord(
            id = 99L,
            protocol = dpiVerdict.protocol,
            direction = TrafficDirection.OUTBOUND,
            srcIp = "192.168.10.88",
            srcPort = 53000,
            dstIp = "45.33.32.156",
            dstPort = 443,
            sizeBytes = 2048,
            hostOrSni = dpiVerdict.hostOrSni
        )
        val corr = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.10.5", gatewayIp = "192.168.10.1"),
            wan = WanTelemetry(publicIp = "203.0.113.9", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = fusedDevs,
            alerts = emptyList(),
            packets = listOf(outPkt),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null,
            fusedFromRouterCount = fusedCnt
        )
        assertEquals(1, corr.exposedOutboundCount)

        // REVERSE: VPS Policy + AI Rule -> DPI Firewall blocks the exact destination IP & Domain immediately
        val vpsPolicies = VpsSyncClient.parsePolicyRules(
            """{"rules":[{"type":"BLOCK_DOMAIN","value":"*.c2-drop.invalid","reason":"VPS SOC Block"}]}"""
        )
        val aiRules = AiNetworkAnalyzer.extractSuggestedRules(
            "Khuyến nghị chặn ngay: [RULE:BLOCK_IP|45.33.32.156|Camera đẩy dữ liệu ra WAN trái phép]"
        )
        val activeFwRules = (vpsPolicies + aiRules).mapIndexed { i, r ->
            FirewallRule("fw-$i", r.type, r.value, enabled = true, description = r.reason)
        }
        val fwEngine = FirewallDlpEngine()
        assertTrue(fwEngine.evaluateRules(activeFwRules, "8.8.8.8", 53, dpiVerdict.hostOrSni).blocked)
        assertTrue(fwEngine.evaluateRules(activeFwRules, "45.33.32.156", 443, "").blocked)
        assertFalse(fwEngine.evaluateRules(activeFwRules, "1.1.1.1", 443, "google.com").blocked)
    }

    @Test
    fun wifiSpectrumChannelOverlapAndConfigDiff() {
        assertEquals("2.4 GHz" to 6, WifiSpectrumAnalyzer.frequencyToBandAndChannel(2437))
        assertEquals("5 GHz" to 36, WifiSpectrumAnalyzer.frequencyToBandAndChannel(5180))
        assertEquals("6 GHz" to 1, WifiSpectrumAnalyzer.frequencyToBandAndChannel(5955))

        assertTrue(WifiSpectrumAnalyzer.classifyWifiSecurity("[ESS]").second)
        assertTrue(WifiSpectrumAnalyzer.classifyWifiSecurity("[WPA2-PSK-CCMP][WPS][ESS]").second)
        assertFalse(WifiSpectrumAnalyzer.classifyWifiSecurity("[WPA3-SAE-CCMP][ESS]").second)

        val aps = listOf(
            WifiApRecord("A1", "00:11:22:33:44:01", "Cisco", -50, 2412, 1, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false),
            WifiApRecord("A2", "00:11:22:33:44:02", "Cisco", -55, 2412, 1, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false),
            WifiApRecord("A3", "00:11:22:33:44:03", "Ubiquiti", -52, 2437, 6, "2.4 GHz", 20, "[WPA2]", "WPA2-PSK", false)
        )
        val (_, best24, _) = WifiSpectrumAnalyzer.analyzeChannelOverlap(aps)
        assertEquals(11, best24) // Ch 1 and Ch 6 congested -> Ch 11 cleanest!

        val oldCfg = "/ip service set telnet disabled=no\n/ip service set ssh disabled=no\n/ip firewall filter add action=accept"
        val newCfg = "/ip service set telnet disabled=yes\n/ip service set ssh disabled=no\n/ip firewall filter add action=accept\n/ip firewall filter add action=drop"
        val diff = ConfigDiffEngine.computeDiff(oldCfg, newCfg)
        assertEquals(2, diff.addedCount)
        assertEquals(1, diff.removedCount)
        assertEquals(2, diff.unchangedCount)
    }

    @Test
    fun aiAutoSentinelCoverageCooldownAndVerdictParsing() {
        val local = LocalNetworkSnapshot(
            isConnected = true,
            localIp = "192.168.10.20",
            subnetCidr = "192.168.10.0/24",
            gatewayIp = "192.168.10.1",
            gatewayMac = "D4:CA:6D:00:11:22"
        )
        val wan = WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true, lastUpdatedMs = 1_700_000_000_000L)
        val dev = NetworkDevice(ip = "192.168.10.50", isOnline = true, isTrusted = false)
        val wifi = WifiScanSnapshot(
            accessPoints = listOf(
                WifiApRecord("Corp", "00:11:22:33:44:55", "Cisco", -55, 5180, 36, "5 GHz", 80, "[WPA2]", "WPA2", false, true)
            )
        )

        // 1. 10-sensor omniscient coverage matrix accuracy (including MESH & DEEP_AUDIT)
        val cov = AiAutoSentinelEngine.computeSensorCoverage(
            localNet = local,
            devices = listOf(dev),
            wifiScan = wifi,
            vpnRunning = true,
            collectorRunning = false,
            wan = wan,
            hasRouterData = true,
            forensics = DeepForensicsReport(capturedAtMs = 1_700_000_000_000L),
            activeProfileName = "Corp-VNPT",
            meshReport = MeshTopologyReport(analyzedAtMs = 1_700_000_000_000L, ssid = "Corp", nodeCount = 2, radioCount = 4),
            deepAudit = DeepSystemAuditReport(auditedAtMs = 1_700_000_000_000L, targetsAuditedCount = 3)
        )
        assertEquals(10, cov.size)
        assertEquals(9, cov.count { it.active })
        assertFalse(cov.first { it.key == "SOC" }.active)
        assertTrue(cov.first { it.key == "MESH" }.active)
        assertTrue(cov.first { it.key == "DEEP_AUDIT" }.active)
        assertTrue(cov.first { it.key == "ROUTER" }.active)
        assertTrue(cov.first { it.key == "FORENSICS" }.active)
        assertTrue(cov.first { it.key == "PROFILE" }.active)

        // 2. Deterministic posture fingerprint & sensitivity
        val corrClean = CorrelationReport(healthScore = 95)
        val fp1 = AiAutoSentinelEngine.computePostureFingerprint(local, listOf(dev), emptyList(), corrClean, emptyList(), wan)
        val fp2 = AiAutoSentinelEngine.computePostureFingerprint(local, listOf(dev), emptyList(), corrClean, emptyList(), wan)
        assertEquals(fp1, fp2)
        val alert = SecurityAlert("a1", severity = AlertSeverity.CRITICAL, category = AlertCategory.ARP_SPOOF, title = "ARP", detail = "Spoof", sourceIp = "192.168.10.99")
        val fpChanged = AiAutoSentinelEngine.computePostureFingerprint(local, listOf(dev), listOf(alert), corrClean.copy(evilTwinCount = 1), emptyList(), wan)
        assertNotEquals(fp1, fpChanged)

        // 3. Smart trigger gate: disabled / first-run / unchanged / normal cooldown / critical 90s bypass
        val aiCfg = AiProviderConfig(baseUrl = "https://9r.nobihome.vn/v1", apiKey = "sk-test", selectedModel = "gpt-4o")
        val t0 = 1_700_000_000_000L
        assertFalse(AiAutoSentinelEngine.shouldTriggerAutoAnalysis(AiAutoObserverConfig(enabled = false), aiCfg, fp1, corrClean, t0))
        assertTrue(AiAutoSentinelEngine.shouldTriggerAutoAnalysis(AiAutoObserverConfig(enabled = true, lastRunEpochMs = 0L), aiCfg, fp1, corrClean, t0))

        val ranCfg = AiAutoObserverConfig(enabled = true, cooldownMinutes = 10, lastObservedFingerprint = fp1, lastRunEpochMs = t0)
        // Same fingerprint even after 15 minutes -> skip (zero token waste!)
        assertFalse(AiAutoSentinelEngine.shouldTriggerAutoAnalysis(ranCfg, aiCfg, fp1, corrClean, t0 + 15 * 60_000L))
        // Changed fingerprint before 10 min normal cooldown -> wait
        assertFalse(AiAutoSentinelEngine.shouldTriggerAutoAnalysis(ranCfg, aiCfg, fpChanged, corrClean, t0 + 5 * 60_000L))
        // Changed fingerprint after 10 min normal cooldown -> trigger
        assertTrue(AiAutoSentinelEngine.shouldTriggerAutoAnalysis(ranCfg, aiCfg, fpChanged, corrClean, t0 + 11 * 60_000L))
        // CRITICAL finding bypasses 10 min cooldown after 90s!
        val corrCrit = CorrelationReport(
            healthScore = 40,
            evilTwinCount = 1,
            findings = listOf(CorrelatedFinding("f1", AlertSeverity.CRITICAL, "Evil Twin", "Rogue AP", emptyList(), "Block"))
        )
        assertFalse(AiAutoSentinelEngine.shouldTriggerAutoAnalysis(ranCfg, aiCfg, fpChanged, corrCrit, t0 + 60_000L))
        assertTrue(AiAutoSentinelEngine.shouldTriggerAutoAnalysis(ranCfg, aiCfg, fpChanged, corrCrit, t0 + 95_000L))

        // 4. Structured Executive Verdict parsing
        val rawAi = """
            [SEVERITY:CRITICAL]
            [HEADLINE:Phát hiện Evil Twin giả mạo SSID Corp & Camera 192.168.10.50 đẩy WAN]
            [ACTION:Cô lập ngay IP 192.168.10.50 trên MikroTik và tắt AP giả DE:AD:BE:EF:00:01]
            [RULE:BLOCK_IP|45.33.32.156|Chặn máy chủ C2 nhận luồng Camera]
            [RULE:BLOCK_DOMAIN|*.evil-exfil.net|Chặn DNS tunneling]
            - Thiết bị Camera chưa tin cậy đang gửi lưu lượng ra ngoài.
            - Điểm mù: Syslog/NetFlow đang tắt.
        """.trimIndent()
        val verdict = AiAutoSentinelEngine.parseExecutiveVerdict(rawAi, "gemini-2.5-pro")
        assertEquals(AlertSeverity.CRITICAL, verdict.severity)
        assertTrue(verdict.headline.contains("Evil Twin"))
        assertTrue(verdict.immediateAction.contains("192.168.10.50"))
        assertEquals(2, verdict.suggestedRules.size)
        assertFalse(verdict.summary.contains("[SEVERITY:"))
        assertTrue(verdict.summary.contains("Điểm mù"))
    }

    @Test
    fun deepDeviceFingerprintingMdnsUpnpOnvifHttpTlsSynthesis() {
        // 1. UPnP XML parser
        val upnpXml = """
            <root><device>
              <friendlyName>Router-Phong-IT</friendlyName>
              <manufacturer>MikroTik</manufacturer>
              <modelName>RB4011iGS+</modelName>
              <modelNumber>RB4011</modelNumber>
            </device></root>
        """.trimIndent()
        val upnp = DeviceFingerprintEngine.parseUpnpXml(upnpXml)!!
        assertEquals("Router-Phong-IT", upnp.friendlyName)
        assertEquals("MikroTik", upnp.manufacturer)
        assertEquals("RB4011iGS+", upnp.modelName)

        // 2. ONVIF WS-Discovery Scope metadata extraction
        val onvifXml = "<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Hikvision%20Cam01 onvif://www.onvif.org/hardware/DS-2CD2143G2-I</d:Scopes>"
        val (camName, camHw) = DeviceFingerprintEngine.extractOnvifScopeMetadata(onvifXml)
        assertEquals("Hikvision Cam01", camName)
        assertEquals("DS-2CD2143G2-I", camHw)

        // 3. HTTP Title + Server + Cleartext Basic Auth fault detection
        val rawHttp = "HTTP/1.1 401 Unauthorized\r\nServer: MikroTik-HttpBox\r\nWWW-Authenticate: Basic realm=\"RouterOS Admin\"\r\n\r\n<html><head><title>RouterOS router configuration page</title></head></html>"
        val httpId = DeviceFingerprintEngine.parseHttpIdentityResponse(80, rawHttp)!!
        assertEquals("MikroTik-HttpBox", httpId.serverHeader)
        assertEquals("RouterOS router configuration page", httpId.title)
        assertEquals("RouterOS Admin", httpId.authRealm)
        assertTrue(httpId.usesCleartextBasicAuth)

        // 4. TLS Subject DN field extraction
        val dn = "CN=unifi-office.lan, O=Ubiquiti Inc., C=US"
        assertEquals("unifi-office.lan", DeviceFingerprintEngine.extractDistinguishedField(dn, "CN"))
        assertEquals("Ubiquiti Inc.", DeviceFingerprintEngine.extractDistinguishedField(dn, "O"))

        // 5. mDNS query & binary response parsing (A record: "nas-ketoan.local")
        val mdnsQ = DeviceFingerprintEngine.buildMdnsPtrQuery("_http._tcp.local")
        assertTrue(mdnsQ.size > 20)
        val mdnsResp = ByteArrayOutputStream().apply {
            // Header: ID=0, Flags=0x8400, QD=0, AN=1, NS=0, AR=0
            write(byteArrayOf(0, 0, 0x84.toByte(), 0, 0, 0, 0, 1, 0, 0, 0, 0))
            // Name: nas-ketoan.local
            val l1 = "nas-ketoan".toByteArray()
            val l2 = "local".toByteArray()
            write(l1.size); write(l1)
            write(l2.size); write(l2)
            write(0)
            // Type A(1), Class IN(1), TTL(120), RDLength(4), IP 192.168.1.200
            write(byteArrayOf(0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192.toByte(), 168.toByte(), 1, 200.toByte()))
        }.toByteArray()
        val parsedMdns = DeviceFingerprintEngine.parseMdnsResponseNames(mdnsResp, mdnsResp.size)
        assertTrue(parsedMdns.contains("HOST:nas-ketoan"))

        // 6. Full Synthesis merges identity + faults accurately without needing ARP MAC
        val syn = DeviceFingerprintEngine.synthesizeIdentity(
            ip = "192.168.88.1",
            mac = "",
            isGateway = true,
            isLocalDevice = false,
            netbiosName = "",
            rdnsName = "",
            mdnsTokens = emptyList(),
            upnpMeta = upnp,
            onvifName = "",
            onvifHardware = "",
            httpIdentity = httpId,
            tlsIdentity = null,
            sshBanner = "SSH-2.0-ROSSSH",
            rtspBanner = "",
            snmpIdentity = DeviceFingerprintEngine.SnmpQuickIdentity("CORE-MK-01", "RouterOS RB4011iGS+"),
            openPorts = listOf(
                PortFinding(23, "TCP", "Telnet", risk = RiskLevel.CRITICAL),
                PortFinding(80, "TCP", "HTTP Web Admin", risk = RiskLevel.MEDIUM),
                PortFinding(8291, "TCP", "MikroTik WinBox", risk = RiskLevel.MEDIUM)
            ),
            baseServices = emptyList()
        )
        assertEquals("CORE-MK-01", syn.hostname)
        assertEquals("MikroTik", syn.vendor)
        assertEquals("MikroTik RouterOS", syn.osHint)
        assertTrue(syn.modelName.contains("RB4011iGS+"))
        assertEquals(DeviceCategory.ROUTER, syn.category)
        assertTrue(syn.detectedFaults.any { it.contains("Telnet") })
        assertTrue(syn.detectedFaults.any { it.contains("Basic Auth") })
        assertTrue(syn.detectedFaults.any { it.contains("SNMPv2c") })
    }

    @Test
    fun routerAutomationCommandParsingAndDestructiveSafetyGuard() {
        val aiOutput = """
            [SEVERITY:HIGH]
            [HEADLINE:Router MikroTik đang mở Telnet 23 và có thiết bị lạ 192.168.88.99]
            [ACTION:Tắt ngay dịch vụ Telnet và chặn IP 192.168.88.99 trên Router]
            [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|telnet|Tắt Telnet cleartext cổng 23|/ip service set telnet disabled=no]
            [ROUTER_CMD:MIKROTIK_BLOCK_IP|ADD|192.168.88.99|Cô lập IP lạ 192.168.88.99|/ip firewall address-list remove [find address=192.168.88.99]]
            [ROUTER_CMD:MIKROTIK_DNS_HARDEN|SET|1.1.1.1,8.8.8.8|Đặt DNS an toàn Cloudflare/Google|/ip dns set servers=192.168.1.1]
            [ROUTER_CMD:SSH_CLI|EXEC|/system reset-configuration no-defaults=yes|Lệnh phá hủy phải bị chặn|Không có]
            [ROUTER_CMD:SSH_CLI|EXEC|rm -rf /etc/config|Lệnh xóa file phải bị chặn|Không có]
        """.trimIndent()

        val actions = RouterAutomationEngine.extractRouterActions(aiOutput)
        assertEquals(5, actions.size)

        val disableTelnet = actions.first { it.target == RouterCommandTarget.MIKROTIK_DISABLE_SERVICE }
        assertEquals(CommandRiskLevel.SAFE, disableTelnet.riskLevel)
        assertEquals("telnet", disableTelnet.payload)

        val blockIp = actions.first { it.target == RouterCommandTarget.MIKROTIK_BLOCK_IP }
        assertEquals(CommandRiskLevel.SAFE, blockIp.riskLevel)
        assertEquals("192.168.88.99", blockIp.payload)

        val dns = actions.first { it.target == RouterCommandTarget.MIKROTIK_DNS_HARDEN }
        assertEquals(CommandRiskLevel.MODERATE, dns.riskLevel)

        // Destructive commands MUST be strictly classified as BLOCKED
        val blockedCmds = actions.filter { it.riskLevel == CommandRiskLevel.BLOCKED }
        assertEquals(2, blockedCmds.size)

        // Executive verdict strips [ROUTER_CMD:...] from prose and attaches only non-BLOCKED parsed actions
        val verdict = AiAutoSentinelEngine.parseExecutiveVerdict(aiOutput, "gpt-4o")
        assertEquals(3, verdict.suggestedRouterActions.size)
        assertTrue(verdict.suggestedRouterActions.none { it.riskLevel == CommandRiskLevel.BLOCKED })
        assertFalse(verdict.summary.contains("[ROUTER_CMD:"))
    }

    @Test
    fun aiPlainUserReportParsingSafeAutoSplitAndFriendlyLabels() {
        val plainAiResp = """
            [STATUS:NGUY_HIEM]
            [HEADLINE:Phát hiện 1 máy lạ dùng ké Wi-Fi và Router đang mở cổng Telnet nguy hiểm]
            [SUMMARY:Mạng hiện có 8 thiết bị đang chạy. Có 1 điện thoại lạ mới vào mạng và cục phát chính đang bật cổng điều khiển cũ rất dễ bị dò mật khẩu.]
            [ISSUE:CRITICAL|Router chính RB4011iGS+ đang bật cổng Telnet|Cổng cũ không mã hóa, người xấu ngồi trong mạng có thể đọc trộm mật khẩu quản trị|Tắt cổng Telnet ngay (AI có thể tự tắt giúp bạn an toàn)]
            [ISSUE:HIGH|Thiết bị lạ 192.168.88.99 đang dùng mạng|Thiết bị này chưa được bạn cho phép nhưng vẫn đang truy cập Internet|Bấm nút chặn thiết bị này hoặc đổi mật khẩu Wi-Fi]
            [ADVICE:Đặt mật khẩu Wi-Fi dài tối thiểu 12 ký tự có chữ và số]
            [ADVICE:Tách riêng mạng cho Camera để đảm bảo riêng tư]
            [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|telnet|Tắt cổng Telnet kém an toàn|/ip service set telnet disabled=no]
            [ROUTER_CMD:MIKROTIK_DNS_HARDEN|SET|1.1.1.1,8.8.8.8|Đổi DNS sang 1.1.1.1|/ip dns set servers=192.168.1.1]
            [ROUTER_CMD:SSH_CLI|EXEC|/system reset-configuration|Lệnh nguy hiểm phải bị chặn|Không có]
        """.trimIndent()

        // 1. Safe auto-fix split: Telnet disable is SAFE auto; DNS harden is MODERATE (needs confirm); reset is BLOCKED!
        val (safeAuto, needsConfirm) = AiUserReportParser.extractAllSafeAutoActions(plainAiResp)
        assertEquals(1, safeAuto.size)
        assertEquals(RouterCommandTarget.MIKROTIK_DISABLE_SERVICE, safeAuto[0].target)
        assertEquals(1, needsConfirm.size)
        assertEquals(RouterCommandTarget.MIKROTIK_DNS_HARDEN, needsConfirm[0].target)

        // 2. Friendly plain-Vietnamese action labels contain no ugly CLI syntax
        val friendlyLabel = AiUserReportParser.toPlainVietnameseActionLabel(safeAuto[0])
        assertTrue(friendlyLabel.contains("Tắt cổng điều khiển"))
        assertFalse(friendlyLabel.contains("/ip service"))

        // 3. Parse final plain user report cleanly with all bracket tags stripped
        val report = AiUserReportParser.parseFinalUserReport(
            aiText = plainAiResp,
            userRequest = "Kiểm tra mạng giúp mình",
            modelUsed = "gemini-2.5-pro",
            autoFixedItems = listOf("Đã tự động thực hiện: $friendlyLabel"),
            pendingActions = needsConfirm,
            pendingRules = emptyList(),
            devicesChecked = 8,
            wifiApsChecked = 5
        )
        assertEquals(SimpleHealthStatus.NGUY_HIEM, report.status)
        assertTrue(report.headline.contains("máy lạ"))
        assertTrue(report.plainSummary.contains("8 thiết bị"))
        assertEquals(2, report.foundIssues.size)
        assertEquals(AlertSeverity.CRITICAL, report.foundIssues[0].severity)
        assertEquals(2, report.bestAdvice.size)
        assertEquals(1, report.autoFixedItems.size)
        assertEquals(1, report.pendingActions.size)
        assertFalse(report.technicalReport.contains("[STATUS:"))
        assertFalse(report.technicalReport.contains("[ISSUE:"))
        assertFalse(report.technicalReport.contains("[ROUTER_CMD:"))
    }

    @Test
    fun webViewAiBridgeDomParsingActionsAndJsSafety() {
        // 1. Double-encoded WebView.evaluateJavascript JSON parsing (including password redaction check)
        val innerJson = """{"url":"http://192.168.1.1/wlan.htm","title":"VNPT iGate GW040","headings":["Wireless 2.4G","Security"],"inputs":["#ssid | type=text | label=SSID | val=CorpWiFi","#pass | type=password | label=Key | val=***REDACTED***"],"buttons":["#btnSave => Apply"],"visibleText":"Wireless settings page"}"""
        val doubleEncoded = "\"${innerJson.replace("\\", "\\\\").replace("\"", "\\\"")}\""
        val snap = WebViewAiBridge.parseDomSnapshotJson(doubleEncoded)
        assertEquals("http://192.168.1.1/wlan.htm", snap.url)
        assertEquals("VNPT iGate GW040", snap.title)
        assertEquals(2, snap.inputs.size)
        assertTrue(snap.inputs[1].contains("***REDACTED***"))
        assertEquals(1, snap.buttons.size)

        // 2. [WEB_ACTION:...] directive extraction & JS generation
        val aiText = """
            Trang hiện tại là VNPT iGate GW040.
            [WEB_ACTION:FILL|#dns1|1.1.1.1|Điền DNS Cloudflare 1.1.1.1]
            [WEB_ACTION:SELECT|#wifi_ch|11|Chọn kênh Wi-Fi 11 ít nhiễu]
            [WEB_ACTION:TOGGLE|#wps_en|false|Tắt WPS bảo mật]
            [WEB_ACTION:CLICK|#btnSave||Bấm nút Apply lưu cấu hình]
        """.trimIndent()
        val webActs = WebViewAiBridge.extractWebActions(aiText)
        assertEquals(4, webActs.size)
        assertEquals(WebDomActionType.FILL, webActs[0].type)
        assertEquals("1.1.1.1", webActs[0].value)
        assertEquals(WebDomActionType.TOGGLE, webActs[2].type)
        assertEquals("false", webActs[2].value)
        assertEquals(WebDomActionType.CLICK, webActs[3].type)

        val jsFill = WebViewAiBridge.buildActionExecutionJs(webActs[0])
        assertTrue(jsFill.contains("#dns1"))
        assertTrue(jsFill.contains("1.1.1.1"))
        assertTrue(jsFill.contains("HTMLTextAreaElement.prototype"))
        assertFalse(AiUserReportParser.stripAllControlTags(aiText).contains("[WEB_ACTION:"))

        val jsAutofill = WebViewAiBridge.buildCredentialAutofillJs("admin", "P@ss\"123")
        assertTrue(jsAutofill.contains("HTMLInputElement.prototype"))
        assertTrue(jsAutofill.contains("P@ss\\\"123"))
        assertTrue(jsAutofill.contains("offsetParent !== null"))
    }

    @Test
    fun fullAuthorityRouterConfigActionsQosIsolateNatWifiDhcp() {
        val aiCmds = """
            [ROUTER_CMD:MIKROTIK_ISOLATE_WAN|ADD|192.168.1.64|Cô lập Camera kho không cho ra Internet|/ip firewall filter remove [find comment~"Isolate"]]
            [ROUTER_CMD:MIKROTIK_QOS_LIMIT|ADD|192.168.1.88::5M/10M|Giới hạn băng thông máy tải nặng|/queue simple remove [find comment~"QoS"]]
            [ROUTER_CMD:MIKROTIK_NAT_PORT_FORWARD|ADD|tcp:8443:192.168.1.10:443|Mở cổng HTTPS nội bộ|/ip firewall nat remove [find comment~"NAT"]]
            [ROUTER_CMD:MIKROTIK_WIFI_CONFIG|SET|wlan1::Corp-5G::5180|Tối ưu kênh 5GHz|/interface wireless set wlan1 frequency=auto]
            [ROUTER_CMD:MIKROTIK_DHCP_STATIC|ADD|192.168.1.64::44:19:B6:11:22:33::CAM-KHO|Cố định IP Camera|/ip dhcp-server lease remove [find address=192.168.1.64]]
            [ROUTER_CMD:SSH_CLI|EXEC|/system reset-configuration|Cấm tuyệt đối|Không có]
        """.trimIndent()

        val parsed = RouterAutomationEngine.extractRouterActions(aiCmds)
        assertEquals(6, parsed.size)
        assertEquals(1, parsed.count { it.riskLevel == CommandRiskLevel.BLOCKED })

        // ADVISORY_ONLY: 0 auto, 5 confirm (blocked excluded)
        val (advAuto, advConfirm) = AiUserReportParser.splitActionsByAuthority(aiCmds, AiAuthorityLevel.ADVISORY_ONLY)
        assertEquals(0, advAuto.size)
        assertEquals(5, advConfirm.size)

        // SAFE_AUTO: 3 SAFE (Isolate WAN, QoS, DHCP Static) auto; 2 MODERATE (NAT, Wi-Fi) confirm
        val (safeAuto, safeConfirm) = AiUserReportParser.splitActionsByAuthority(aiCmds, AiAuthorityLevel.SAFE_AUTO)
        assertEquals(3, safeAuto.size)
        assertEquals(2, safeConfirm.size)

        // FULL_AUTOPILOT: 3 SAFE actions auto-execute; NAT Port Forward & Wi-Fi config require explicit confirmation; reset STILL strictly blocked!
        val (fullAuto, fullConfirm) = AiUserReportParser.splitActionsByAuthority(aiCmds, AiAuthorityLevel.FULL_AUTOPILOT)
        assertEquals(3, fullAuto.size)
        assertEquals(2, fullConfirm.size)
        assertTrue(fullConfirm.any { it.target == RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD })
        assertTrue(fullConfirm.any { it.target == RouterCommandTarget.MIKROTIK_WIFI_CONFIG })
        assertTrue(fullAuto.none { it.riskLevel == CommandRiskLevel.BLOCKED })
    }

    @Test
    fun networkContextIsolationAndRouterMatchingAcrossNetworkSwitches() {
        val officeFloor1 = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            wifiSsid = "Corp_Office",
            wifiBssid = "AA:BB:CC:11:22:01",
            localIp = "192.168.88.45",
            prefixLength = 24,
            subnetCidr = "192.168.88.0/24",
            gatewayIp = "192.168.88.1",
            gatewayMac = "D4:CA:6D:00:11:22"
        )
        val officeFloor2 = officeFloor1.copy(wifiBssid = "AA:BB:CC:11:22:02", localIp = "192.168.88.45")
        val homeWifi = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            wifiSsid = "Home_FPT",
            wifiBssid = "11:22:33:44:55:66",
            localIp = "192.168.1.20",
            prefixLength = 24,
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            gatewayMac = "CC:2D:E0:AA:BB:CC"
        )
        val cellular4g = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "CELLULAR",
            localIp = "10.120.4.9"
        )
        val offline = LocalNetworkSnapshot(isConnected = false)

        val kOffice1 = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(officeFloor1)
        val kOffice2 = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(officeFloor2)
        val kHome = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(homeWifi)
        val kCell = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(cellular4g)
        val kOffline = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(offline)

        // Corporate multi-AP roaming keeps SAME workspace key
        assertEquals(kOffice1, kOffice2)
        assertFalse(com.lanwan.sentinel.engine.lan.NetworkContextManager.isNetworkSwitch(kOffice1, kOffice2))

        // Switching Office -> Home or Wi-Fi -> 4G triggers clean network switch
        assertTrue(com.lanwan.sentinel.engine.lan.NetworkContextManager.isNetworkSwitch(kOffice1, kHome))
        assertTrue(com.lanwan.sentinel.engine.lan.NetworkContextManager.isNetworkSwitch(kHome, kCell))

        // Brief offline drop does NOT trigger wipe
        assertEquals("", kOffline)
        assertFalse(com.lanwan.sentinel.engine.lan.NetworkContextManager.isNetworkSwitch(kOffice1, kOffline))

        // Router matching selects ONLY the router belonging to current network!
        val officeRouter = RouterProfile(
            id = "rtr-office",
            name = "MikroTik Office",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.88.1",
            mac = "D4:CA:6D:00:11:22"
        )
        val homeRouter = RouterProfile(
            id = "rtr-home",
            name = "FPT Home",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.1.1"
        )
        val routers = listOf(officeRouter, homeRouter)

        assertEquals("rtr-office", com.lanwan.sentinel.engine.lan.NetworkContextManager.matchRouterForNetwork(routers, officeFloor1)?.id)
        assertEquals("rtr-home", com.lanwan.sentinel.engine.lan.NetworkContextManager.matchRouterForNetwork(routers, homeWifi)?.id)
        assertNull(com.lanwan.sentinel.engine.lan.NetworkContextManager.matchRouterForNetwork(routers, cellular4g))

        val cafeWifi = homeWifi.copy(wifiSsid = "Highlands_Cafe", subnetCidr = "172.16.50.0/24", localIp = "172.16.50.88", gatewayIp = "172.16.50.1", gatewayMac = "00:11:22:33:44:55")
        assertNull(com.lanwan.sentinel.engine.lan.NetworkContextManager.matchRouterForNetwork(routers, cafeWifi))

        // Redacted AI snapshot clearly tags active network context & prevents wrong-network router confusion
        val snapText = AiNetworkAnalyzer.buildRedactedSnapshot(
            siteName = "",
            localNet = homeWifi,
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
            savedRouters = routers
        )
        assertTrue(snapText.contains("Wi-Fi Home_FPT (192.168.1.0/24)"))
        assertTrue(snapText.contains("[KHỚP MẠNG HIỆN TẠI] Router='FPT Home'"))
        assertFalse("Other-network router must be omitted to avoid cross-profile leakage", snapText.contains("MikroTik Office"))
    }

    @Test
    fun auditHardeningRouterRollbackNestingSanitizerAndRestGuards() = runBlocking {
        // 1. Nested [...] in MikroTik rollback hints must be preserved intact AND stripped with zero stray ']'
        val nestedAiText = """
            Phân tích hoàn tất.
            [ROUTER_CMD:MIKROTIK_BLOCK_IP|ADD|192.168.88.99|Chặn máy lạ|/ip firewall address-list remove [find address=192.168.88.99]]
            [ROUTER_CMD:MIKROTIK_FIREWALL_DROP_PORT|ADD|tcp:23:input|Chặn Telnet|/ip firewall filter remove [find comment~"NetSentinel-AI"]]
            Kết thúc báo cáo.
        """.trimIndent()
        val actions = RouterAutomationEngine.extractRouterActions(nestedAiText)
        assertEquals(2, actions.size)
        assertEquals(
            "/ip firewall address-list remove [find address=192.168.88.99]",
            actions[0].rollbackHint
        )
        assertEquals(
            "/ip firewall filter remove [find comment~\"NetSentinel-AI\"]",
            actions[1].rollbackHint
        )

        val stripped = AiUserReportParser.stripAllControlTags(nestedAiText)
        assertFalse("Must not leave stray closing bracket", stripped.contains("]"))
        assertTrue(stripped.contains("Phân tích hoàn tất."))
        assertTrue(stripped.contains("Kết thúc báo cáo."))

        val verdict = AiAutoSentinelEngine.parseExecutiveVerdict(nestedAiText, "gpt-4o")
        assertFalse("Verdict summary must not leave stray ']'", verdict.summary.contains("]"))
        assertEquals(2, verdict.suggestedRouterActions.size)

        // 2. CLI sanitizer rejects injection payloads across unquoted & quoted parameters
        assertEquals("192.168.88.99", RouterAutomationEngine.sanitizeCliToken(" 192.168.88.99 ", "ip"))
        assertEquals("1.1.1.1,8.8.8.8", RouterAutomationEngine.sanitizeCliToken("1.1.1.1,8.8.8.8", "dns"))
        assertEquals("Camera Kho 1", RouterAutomationEngine.sanitizeQuotedCliValue("Camera Kho 1", "note"))

        for (bad in listOf("192.168.1.5; /system reboot", "telnet\$(id)", "wlan1\n/user add", "80`id`", "1.1.1.1 extra")) {
            assertTrue(runCatching { RouterAutomationEngine.sanitizeCliToken(bad, "f") }.isFailure)
        }
        for (badQuoted in listOf("bad\" ; /system reboot", "line1\nline2", "\$(whoami)", "x[find]")) {
            assertTrue(runCatching { RouterAutomationEngine.sanitizeQuotedCliValue(badQuoted, "q") }.isFailure)
        }

        // 3. executeAction blocks SSH token injection & programmatic destructive commands before network I/O
        val sshRouter = RouterProfile(
            id = "ssh-1",
            name = "MikroTik SSH",
            connectorType = RouterConnectorType.SSH_CLI,
            urlOrHost = "192.168.88.1",
            port = 22
        )
        val injectedSshAction = AiRouterAction(
            id = "inj-1",
            target = RouterCommandTarget.MIKROTIK_DISABLE_SERVICE,
            action = "DISABLE",
            payload = "telnet; /user remove admin",
            description = "Injected",
            riskLevel = CommandRiskLevel.SAFE
        )
        val injRes = RouterAutomationEngine.executeAction(injectedSshAction, sshRouter) { _, _, _ -> }
        assertTrue("Injected SSH command must fail before network", injRes.isFailure)

        val bypassedReset = AiRouterAction(
            id = "rst-1",
            target = RouterCommandTarget.SSH_CLI,
            action = "EXEC",
            payload = "/system reset-configuration",
            description = "Bypass attempt",
            riskLevel = CommandRiskLevel.SAFE
        )
        val rstRes = RouterAutomationEngine.executeAction(bypassedReset, sshRouter) { _, _, _ -> }
        assertTrue(rstRes.exceptionOrNull() is SecurityException)

        // 4. MikroTik REST write guards against path traversal, %2e encoding, double-slash normalization, and non-/rest/
        for (badPath in listOf(
            "/rest/ip/../system/reset-configuration",
            "/rest/ip/%2e%2e/system/reset-configuration",
            "//rest//system//reset-configuration",
            "/rest/system/reboot",
            "/api/system/reboot"
        )) {
            val res = MikroTikRestClient.executeRestWrite(
                baseUrl = "https://192.168.88.1",
                username = "admin",
                password = "secret",
                method = "POST",
                restPath = badPath,
                jsonBody = "{}",
                allowSelfSignedLan = true
            )
            assertTrue("Expected rejection for REST path: $badPath", res.isFailure)
        }
    }

    @Test
    fun auditHardeningDpiFirewallSnmpMikroTikApiOnvifDiffCorrelationAndWan() = runBlocking {
        // 1. FirewallDlpEngine comma-separated & reversed port ranges, empty wildcard "*.", and thresholdMb <= 0 clamping
        assertTrue(FirewallDlpEngine.matchesPort("80,443", 443))
        assertTrue(FirewallDlpEngine.matchesPort("22; 8080-8090", 8085))
        assertTrue(FirewallDlpEngine.matchesPort("8090-8080", 8085))
        assertFalse(FirewallDlpEngine.matchesPort("80,443", 0))
        assertFalse(FirewallDlpEngine.matchesPort("80,443", 65536))
        assertFalse(FirewallDlpEngine.matchesDomain("*.", "google.com"))
        assertTrue(FirewallDlpEngine.matchesDomain("*.example.org", "sub.example.org"))

        val fw = FirewallDlpEngine()
        assertNull(
            "thresholdMb=0 must clamp to >=1MB and not alert on 10KB flow",
            fw.recordFlowTraffic("45.33.32.156", "api.safe.test", bytesOut = 10_240L, bytesIn = 10_240L, thresholdMb = 0)
        )

        // 2. DpiInspector DNS cycle detection, RFC 1035 reserved label rejection, and strict AWS AKIA DLP regex
        val dns2HopLoop = ByteArray(20)
        PacketCodec.writeU16(dns2HopLoop, 0, 0x1122)
        PacketCodec.writeU16(dns2HopLoop, 4, 1)
        dns2HopLoop[12] = 0xC0.toByte(); dns2HopLoop[13] = 0x0E.toByte() // 12 -> 14
        dns2HopLoop[14] = 0xC0.toByte(); dns2HopLoop[15] = 0x0C.toByte() // 14 -> 12
        assertNull("2-hop DNS pointer cycle must return null", DpiInspector.parseDnsPacket(dns2HopLoop))

        val dnsReservedLabel = ByteArray(20)
        PacketCodec.writeU16(dnsReservedLabel, 0, 0x3344)
        PacketCodec.writeU16(dnsReservedLabel, 4, 1)
        dnsReservedLabel[12] = 0x40.toByte() // RFC 1035 reserved label type 01
        assertNull("Reserved RFC 1035 label bits must return null", DpiInspector.parseDnsPacket(dnsReservedLabel))

        val benignText = "GET /status HTTP/1.1\r\nHost: app.local\r\nX-Note: AKIA_NOT_A_KEY\r\n\r\n".toByteArray()
        val benignVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "192.168.1.10", 50001, "192.168.1.1", 80, benignText)
        assertNotEquals(RiskLevel.HIGH, benignVerdict.risk)

        val leakedAws = "POST /upload HTTP/1.1\r\nHost: drop.example\r\n\r\nkey=AKIAIOSFODNN7EXAMPLE".toByteArray()
        val leakedVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "192.168.1.10", 50002, "45.33.32.156", 80, leakedAws)
        assertEquals(RiskLevel.HIGH, leakedVerdict.risk)

        // 3. MikroTikApiClient bounded readSentence rejects >1MB length prefix without OOM
        val oversizedLenBytes = MikroTikApiClient.encodeLength(2_000_000)
        val apiErr = runCatching { MikroTikApiClient.readSentence(ByteArrayInputStream(oversizedLenBytes)) }
        assertTrue("Oversized MikroTik API word length must throw", apiErr.isFailure)

        // 4. SnmpClient BER length cap (>4 bytes rejected cleanly)
        val craftedSnmp = byteArrayOf(0x30, 0x86.toByte(), 0x00, 0x00, 0x00, 0x01, 0x00, 0x00)
        assertTrue(SnmpClient.decodeSnmpResponse(craftedSnmp).isEmpty())

        // 5. OnvifCameraClient XML-escapes special characters in SOAP Username
        val soap = OnvifCameraClient.buildGetDeviceInformationSoap("admin<x>&\"'cam", "pass123")
        assertTrue(soap.contains("<Username>admin&lt;x&gt;&amp;&quot;&apos;cam</Username>"))

        // 6. ConfigDiffEngine handles large configs safely via Long overflow-safe guard
        val largeOld = (1..700).joinToString("\n") { "line-$it" }
        val largeNew = (2..701).joinToString("\n") { "line-$it" }
        val largeDiff = ConfigDiffEngine.computeDiff(largeOld, largeNew)
        assertEquals(1, largeDiff.addedCount)
        assertEquals(1, largeDiff.removedCount)
        assertEquals(699, largeDiff.unchangedCount)

        // 7. ThreatCorrelationEngine does NOT false-positive on generic "failed" logs, DOES flag genuine auth failures
        val genericFailSnap = MikroTikRestSnapshot(
            url = "https://192.168.1.1",
            identity = "MK-1",
            recentLogs = listOf(
                "dhcp-client on ether1 failed to renew lease",
                "ntp sync failed: timeout",
                "script backup failed to resolve host",
                "fetch failed: connection reset",
                "dns lookup failed for update.local"
            )
        )
        val cleanCorr = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.5", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "203.0.113.1", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = emptyList(),
            alerts = emptyList(),
            packets = emptyList(),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null,
            mikrotikRest = genericFailSnap
        )
        assertTrue(cleanCorr.findings.none { it.id == "corr-router-bruteforce" })

        val realBruteSnap = MikroTikRestSnapshot(
            url = "https://192.168.1.1",
            identity = "MK-1",
            recentLogs = listOf(
                "system,error,critical login failure for user admin from 45.33.32.1 via ssh",
                "system,error authentication failed from 45.33.32.1",
                "sshd invalid user root from 45.33.32.1"
            )
        )
        val bruteCorr = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.5", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "203.0.113.1", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = emptyList(),
            alerts = emptyList(),
            packets = emptyList(),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null,
            mikrotikRest = realBruteSnap
        )
        val bruteFinding = bruteCorr.findings.firstOrNull { it.id == "corr-router-bruteforce" }
        assertNotNull("Expected brute-force correlation finding", bruteFinding)
        assertTrue(bruteFinding!!.detail.isNotBlank())

        // 8. AiAutoSentinelEngine posture fingerprint distinguishes two SSIDs sharing 192.168.1.0/24
        val netA = LocalNetworkSnapshot(isConnected = true, transportType = "WI-FI", wifiSsid = "Home_A", subnetCidr = "192.168.1.0/24", gatewayIp = "192.168.1.1")
        val netB = netA.copy(wifiSsid = "Cafe_B")
        val fpA = AiAutoSentinelEngine.computePostureFingerprint(netA, emptyList(), emptyList(), CorrelationReport(), emptyList(), WanTelemetry())
        val fpB = AiAutoSentinelEngine.computePostureFingerprint(netB, emptyList(), emptyList(), CorrelationReport(), emptyList(), WanTelemetry())
        assertNotEquals("Different Wi-Fi SSIDs on same /24 must yield different posture fingerprints", fpA, fpB)

        // 9. LanDiscoveryEngine unsigned subnet host enumeration works on high-bit IPv4 (223.255.255.x)
        val highHosts = LanDiscoveryEngine.computeScanHosts("223.255.255.10", 24)
        assertEquals(254, highHosts.size)
        assertEquals("223.255.255.1", highHosts.first())
        assertEquals("223.255.255.254", highHosts.last())

        // 10. WanMonitorEngine rejects ping/traceroute flag-injection hosts cleanly
        for (badHost in listOf("-V", "-c 10 1.1.1.1", "8.8.8.8;id", "")) {
            assertEquals(-1L, WanMonitorEngine.pingOnce(badHost, 1))
            assertTrue(WanMonitorEngine.runTraceroute(badHost, 2) {}.isEmpty())
        }
    }

    @Test
    fun networkProfilesAnonymousWifiWanDisambiguationAndStrictRouterIsolation() {
        // 1. Two distinct places with GPS OFF (hidden SSID, hidden BSSID, hidden gwMac) BOTH on 192.168.1.0/24!
        val homeAnon = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            interfaceName = "wlan0",
            wifiSsid = "",
            wifiBssid = "",
            localIp = "192.168.1.45",
            prefixLength = 24,
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            gatewayMac = "",
            dnsServers = listOf("192.168.1.1", "203.162.4.190")
        )
        val cafeAnon = homeAnon.copy(
            localIp = "192.168.1.88",
            dnsServers = listOf("192.168.1.1", "210.245.24.20")
        )
        val cafeSameDns = homeAnon.copy(localIp = "192.168.1.99")

        // DNS signature alone distinguishes homeAnon vs cafeAnon even before WAN IP arrives!
        val kHomeNoWan = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(homeAnon)
        val kCafeNoWan = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(cafeAnon)
        assertNotEquals(kHomeNoWan, kCafeNoWan)

        // WAN Public IP disambiguates even when DNS servers are ALSO identical (192.168.1.1)
        val kHomeWan = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(homeAnon, "113.161.10.5")
        val kCafeWan = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(cafeSameDns, "118.70.20.9")
        assertNotEquals(kHomeWan, kCafeWan)

        val homeProfile = NetworkProfile(
            id = "prof-home",
            name = "Nhà riêng (VNPT)",
            transportType = "WI-FI",
            networkKey = kHomeNoWan,
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            dnsSignature = "192.168.1.1,203.162.4.190",
            lastPublicIp = "113.161.10.5",
            ispName = "VNPT"
        )
        // Visiting Cafe with different WAN IP MUST NOT falsely match Home profile even if keyNoWan collided!
        assertNull(
            "Conflicting WAN IP on anonymous Wi-Fi must NOT match Home profile",
            com.lanwan.sentinel.engine.lan.NetworkContextManager.findBestProfileForNetwork(
                listOf(homeProfile),
                cafeSameDns,
                wanPublicIp = "118.70.20.9"
            )
        )
        // Returning Home with matching WAN IP DOES match Home profile cleanly
        assertEquals(
            "prof-home",
            com.lanwan.sentinel.engine.lan.NetworkContextManager.findBestProfileForNetwork(
                listOf(homeProfile),
                cafeSameDns,
                wanPublicIp = "113.161.10.5"
            )?.id
        )

        // 2. Strict RouterProfile.networkProfileId isolation across identical 192.168.1.1 gateways
        val homeRouter = RouterProfile(
            id = "rtr-home",
            name = "Router Nhà",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.1.1",
            networkProfileId = "prof-home"
        )
        val officeRouter = RouterProfile(
            id = "rtr-office",
            name = "Router Văn phòng",
            connectorType = RouterConnectorType.MIKROTIK_REST_HTTPS,
            urlOrHost = "https://192.168.1.1",
            networkProfileId = "prof-office"
        )
        val routers = listOf(homeRouter, officeRouter)

        assertEquals(
            "rtr-home",
            com.lanwan.sentinel.engine.lan.NetworkContextManager.matchRouterForNetwork(routers, homeAnon, activeProfileId = "prof-home")?.id
        )
        assertEquals(
            "rtr-office",
            com.lanwan.sentinel.engine.lan.NetworkContextManager.matchRouterForNetwork(routers, homeAnon, activeProfileId = "prof-office")?.id
        )
        assertNull(
            "Cafe profile must NOT match Home or Office routers bound to other profiles",
            com.lanwan.sentinel.engine.lan.NetworkContextManager.matchRouterForNetwork(routers, homeAnon, activeProfileId = "prof-cafe")
        )

        // 3. Smart Vietnamese default profile name suggestions
        assertEquals(
            "Wi-Fi FPT_Home",
            com.lanwan.sentinel.engine.lan.NetworkContextManager.suggestProfileName(homeAnon.copy(wifiSsid = "FPT_Home"))
        )
        assertTrue(
            com.lanwan.sentinel.engine.lan.NetworkContextManager.suggestProfileName(
                homeAnon,
                WanTelemetry(publicIp = "113.161.10.5", isp = "VNPT")
            ).contains("VNPT")
        )
        assertEquals(
            "Mạng Di động 4G/5G",
            com.lanwan.sentinel.engine.lan.NetworkContextManager.suggestProfileName(
                LocalNetworkSnapshot(isConnected = true, transportType = "CELLULAR", localIp = "10.1.2.3")
            )
        )

        // 4. Redacted AI Snapshot includes active Profile name & scopes routers strictly to activeProfileId
        val aiSnap = AiNetworkAnalyzer.buildRedactedSnapshot(
            siteName = "",
            localNet = homeAnon,
            wan = WanTelemetry(publicIp = "118.70.20.9", isp = "FPT"),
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
            savedRouters = routers,
            activeProfileId = "prof-office",
            activeProfileName = "Văn phòng Q1"
        )
        assertTrue(aiSnap.contains("Profile='Văn phòng Q1'"))
        assertTrue(aiSnap.contains("[KHỚP MẠNG HIỆN TẠI] Router='Router Văn phòng'"))
        assertFalse("Other-network router must be omitted to avoid cross-profile leakage", aiSnap.contains("Router Nhà"))
    }

    @Test
    fun v21HardwareModemProfileAutoRecallAndDeepForensicsBottleneckClassification() {
        // 1. Router/Modem Brand & Model inference across Vietnam ISP ONTs & Enterprise Routers
        val (vnptVendor, vnptModel) = DeepNetworkForensicsEngine.inferRouterBrandAndModel(
            httpTitle = "VNPT iGate GW040-H",
            httpServer = "Boa/0.94",
            authRealm = "",
            tlsCn = "",
            tlsOrg = "",
            sshBanner = "",
            snmpDescr = "",
            openPorts = listOf(80, 7547)
        )
        assertEquals("VNPT Technology", vnptVendor)
        assertTrue(vnptModel.contains("GW040-H"))

        val (mkVendor, mkModel) = DeepNetworkForensicsEngine.inferRouterBrandAndModel(
            httpTitle = "RouterOS router configuration page",
            httpServer = "MikroTik-HttpBox",
            authRealm = "",
            tlsCn = "",
            tlsOrg = "",
            sshBanner = "SSH-2.0-ROSSSH",
            snmpDescr = "RouterOS RB4011iGS+",
            openPorts = listOf(22, 80, 443, 8291)
        )
        assertEquals("MikroTik", mkVendor)
        assertTrue(mkModel.contains("RB4011iGS+"))

        // 2. Weighted Auto-Profile Recall: returning Home after VNPT rotates dynamic WAN IP STILL recalls Home Profile!
        val anon192 = LocalNetworkSnapshot(
            isConnected = true,
            transportType = "WI-FI",
            interfaceName = "wlan0",
            wifiSsid = "",
            wifiBssid = "",
            localIp = "192.168.1.35",
            prefixLength = 24,
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            gatewayMac = "",
            dnsServers = listOf("192.168.1.1")
        )
        val homeGwSig = GatewayHardwareSignature(
            gatewayIp = "192.168.1.1",
            vendor = vnptVendor,
            modelHint = vnptModel,
            httpTitle = "VNPT iGate GW040-H",
            tlsCertThumbprint = "aa11bb22cc33dd44ee55ff6677889900"
        )
        val officeGwSig = GatewayHardwareSignature(
            gatewayIp = "192.168.1.1",
            vendor = mkVendor,
            modelHint = mkModel,
            httpTitle = "RouterOS router configuration page",
            tlsCertThumbprint = "99887766554433221100ffeeddccbbaa"
        )
        val homeProf = NetworkProfile(
            id = "prof-home",
            name = "Nhà riêng (VNPT)",
            transportType = "WI-FI",
            networkKey = com.lanwan.sentinel.engine.lan.NetworkContextManager.computeNetworkKey(anon192, "113.161.10.5", homeGwSig, "AS45899"),
            subnetCidr = "192.168.1.0/24",
            gatewayIp = "192.168.1.1",
            lastPublicIp = "113.161.10.5",
            wanIpPrefix = "113.161.0.0/16",
            ispName = "VNPT",
            ispAsn = "AS45899",
            gatewayVendor = homeGwSig.vendor,
            gatewayModel = homeGwSig.modelHint,
            gatewayHardwareSig = homeGwSig.compositeHardwareId,
            gatewayCertThumbprint = homeGwSig.tlsCertThumbprint
        )

        // Same house tomorrow with NEW dynamic VNPT IP 113.161.88.77 -> MUST recall Home Profile!
        val recalled = com.lanwan.sentinel.engine.lan.NetworkContextManager.findBestProfileForNetwork(
            profiles = listOf(homeProf),
            snapshot = anon192,
            wanPublicIp = "113.161.88.77",
            ispAsn = "AS45899",
            gatewaySig = homeGwSig
        )
        assertEquals("prof-home", recalled?.id)

        // Different office on identical 192.168.1.0/24 (MikroTik + Viettel AS7552) -> MUST VETO (return null to auto-create!)
        val officeMatch = com.lanwan.sentinel.engine.lan.NetworkContextManager.findBestProfileForNetwork(
            profiles = listOf(homeProf),
            snapshot = anon192,
            wanPublicIp = "27.72.10.5",
            ispAsn = "AS7552",
            gatewaySig = officeGwSig
        )
        assertNull("Different router hardware / ISP ASN on same 192.168.1.0/24 must VETO Home profile", officeMatch)

        val suggestedOfficeName = com.lanwan.sentinel.engine.lan.NetworkContextManager.suggestProfileName(
            anon192,
            WanTelemetry(publicIp = "27.72.10.5", isp = "Viettel Group"),
            officeGwSig
        )
        assertTrue(suggestedOfficeName.contains("RB4011iGS+"))
        assertTrue(suggestedOfficeName.contains("Viettel"))

        // 3. Multi-Layer Bottleneck Attribution (Wi-Fi vs ISP vs DNS vs Offline vs Healthy)
        val gwGood = LayerLatencyMetric("GW", "192.168.1.1", sent = 5, lost = 0, avgMs = 3.0, minMs = 2, maxMs = 4, jitterMs = 1.0)
        val gwBad = LayerLatencyMetric("GW", "192.168.1.1", sent = 5, lost = 1, avgMs = 52.0, minMs = 12, maxMs = 95, jitterMs = 28.0)
        val wanGood = LayerLatencyMetric("CF", "1.1.1.1", sent = 5, lost = 0, avgMs = 18.0, minMs = 15, maxMs = 21, jitterMs = 2.0)
        val wanBad = LayerLatencyMetric("CF", "1.1.1.1", sent = 5, lost = 1, avgMs = 135.0, minMs = 90, maxMs = 210, jitterMs = 42.0)
        val wanDead = LayerLatencyMetric("CF", "1.1.1.1", sent = 5, lost = 5, avgMs = -1.0)

        assertEquals(
            BottleneckOrigin.WIFI_LOCAL_BOTTLENECK,
            DeepNetworkForensicsEngine.classifyBottleneck(false, gwBad, wanBad, wanBad, 25, 20, false).first
        )
        assertEquals(
            BottleneckOrigin.ISP_WAN_BOTTLENECK,
            DeepNetworkForensicsEngine.classifyBottleneck(false, gwGood, wanBad, wanBad, 25, 20, false).first
        )
        assertEquals(
            BottleneckOrigin.DNS_BOTTLENECK,
            DeepNetworkForensicsEngine.classifyBottleneck(false, gwGood, wanGood, wanGood, 360, 22, false).first
        )
        assertEquals(
            BottleneckOrigin.DNS_BOTTLENECK,
            DeepNetworkForensicsEngine.classifyBottleneck(false, gwGood, wanGood, wanGood, 20, 20, true).first
        )
        assertEquals(
            BottleneckOrigin.WAN_OFFLINE,
            DeepNetworkForensicsEngine.classifyBottleneck(false, gwGood, wanDead, wanDead, -1, -1, false).first
        )
        assertEquals(
            BottleneckOrigin.HEALTHY,
            DeepNetworkForensicsEngine.classifyBottleneck(false, gwGood, wanGood, wanGood, 28, 20, false).first
        )

        // 4. Double NAT & CGNAT Hop Forensics
        val doubleNatHops = listOf(
            WanMonitorEngine.TracerouteHop(1, "192.168.1.1", 2, false),
            WanMonitorEngine.TracerouteHop(2, "192.168.0.1", 5, false),
            WanMonitorEngine.TracerouteHop(3, "113.161.1.1", 12, false)
        )
        val (isDoubleNat, isCgnat1, _) = DeepNetworkForensicsEngine.classifyNatPath(doubleNatHops)
        assertTrue(isDoubleNat)
        assertFalse(isCgnat1)

        val cgnatHops = listOf(
            WanMonitorEngine.TracerouteHop(1, "192.168.1.1", 2, false),
            WanMonitorEngine.TracerouteHop(2, "100.64.25.1", 8, false),
            WanMonitorEngine.TracerouteHop(3, "1.1.1.1", 18, true)
        )
        val (isDoubleNat2, isCgnat2, _) = DeepNetworkForensicsEngine.classifyNatPath(cgnatHops)
        assertFalse(isDoubleNat2)
        assertTrue(isCgnat2)

        // 5. Forensics integrated into Local Fallback Report, AI Snapshot & Pass-1 Deep Dossier preservation
        val sampleForensics = DeepForensicsReport(
            gatewaySig = homeGwSig.copy(openMgmtPorts = listOf(23, 80, 7547), tr069Exposed = true),
            gatewayLatency = gwGood,
            cloudflareLatency = wanGood,
            bottleneckOrigin = BottleneckOrigin.DNS_BOTTLENECK,
            bottleneckExplanationVi = "DNS nội bộ chậm 360ms so với 1.1.1.1 chỉ 22ms",
            doubleNatDetected = true,
            natPathSummary = "Double NAT qua 2 lớp router nội bộ",
            hiddenFaults = listOf("DNS chậm 360ms", "Double NAT"),
            forensicSummaryLines = listOf("Kết luận khoanh vùng nút cổ chai: Máy chủ DNS chậm / lỗi")
        )
        val localRep = AiUserReportParser.buildLocalFallbackUserReport(
            userRequest = "Sao mạng chậm?",
            localNet = anon192,
            wan = WanTelemetry(publicIp = "113.161.88.77", isp = "VNPT"),
            devices = emptyList(),
            wifiScan = WifiScanSnapshot(),
            correlation = CorrelationReport(),
            forensics = sampleForensics
        )
        assertTrue(localRep.foundIssues.any { it.title.contains("DNS") })
        assertTrue(localRep.foundIssues.any { it.title.contains("Double NAT") })
        assertTrue(localRep.foundIssues.any { it.title.contains("cổng điều khiển") })

        val aiSnapWithForensics = AiNetworkAnalyzer.buildRedactedSnapshot(
            siteName = "",
            localNet = anon192,
            wan = WanTelemetry(publicIp = "113.161.88.77", isp = "VNPT", asn = "AS45899"),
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
            forensics = sampleForensics
        )
        assertTrue(aiSnapWithForensics.contains("[ĐIỀU TRA PHẦN CHÌM — DEEP FORENSICS"))
        assertTrue(aiSnapWithForensics.contains("VNPT iGate GW040-H"))

        val parsedTwoPass = AiUserReportParser.parseFinalUserReport(
            aiText = "[STATUS:CAN_CHU_Y]\n[HEADLINE:DNS đang chậm làm mở web lâu]\n[SUMMARY:Wi-Fi và đường truyền vẫn tốt nhưng DNS phản hồi chậm.]",
            userRequest = "Sao chậm?",
            modelUsed = "gpt-4o",
            autoFixedItems = emptyList(),
            pendingActions = emptyList(),
            pendingRules = emptyList(),
            devicesChecked = 5,
            wifiApsChecked = 6,
            deepDossier = "Tầng 1: Gateway 3ms, WAN 18ms. Tầng 3: DNS 360ms -> nút cổ chai tại DNS.",
            forensics = sampleForensics
        )
        assertTrue(parsedTwoPass.technicalReport.contains("Hồ sơ Điều tra Phần chìm"))
        assertTrue(parsedTwoPass.technicalReport.contains("DNS 360ms"))
    }
}
