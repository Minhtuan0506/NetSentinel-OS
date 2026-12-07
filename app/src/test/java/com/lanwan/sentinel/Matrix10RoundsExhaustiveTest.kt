package com.lanwan.sentinel

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.ai.AiAutoSentinelEngine
import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.dpi.DpiInspector
import com.lanwan.sentinel.engine.dpi.FirewallDlpEngine
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.dpi.PcapWriter
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.mgmt.ConfigDiffEngine
import com.lanwan.sentinel.engine.mgmt.MikroTikApiClient
import com.lanwan.sentinel.engine.mgmt.MikroTikRestClient
import com.lanwan.sentinel.engine.mgmt.OnvifCameraClient
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.engine.mgmt.TelemetryParsers
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.engine.soc.ThreatCorrelationEngine
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.random.Random

/**
 * Exhaustive 10-Round 4-Axis Matrix Test Suite (v2.2.0):
 *  - AXIS 1 (TRƯỚC / Forward): Full end-to-end telemetry -> packet/DPI/DLP -> 10-sensor Deep Forensics
 *    (Bufferbloat, Path-MTU, IPv6 Dual-Stack, Bottleneck, Double NAT/CGNAT, Wi-Fi RF, Gateway Hardware)
 *    -> Threat Correlation -> 8-sensor Coverage -> 3-Stage AI Snapshot & Report Synthesis.
 *  - AXIS 2 (SAU / Reverse & Rollback): Firewall enforce/disable -> Profile A->B->C->A dynamic WAN recall
 *    & hard veto -> Nested-bracket Rollback hints -> ConfigDiff forward/reverse -> PCAP round-trip ->
 *    Authority split -> OTA version gating.
 *  - AXIS 3 (TRÁI / Adversarial & Hostile Fuzz): Random corrupt/truncated binary fuzzing across every
 *    parser, DNS compression loop & reserved bits, SNMP BER overflow, MikroTik >1MB OOM cap, NetFlow
 *    count=65535, 9 SSH CLI injections, MikroTik REST path traversal, destructive execution bypass,
 *    Ping/Traceroute flag injection, ONVIF XML/XXE, WebView JS/URL escape, HTTP URL rejection, VPS XSS check.
 *  - AXIS 4 (PHẢI / Boundary, Concurrency & Scale): 8-thread concurrent FirewallDlpEngine stress,
 *    NaN/Inf/negative/65536 numeric boundaries, 24-profile scoring & hard veto matrix, 3-router identical
 *    192.168.1.1 profile isolation, 1000-line ConfigDiff scale, Dual UI mode contract.
 */
class Matrix10RoundsExhaustiveTest {

    companion object {
        private const val ROUNDS = 10
        private const val BASE_SEED = 20260220L
    }

    // ==================== AXIS 1: TRƯỚC (FORWARD PIPELINE x 10 ROUNDS) ====================

    @Test
    fun matrixAxis1_ForwardPipeline_10Rounds() {
        for (round in 1..ROUNDS) {
            val rng = Random(BASE_SEED + round * 7919L)

            // 1. IPv4/UDP/TCP wire synthesis + RFC 1071 checksum verification
            val hostOctet = rng.nextInt(10, 240)
            val srcIp = byteArrayOf(192.toByte(), 168.toByte(), round.toByte(), hostOctet.toByte())
            val dstIp = byteArrayOf(1, 1, 1, 1)
            val srcPort = rng.nextInt(10000, 60000)
            val dnsQuery = DnsWhoisSubnetTools.buildDnsQueryPacket("api-r$round.sentinel.example.com", 1)
            val udpPkt = PacketCodec.buildIpv4UdpPacket(srcIp, srcPort, dstIp, 53, dnsQuery, id = round * 13)
            val parsedIp = PacketCodec.parseIpv4(udpPkt)
            assertNotNull("Round $round: IPv4 parse failed", parsedIp)
            assertEquals("Round $round: RFC 1071 checksum must be 0", 0, PacketCodec.computeChecksum(udpPkt, 0, 20))
            val parsedUdp = PacketCodec.parseUdp(udpPkt, parsedIp!!)
            assertNotNull("Round $round: UDP parse failed", parsedUdp)
            assertEquals(srcPort, parsedUdp!!.srcPort)
            assertEquals(53, parsedUdp.dstPort)

            val tcpPayload = ("POST /upload?r=$round HTTP/1.1\r\nHost: leak-r$round.example.com\r\n\r\n" +
                "token=AKIAIOSFODNN7EXAMPLE$round&priv=-----BEGIN PRIVATE KEY-----").toByteArray()
            val tcpPkt = PacketCodec.buildIpv4TcpPacket(
                srcIp = srcIp,
                srcPort = srcPort,
                dstIp = byteArrayOf(93, 184.toByte(), 216.toByte(), 34),
                dstPort = 80,
                seqNum = (round * 10_000L),
                ackNum = 1L,
                flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                payload = tcpPayload
            )
            val tcpIp = PacketCodec.parseIpv4(tcpPkt)!!
            val tcpHdr = PacketCodec.parseTcp(tcpPkt, tcpIp)!!
            assertTrue("Round $round: TCP flags mismatch", tcpHdr.isPsh && tcpHdr.isAck)

            // 2. DPI cleartext credential/key inspection (HTTP + AWS key / PEM)
            val dpiRes = DpiInspector.inspect(
                ipProto = PacketCodec.PROTO_TCP,
                srcIp = tcpIp.srcIp,
                srcPort = srcPort,
                dstIp = tcpIp.dstIp,
                dstPort = 80,
                payload = tcpPkt,
                payloadOffset = tcpHdr.payloadOffset,
                payloadLength = tcpHdr.payloadLength
            )
            assertEquals("Round $round: HTTP protocol expected", PacketProtocol.HTTP, dpiRes.protocol)
            assertTrue("Round $round: Cleartext key/PEM alert missing", dpiRes.threatReason.isNotBlank() && dpiRes.risk.weight >= RiskLevel.HIGH.weight)
            assertEquals("Round $round: Host extraction mismatch", "leak-r$round.example.com", dpiRes.hostOrSni)

            // 3. Firewall + DLP forward enforcement
            val engine = FirewallDlpEngine()
            val rules = listOf(
                FirewallRule("r-ip-$round", RuleType.BLOCK_IP, "185.220.${round}.0/24", true, "C2 Subnet"),
                FirewallRule("r-dom-$round", RuleType.BLOCK_DOMAIN, "*.evil-r$round.xyz", true, "Malware"),
                FirewallRule("r-port-$round", RuleType.BLOCK_PORT, "23", true, "Telnet")
            )
            assertTrue(engine.evaluateRules(rules, "185.220.$round.77", 443, "ok.com").blocked)
            assertTrue(engine.evaluateRules(rules, "8.8.8.8", 443, "c2.evil-r$round.xyz").blocked)
            assertTrue(engine.evaluateRules(rules, "8.8.8.8", 23, "ok.com").blocked)
            assertFalse(engine.evaluateRules(rules, "1.1.1.1", 443, "cloudflare.com").blocked)
            val dlpEvt = engine.recordFlowTraffic(
                dstIp = "198.51.100.$round",
                hostOrSni = "exfil-r$round.example.net",
                bytesOut = 12L * 1024L * 1024L,
                bytesIn = 4096L,
                thresholdMb = 10
            )
            assertNotNull("Round $round: DLP exfil event must fire", dlpEvt)

            // 4. 10-Sensor Deep Forensics pure classifiers (Bufferbloat, Path-MTU, IPv6, Bottleneck, NAT, Hardware, Wi-Fi RF)
            val idleMs = rng.nextDouble(8.0, 22.0)
            assertEquals("A+", DeepNetworkForensicsEngine.classifyBufferbloat(idleMs, idleMs + 5.0).second)
            assertEquals("A", DeepNetworkForensicsEngine.classifyBufferbloat(idleMs, idleMs + 18.0).second)
            assertEquals("B", DeepNetworkForensicsEngine.classifyBufferbloat(idleMs, idleMs + 36.0).second)
            assertEquals("C", DeepNetworkForensicsEngine.classifyBufferbloat(idleMs, idleMs + 72.0).second)
            assertEquals("D/Nghẽn", DeepNetworkForensicsEngine.classifyBufferbloat(idleMs, idleMs + 140.0).second)

            val (mtuOk, _) = DeepNetworkForensicsEngine.classifyPathMtu(mtu1472Ok = true, mtu1300Ok = true)
            assertTrue(mtuOk)
            val (mtuFrag, mtuFragNote) = DeepNetworkForensicsEngine.classifyPathMtu(mtu1472Ok = false, mtu1300Ok = true)
            assertFalse("Round $round: MTU fragmentation must flag false", mtuFrag)
            assertTrue(mtuFragNote.contains("1500B"))

            val (v6Active, v6Warn) = DeepNetworkForensicsEngine.classifyIpv6DualStack(
                listOf("fe80::1%wlan0", "2402:800:6300::$round"),
                vpnRunning = true
            )
            assertTrue("Round $round: Global IPv6 must be detected", v6Active)
            assertTrue("Round $round: IPv6 bypass warning expected when VPN ON", v6Warn.contains("IPv6"))
            val (v6OnlyLinkLocal, v6NoWarn) = DeepNetworkForensicsEngine.classifyIpv6DualStack(
                listOf("fe80::aabb:ccdd", "::1", "fd00::1"),
                vpnRunning = true
            )
            assertFalse("Round $round: Link-local/ULA must not trigger global IPv6", v6OnlyLinkLocal)
            assertTrue(v6NoWarn.isEmpty())

            val gwGood = LayerLatencyMetric("GW", "192.168.$round.1", 5, 0, 3.0, 2, 5, 1.0)
            val wanGood = LayerLatencyMetric("CF", "1.1.1.1", 5, 0, 17.0, 14, 21, 2.0)
            val (bnHealthy, _) = DeepNetworkForensicsEngine.classifyBottleneck(false, gwGood, wanGood, wanGood, 24L, 19L, false)
            assertEquals(BottleneckOrigin.HEALTHY, bnHealthy)

            val (vendor, model) = DeepNetworkForensicsEngine.inferRouterBrandAndModel(
                httpTitle = if (round % 2 == 0) "VNPT iGate GW040-H" else "RouterOS RB4011iGS+RM",
                httpServer = "",
                authRealm = "",
                tlsCn = "",
                tlsOrg = "",
                sshBanner = if (round % 2 == 0) "" else "SSH-2.0-ROSSSH",
                snmpDescr = "",
                openPorts = if (round % 2 == 0) listOf(80, 7547) else listOf(22, 443, 8291)
            )
            assertTrue("Round $round: Router vendor must be inferred", vendor.isNotBlank())
            assertTrue("Round $round: Router model must be inferred", model.isNotBlank())

            // 5. Threat Correlation + 8-Sensor Coverage + Posture Fingerprint + 3-Stage AI Synthesis
            val localSnap = LocalNetworkSnapshot(
                isConnected = true,
                transportType = "WI-FI",
                localIp = "192.168.$round.$hostOctet",
                subnetCidr = "192.168.$round.0/24",
                gatewayIp = "192.168.$round.1",
                gatewayMac = "AA:BB:CC:00:11:%02X".format(round),
                wifiSsid = "Office-R$round",
                wifiBssid = "AA:BB:CC:00:11:%02X".format(round),
                rssiDbm = -58,
                frequencyMhz = 5180,
                dnsServers = listOf("192.168.$round.1")
            )
            val wan = WanTelemetry(
                publicIp = "113.161.$round.20",
                isp = "VNPT",
                asn = "AS45899",
                dnsIntegrityOk = true,
                lastUpdatedMs = 1_700_000_000_000L + round
            )
            val dev = NetworkDevice(
                ip = "192.168.$round.50",
                mac = "10:20:30:40:50:%02X".format(round),
                vendor = "Hikvision",
                category = DeviceCategory.CAMERA_NVR,
                isOnline = true,
                isTrusted = false,
                riskLevel = RiskLevel.HIGH,
                openPorts = listOf(PortFinding(port = 554, service = "RTSP", risk = RiskLevel.HIGH, note = "Exposed RTSP"))
            )
            val wifiScan = WifiScanSnapshot(
                accessPoints = listOf(
                    WifiApRecord("Office-R$round", localSnap.wifiBssid, vendor, -58, 5180, 36, "5 GHz", 80, "[WPA2]", "WPA2", false, true)
                )
            )
            val forensics = DeepForensicsReport(
                capturedAtMs = 1_700_000_000_000L + round,
                gatewaySig = GatewayHardwareSignature(
                    gatewayIp = localSnap.gatewayIp,
                    vendor = vendor,
                    modelHint = model,
                    tlsCertThumbprint = "abcdef0123456789abcdef01234567%02x".format(round),
                    openMgmtPorts = listOf(23, 80, 443)
                ),
                gatewayLatency = gwGood,
                cloudflareLatency = wanGood,
                bufferbloatIdleMs = idleMs,
                bufferbloatLoadedMs = idleMs + 125.0,
                bufferbloatDeltaMs = 125.0,
                bufferbloatGrade = "D/Nghẽn",
                mtuProbeOk = false,
                mtuNote = mtuFragNote,
                ipv6Active = true,
                ipv6LeakWarning = v6Warn,
                hiddenFaults = listOf("Bufferbloat D/Nghẽn", mtuFragNote, v6Warn),
                forensicSummaryLines = listOf("Bufferbloat D/Nghẽn (+125ms)", "Path-MTU FRAGMENTED")
            )
            val corr = ThreatCorrelationEngine.correlate(
                localNet = localSnap,
                wan = wan,
                wifiScan = wifiScan,
                devices = listOf(dev),
                alerts = emptyList(),
                packets = emptyList(),
                dlpStats = engine.snapshotDlpStats(),
                pingTargets = emptyList(),
                activeSite = null,
                mikrotikRest = null
            )
            val meshRep = MeshTopologyReport(
                analyzedAtMs = 1_700_000_000_000L + round,
                ssid = "CorpWiFi-$round",
                isMeshDetected = true,
                nodeCount = 2,
                radioCount = 4,
                meshHealthScore = 90
            )
            val cov = AiAutoSentinelEngine.computeSensorCoverage(
                localNet = localSnap,
                devices = listOf(dev),
                wifiScan = wifiScan,
                vpnRunning = true,
                collectorRunning = true,
                wan = wan,
                hasRouterData = true,
                forensics = forensics,
                activeProfileName = "Office-R$round",
                meshReport = meshRep,
                deepAudit = DeepSystemAuditReport(auditedAtMs = 1_700_000_000_000L, targetsAuditedCount = 4)
            )
            assertEquals("Round $round: 10 omniscient sensors required", 10, cov.size)
            assertEquals("Round $round: All 10 sensors must be active", 10, cov.count { it.active })

            val fpClean = AiAutoSentinelEngine.computePostureFingerprint(localSnap, listOf(dev), emptyList(), corr, emptyList(), wan, null)
            val fpWithForensics = AiAutoSentinelEngine.computePostureFingerprint(localSnap, listOf(dev), emptyList(), corr, emptyList(), wan, forensics)
            assertNotEquals("Round $round: Forensics change must mutate posture fingerprint", fpClean, fpWithForensics)

            val snapText = AiNetworkAnalyzer.buildRedactedSnapshot(
                siteName = "HQ-$round",
                localNet = localSnap,
                wan = wan,
                wifiScan = wifiScan,
                roamingHistory = emptyList(),
                correlation = corr,
                devices = listOf(dev),
                alerts = emptyList(),
                dlpStats = engine.snapshotDlpStats(),
                recentRiskyPackets = emptyList(),
                pingTargets = emptyList(),
                mikrotikRest = null,
                mikrotikBinary = null,
                activeProfileName = "Office-R$round",
                forensics = forensics
            )
            assertTrue("Round $round: Snapshot missing Bufferbloat", snapText.contains("Bufferbloat"))
            assertTrue("Round $round: Snapshot missing Path-MTU", snapText.contains("Path-MTU"))
            assertTrue("Round $round: Snapshot missing IPv6 Dual-Stack", snapText.contains("IPv6 Dual-Stack"))

            val aiPayload = """
                [STATUS:CAN_CHU_Y]
                [CONFIDENCE:${85 + round}]
                [HEADLINE:Phát hiện Bufferbloat nặng & cổng Telnet mở vòng $round]
                [SUMMARY:Đường truyền nghẽn khi tải nặng (+125ms) và cục phát đang mở cổng 23.]
                [ISSUE:HIGH|Cục phát Wi-Fi mở Telnet 23|Kẻ xấu có thể dò mật khẩu điều khiển|Tắt Telnet và bật QoS]
                [ADVICE:Bật QoS/SQM trên Router để hết lag khi tải file]
                [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|telnet|Tắt Telnet|/ip service enable [find name="telnet"]]
                [RULE:BLOCK_PORT|23|Chặn Telnet không mã hóa]
            """.trimIndent()
            val parsed = AiUserReportParser.parseFinalUserReport(
                aiText = aiPayload,
                userRequest = "Kiểm tra vòng $round",
                modelUsed = "claude-sonnet-4",
                autoFixedItems = listOf("Đã tắt Telnet 23"),
                pendingActions = emptyList(),
                pendingRules = emptyList(),
                devicesChecked = 1,
                wifiApsChecked = 1,
                deepDossier = "Vòng 1: Bufferbloat +125ms, MTU 1472 fail, Telnet 23 open.",
                forensics = forensics,
                verifiedAfterFixItems = listOf("Kiểm chứng lại cổng mở Gateway: [80, 443] (đã đóng 23)"),
                overallScore = corr.healthScore
            )
            assertEquals(SimpleHealthStatus.CAN_CHU_Y, parsed.status)
            assertEquals(85 + round, parsed.rootCauseConfidencePct)
            assertEquals(1, parsed.verifiedAfterFixItems.size)
            assertTrue(parsed.technicalReport.contains("Vòng 3"))
            assertFalse("Control tags must be stripped", parsed.technicalReport.contains("[CONFIDENCE:"))
        }
    }

    // ==================== AXIS 2: SAU (REVERSE / ROLLBACK / RECOVERY x 10 ROUNDS) ====================

    @Test
    fun matrixAxis2_ReverseRollbackRecovery_10Rounds() {
        for (round in 1..ROUNDS) {
            // 1. Firewall enforce -> disable (reverse rollback)
            val fw = FirewallDlpEngine()
            val rule = FirewallRule("rb-$round", RuleType.BLOCK_IP, "203.0.113.$round", true, "Temp block")
            assertTrue(fw.evaluateRules(listOf(rule), "203.0.113.$round", 443, "").blocked)
            assertFalse("Round $round: Disabled rule must immediately unblock", fw.evaluateRules(listOf(rule.copy(enabled = false)), "203.0.113.$round", 443, "").blocked)

            // 2. Profile A -> B -> C -> A recovery across dynamic ISP IP rotation & identical 192.168.1.0/24 subnet
            val anon192 = LocalNetworkSnapshot(
                isConnected = true,
                transportType = "WI-FI",
                localIp = "192.168.1.100",
                subnetCidr = "192.168.1.0/24",
                gatewayIp = "192.168.1.1",
                dnsServers = listOf("192.168.1.1")
            )
            val sigA = GatewayHardwareSignature("192.168.1.1", "VNPT Technology", "VNPT iGate GW040-H", tlsCertThumbprint = "aaaa11112222333344445555666677%02x".format(round))
            val sigB = GatewayHardwareSignature("192.168.1.1", "MikroTik", "MikroTik RB4011iGS+", tlsCertThumbprint = "bbbb11112222333344445555666677%02x".format(round))
            val sigC = GatewayHardwareSignature("192.168.1.1", "TP-Link", "TP-Link Archer AX55", tlsCertThumbprint = "cccc11112222333344445555666677%02x".format(round))

            val profA = NetworkProfile(
                id = "A-$round", name = "Nhà A", transportType = "WI-FI",
                subnetCidr = "192.168.1.0/24", gatewayIp = "192.168.1.1",
                lastPublicIp = "113.161.$round.10", wanIpPrefix = "113.161.0.0/16",
                ispName = "VNPT", ispAsn = "AS45899",
                gatewayVendor = sigA.vendor, gatewayModel = sigA.modelHint,
                gatewayHardwareSig = sigA.compositeHardwareId, gatewayCertThumbprint = sigA.tlsCertThumbprint
            )
            val profB = NetworkProfile(
                id = "B-$round", name = "Cty B", transportType = "WI-FI",
                subnetCidr = "192.168.1.0/24", gatewayIp = "192.168.1.1",
                lastPublicIp = "27.72.$round.10", wanIpPrefix = "27.72.0.0/16",
                ispName = "Viettel", ispAsn = "AS7552",
                gatewayVendor = sigB.vendor, gatewayModel = sigB.modelHint,
                gatewayHardwareSig = sigB.compositeHardwareId, gatewayCertThumbprint = sigB.tlsCertThumbprint
            )
            val allProfiles = listOf(profA, profB)

            // Return to A with brand-new dynamic VNPT IP -> MUST recall A!
            val backToA = NetworkContextManager.findBestProfileForNetwork(allProfiles, anon192, "113.161.${round + 50}.99", "AS45899", sigA)
            assertEquals("Round $round: Must recall Profile A after dynamic IP change", profA.id, backToA?.id)

            // Move to B with brand-new dynamic Viettel IP -> MUST recall B!
            val moveToB = NetworkContextManager.findBestProfileForNetwork(allProfiles, anon192, "27.72.${round + 40}.88", "AS7552", sigB)
            assertEquals("Round $round: Must recall Profile B", profB.id, moveToB?.id)

            // Move to brand-new Site C (FPT AS18403 + TP-Link Archer) on same 192.168.1.0/24 -> MUST VETO both A & B!
            val newSiteC = NetworkContextManager.findBestProfileForNetwork(allProfiles, anon192, "118.70.$round.5", "AS18403", sigC)
            assertNull("Round $round: Unseen router/ISP on same 192.168.1.0/24 must VETO", newSiteC)

            // 3. Nested-bracket Rollback hint extraction + Authority split (ADVISORY / SAFE_AUTO / FULL_AUTOPILOT)
            val aiActionsText = """
                [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|telnet|Tắt Telnet|/ip service enable [find name="telnet"]]
                [ROUTER_CMD:MIKROTIK_NAT_PORT_FORWARD|ADD|tcp:8443:192.168.1.50:443|Mở cổng Camera|/ip firewall nat remove [find dst-port="8443"]]
                [ROUTER_CMD:SSH_CLI|EXEC|/system reset-configuration|Reset toàn bộ|none]
            """.trimIndent()
            val extracted = RouterAutomationEngine.extractRouterActions(aiActionsText)
            assertEquals(3, extracted.size)
            assertEquals("/ip service enable [find name=\"telnet\"]", extracted[0].rollbackHint)
            assertEquals("/ip firewall nat remove [find dst-port=\"8443\"]", extracted[1].rollbackHint)
            assertEquals(CommandRiskLevel.BLOCKED, extracted[2].riskLevel)

            val (advAuto, advConfirm) = AiUserReportParser.splitActionsByAuthority(aiActionsText, AiAuthorityLevel.ADVISORY_ONLY)
            assertTrue(advAuto.isEmpty())
            assertEquals(2, advConfirm.size) // BLOCKED is excluded!

            val (safeAuto, safeConfirm) = AiUserReportParser.splitActionsByAuthority(aiActionsText, AiAuthorityLevel.SAFE_AUTO)
            assertEquals(1, safeAuto.size) // telnet disable is SAFE
            assertEquals(1, safeConfirm.size) // NAT port forward requires confirm in SAFE_AUTO

            val (fullAuto, fullConfirm) = AiUserReportParser.splitActionsByAuthority(aiActionsText, AiAuthorityLevel.FULL_AUTOPILOT)
            assertEquals(1, fullAuto.size) // SAFE telnet disable auto-runs; NAT port forward requires confirmation; BLOCKED refused
            assertEquals(1, fullConfirm.size)
            assertEquals(RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD, fullConfirm[0].target)

            // 4. ConfigDiff forward & reverse diff symmetry
            val cfgOld = "interface ether1\n  ip address 192.168.1.1/24\n  service telnet enable\n"
            val cfgNew = "interface ether1\n  ip address 192.168.1.1/24\n  service telnet disable\n  dns 1.1.1.1\n"
            val diffFwd = ConfigDiffEngine.computeDiff(cfgOld, cfgNew)
            val diffRev = ConfigDiffEngine.computeDiff(cfgNew, cfgOld)
            val diffFwdTxt = diffFwd.toUnifiedText()
            val diffRevTxt = diffRev.toUnifiedText()
            assertEquals(2, diffFwd.addedCount)
            assertEquals(1, diffFwd.removedCount)
            assertEquals(1, diffRev.addedCount)
            assertEquals(2, diffRev.removedCount)
            assertTrue(diffFwdTxt.contains("- [L3]   service telnet enable") && diffFwdTxt.contains("+ [L3]   service telnet disable"))
            assertTrue(diffRevTxt.contains("- [L3]   service telnet disable") && diffRevTxt.contains("+ [L3]   service telnet enable"))

            // 5. PCAP binary writer round-trip verification
            val tmpPcap = File.createTempFile("matrix_r${round}_", ".pcap")
            try {
                val frame = PacketCodec.buildIpv4UdpPacket(
                    byteArrayOf(10, 0, 0, round.toByte()), 12345, byteArrayOf(1, 1, 1, 1), 53, "PCAP_R$round".toByteArray()
                )
                val writer = PcapWriter(tmpPcap)
                writer.writePacket(frame, frame.size, 1_700_000_000_000L + round)
                writer.close()
                val raw = tmpPcap.readBytes()
                assertEquals("Round $round: PCAP file length mismatch", 24 + 16 + frame.size, raw.size)
                val bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
                assertEquals(0xA1B2C3D4.toInt(), bb.int) // Standard libpcap magic
                assertEquals(2, bb.short.toInt())       // Major v2
                assertEquals(4, bb.short.toInt())       // Minor v4
            } finally {
                tmpPcap.delete()
            }

            // 6. OTA release manifest JSON parsing & version gating
            val relJson = """{"versionCode":${14 + round},"versionName":"2.2.$round","apkUrl":"https://soc.tuannguyenminh.com/ota/app.apk","sha256":"${"a".repeat(64)}","releaseNotes":"Round $round"}"""
            val info = OtaUpdater.parseUpdateManifest(relJson)
            assertEquals(14 + round, info.versionCode)
            assertEquals("2.2.$round", info.versionName)
            assertTrue(info.versionCode > 14)
        }
    }

    // ==================== AXIS 3: TRÁI (ADVERSARIAL / HOSTILE / INJECTION FUZZ x 10 ROUNDS) ====================

    @Test
    fun matrixAxis3_AdversarialHostileFuzzing_10Rounds() = runBlocking {
        // Static XSS audit of live VPS dashboard template (vps-server/server.py)
        val serverPyCandidates = listOf(
            File("vps-server/server.py"),
            File("../vps-server/server.py")
        )
        val serverPy = serverPyCandidates.firstOrNull { it.exists() }
        assertNotNull("vps-server/server.py must exist for static XSS verification", serverPy)
        val pySrc = serverPy!!.readText(Charsets.UTF_8)
        assertTrue("VPS dashboard must define esc() XSS sanitizer", pySrc.contains("function esc("))
        assertFalse("VPS dashboard must not render raw unescaped site_name", pySrc.contains("\${a.site_name}"))
        assertFalse("VPS dashboard must not render raw unescaped alert title", pySrc.contains("\${x.title}"))

        for (round in 1..ROUNDS) {
            val rng = Random(BASE_SEED + 99991L + round * 3571L)

            // 1. Random truncated / corrupted wire frames across all binary parsers (MUST NEVER throw uncaught exceptions!)
            repeat(25) {
                val len = rng.nextInt(0, 96)
                val fuzz = ByteArray(len) { rng.nextInt(256).toByte() }
                val ip = PacketCodec.parseIpv4(fuzz)
                if (ip != null) {
                    PacketCodec.parseTcp(fuzz, ip)
                    PacketCodec.parseUdp(fuzz, ip)
                }
                DpiInspector.parseDnsPacket(fuzz)
                DpiInspector.extractTlsSni(fuzz)
                DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.0.0.2", 12345, "1.1.1.1", 443, fuzz, 0, fuzz.size)
                SnmpClient.decodeSnmpResponse(fuzz)
                TelemetryParsers.parseNetFlowV5(fuzz, fuzz.size)
                TelemetryParsers.parseSyslog(String(fuzz, Charsets.ISO_8859_1))
            }

            // 2. DNS 2-hop pointer compression loop & RFC 1035 reserved label bits (0x40 / 0x80)
            val dnsLoop = byteArrayOf(
                0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0xC0.toByte(), 0x0E, 0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01
            )
            assertNull("Round $round: DNS 2-hop pointer loop must terminate and reject with null", DpiInspector.parseDnsPacket(dnsLoop))
            val dnsReservedBits = byteArrayOf(
                0x12, 0x35, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x40, 0x01, 'a'.code.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01
            )
            assertTrue("Round $round: Reserved DNS label bits must not produce bogus domain", DpiInspector.parseDnsPacket(dnsReservedBits)?.qName.orEmpty().isEmpty())

            // 3. SNMP BER length > 4 bytes overflow guard
            val snmpOverflow = byteArrayOf(0x30, 0x85.toByte(), 0x01, 0x02, 0x03, 0x04, 0x05, 0x02, 0x01, 0x01)
            assertTrue("Round $round: SNMP BER >4B length must reject cleanly", SnmpClient.decodeSnmpResponse(snmpOverflow).isEmpty())

            // 4. MikroTik Binary API > 1 MB word OOM guard (5-byte prefix encoding 2,000,000 bytes)
            val oomWord = byteArrayOf(0xF0.toByte(), 0x00, 0x1E, 0x84.toByte(), 0x80.toByte())
            var oomRejected = false
            try {
                MikroTikApiClient.readSentence(ByteArrayInputStream(oomWord))
            } catch (e: Exception) {
                if (e is java.io.IOException || e is IllegalStateException) {
                    oomRejected = true
                }
            }
            assertTrue("Round $round: MikroTik >1MB OOM word MUST throw IOException/IllegalStateException", oomRejected)

            // 5. NetFlow v5 forged count=65535 on 24-byte header
            val nfForged = ByteArray(24)
            nfForged[1] = 5 // version 5
            nfForged[2] = 0xFF.toByte()
            nfForged[3] = 0xFF.toByte() // count = 65535
            assertTrue("Round $round: NetFlow forged count must return empty", TelemetryParsers.parseNetFlowV5(nfForged, nfForged.size).isEmpty())

            // 6. All 9 SSH CLI injection vectors blocked in RouterAutomationEngine
            val injections = listOf(
                "telnet; /system reboot",
                "telnet | id",
                "telnet `reboot`",
                "telnet $(whoami)",
                "telnet\n/system reset-configuration",
                "telnet\r/user add name=evil",
                "telnet && rm -rf /",
                "telnet || shutdown",
                "telnet > /tmp/pwn"
            )
            for (bad in injections) {
                var threw = false
                try {
                    RouterAutomationEngine.sanitizeCliToken(bad, "service")
                } catch (_: IllegalArgumentException) {
                    threw = true
                }
                assertTrue("Round $round: SSH injection '$bad' MUST be rejected", threw)
            }

            // 7. MikroTik REST path traversal & scheme smuggling blocked
            val badRestPaths = listOf(
                "/rest/../../etc/passwd",
                "/rest/ip/%2e%2e/user",
                "/rest/ip%2f..%2fuser",
                "/rest//system",
                "/rest/ip\\user",
                "http://evil.com/rest/ip"
            )
            for (bp in badRestPaths) {
                val res = MikroTikRestClient.executeRestWrite("https://192.168.1.1", "admin", "pw", "POST", bp, "{}", true)
                assertTrue("Round $round: Traversal REST path '$bp' MUST fail", res.isFailure)
            }

            // 8. Programmatic destructive execution bypass refused even if caller forces CommandRiskLevel.SAFE
            val destructiveCmds = listOf(
                "/system reset-configuration",
                "/system reboot",
                "rm -rf /",
                "erase startup-config",
                "format flash:"
            )
            val dummyRouter = RouterProfile("r1", "Test", "MikroTik", RouterConnectorType.SSH_CLI, "192.168.1.1", 22, username = "admin", password = "pw")
            for (dcmd in destructiveCmds) {
                val forged = AiRouterAction(
                    target = RouterCommandTarget.SSH_CLI,
                    action = "EXEC",
                    payload = dcmd,
                    description = "Forged SAFE",
                    riskLevel = CommandRiskLevel.SAFE
                )
                val execRes = RouterAutomationEngine.executeAction(forged, dummyRouter) { _, _, _ -> }
                assertTrue("Round $round: Forged destructive command '$dcmd' MUST fail", execRes.isFailure)
            }

            // 9. Ping/Traceroute host flag injection blocked immediately (returns -1L without running process)
            listOf("-V", "-c 1 1.1.1.1", "1.1.1.1;id", "1.1.1.1|cat", "1.1.1.1\nwhoami", "--help").forEach { badHost ->
                assertEquals("Round $round: Unsafe host '$badHost' MUST return -1L", -1L, WanMonitorEngine.pingOnce(badHost, timeoutSec = 1))
            }

            // 10. ONVIF XML escape, WebView JS/URL guard, HTTPS URL validator
            val soapXml = OnvifCameraClient.buildGetDeviceInformationSoap("admin<tag>&\"'pass", "pw")
            assertFalse("Round $round: Raw <tag> must be XML-escaped in SOAP", soapXml.contains("<tag>"))
            assertTrue("Round $round: Escaped XML entities required", soapXml.contains("&lt;tag&gt;") && soapXml.contains("&amp;"))

            val evilDom = WebDomAction(id = "e1", type = WebDomActionType.NAVIGATE, selectorOrTarget = "javascript:alert(1)", value = "", description = "XSS")
            assertTrue(WebViewAiBridge.buildActionExecutionJs(evilDom).contains("BLOCKED"))
            val evilFill = WebDomAction(id = "e2", type = WebDomActionType.FILL, selectorOrTarget = "#pw", value = "\";alert(1);</script>", description = "Inject")
            val js = WebViewAiBridge.buildActionExecutionJs(evilFill)
            assertTrue("Round $round: Unsafe FILL containing </script> MUST be BLOCKED by buildActionExecutionJs!", js.contains("BLOCKED:"))
            val escapedLit = WebViewAiBridge.jsStringLiteral("\";alert(1);</script>")
            assertTrue("Round $round: Double quote & < must be escaped in jsStringLiteral!", escapedLit.contains("\\\";alert(1);\\u003c/script>"))

            assertFalse("Round $round: Plaintext HTTP AI provider MUST be rejected", SecurityConfigValidator.validateAiProvider("http://9r.nobihome.vn/v1", "sk-1", "gpt-4o").ok)
            assertTrue(SecurityConfigValidator.validateAiProvider("https://9r.nobihome.vn/v1", "sk-1", "gpt-4o").ok)
            assertFalse("Round $round: Plaintext HTTP VPS URL MUST be rejected", SecurityConfigValidator.validateHttpsUrl("http://soc.tuannguyenminh.com", "VPS").ok)
            assertTrue(SecurityConfigValidator.validateHttpsUrl("https://soc.tuannguyenminh.com", "VPS").ok)
        }
    }

    // ==================== AXIS 4: PHẢI (BOUNDARY / CONCURRENCY / SCALE x 10 ROUNDS) ====================

    @Test
    fun matrixAxis4_BoundaryConcurrencyScale_10Rounds() {
        for (round in 1..ROUNDS) {
            // 1. 8-thread concurrent stress test on FirewallDlpEngine (zero races / exceptions!)
            val engine = FirewallDlpEngine()
            val rules = listOf(
                FirewallRule("c1", RuleType.BLOCK_PORT, "23,445,3389", true, "Blocked"),
                FirewallRule("c2", RuleType.BLOCK_IP, "198.51.100.0/24", true, "Subnet"),
                FirewallRule("c3", RuleType.BLOCK_DOMAIN, "*.bad-concurrent.org", true, "Domain")
            )
            val threads = 8
            val pool = Executors.newFixedThreadPool(threads)
            val startGate = CountDownLatch(1)
            try {
                val tasks = (0 until threads).map { tid ->
                    Callable {
                        startGate.await(3, TimeUnit.SECONDS)
                        var blockedHits = 0
                        var portScanHit = false
                        val baseTs = 1_700_000_000_000L + round * 60_000L
                        for (i in 0 until 40) {
                            if (engine.evaluateRules(rules, "198.51.100.${i + 1}", 443, "").blocked) blockedHits++
                            engine.recordFlowTraffic(
                                dstIp = "203.0.113.${tid + 1}",
                                hostOrSni = "peer-$tid.example.com",
                                bytesOut = 1024L,
                                bytesIn = 512L,
                                thresholdMb = 50
                            )
                            if (engine.checkPortScanBurst("10.0.$round.$tid", 1000 + i, baseTs + i * 50L)) {
                                portScanHit = true
                            }
                            if (i % 10 == 0) engine.snapshotDlpStats()
                        }
                        blockedHits to portScanHit
                    }
                }
                val futures = tasks.map { pool.submit(it) }
                startGate.countDown()
                val results = futures.map { it.get(10, TimeUnit.SECONDS) }
                assertTrue("Round $round: All 8 threads must see 40 rule blocks", results.all { it.first == 40 })
                assertTrue("Round $round: All 8 threads must detect port-scan burst", results.all { it.second })
                val snap = engine.snapshotDlpStats()
                assertEquals("Round $round: Exactly 8 destination flows expected", threads, snap.size)
                assertTrue("Round $round: Exact atomic byte sum (40 * 1024) required per thread", snap.all { it.bytesOut == 40L * 1024L })
            } finally {
                pool.shutdownNow()
            }

            // 2. Extreme numeric & degenerate boundary values
            assertEquals("", DeepNetworkForensicsEngine.classifyBufferbloat(Double.NaN, 15.0).second)
            assertEquals("", DeepNetworkForensicsEngine.classifyBufferbloat(10.0, Double.POSITIVE_INFINITY).second)
            assertEquals("", DeepNetworkForensicsEngine.classifyBufferbloat(-5.0, 20.0).second)
            assertEquals("A+", DeepNetworkForensicsEngine.classifyBufferbloat(20.0, 15.0).second) // loaded < idle clamped to 0

            assertFalse(FirewallDlpEngine.matchesPort("0", 0))
            assertFalse(FirewallDlpEngine.matchesPort("65536", 65536))
            assertFalse(FirewallDlpEngine.matchesPort("abc", 80))
            assertTrue(FirewallDlpEngine.matchesPort("1-65535", 65535))
            assertFalse(FirewallDlpEngine.matchesIpOrCidr("10.0.0.0/33", "10.0.0.1"))
            assertFalse(FirewallDlpEngine.matchesIpOrCidr("10.0.0.0/-1", "10.0.0.1"))
            assertTrue(FirewallDlpEngine.matchesIpOrCidr("0.0.0.0/0", "203.0.113.5"))

            // DLP thresholdMb=0 must clamp safely to >= 1 MB (never fire on 10 bytes!)
            val boundaryFw = FirewallDlpEngine()
            assertNull("Round $round: thresholdMb=0 must clamp to >=1MB", boundaryFw.recordFlowTraffic("8.8.8.8", "dns.google", 10L, 10L, thresholdMb = 0))

            // 3. 24-Profile Multi-Site Scoring & Hard Conflict Veto Matrix
            val profiles24 = (1..24).map { idx ->
                val isCell = idx > 20
                NetworkProfile(
                    id = "site-$idx",
                    name = "Site-$idx",
                    transportType = if (isCell) "CELLULAR" else "WI-FI",
                    ssid = if (isCell) "" else "Corp-SSID-$idx",
                    bssid = if (isCell) "" else "00:11:22:33:%02X:%02X".format(round, idx),
                    subnetCidr = if (isCell) "" else "192.168.$idx.0/24",
                    gatewayIp = if (isCell) "" else "192.168.$idx.1",
                    gatewayMac = if (isCell) "" else "AA:BB:CC:DD:%02X:%02X".format(round, idx),
                    ispAsn = "AS${45000 + idx}",
                    gatewayCertThumbprint = if (isCell) "" else "cert%02d%02d000011112222333344445555".format(round, idx)
                )
            }
            val targetIdx = ((round * 3) % 20) + 1
            val targetSnap = LocalNetworkSnapshot(
                isConnected = true,
                transportType = "WI-FI",
                localIp = "192.168.$targetIdx.55",
                subnetCidr = "192.168.$targetIdx.0/24",
                gatewayIp = "192.168.$targetIdx.1",
                gatewayMac = "AA:BB:CC:DD:%02X:%02X".format(round, targetIdx),
                wifiSsid = "Corp-SSID-$targetIdx",
                wifiBssid = "00:11:22:33:%02X:%02X".format(round, targetIdx)
            )
            val best = NetworkContextManager.findBestProfileForNetwork(
                profiles = profiles24,
                snapshot = targetSnap,
                wanPublicIp = "113.161.1.$targetIdx",
                ispAsn = "AS${45000 + targetIdx}",
                gatewaySig = GatewayHardwareSignature(
                    gatewayIp = targetSnap.gatewayIp,
                    tlsCertThumbprint = "cert%02d%02d000011112222333344445555".format(round, targetIdx)
                )
            )
            assertEquals("Round $round: Must pinpoint exact site-$targetIdx out of 24 profiles", "site-$targetIdx", best?.id)

            // 4. 3-Profile Router isolation when ALL 3 routers share 192.168.1.1!
            val rA = RouterProfile("ra", "Router A", "MikroTik", RouterConnectorType.MIKROTIK_REST_HTTPS, "https://192.168.1.1", 443, networkProfileId = "prof-A")
            val rB = RouterProfile("rb", "Router B", "MikroTik", RouterConnectorType.MIKROTIK_REST_HTTPS, "https://192.168.1.1", 443, networkProfileId = "prof-B")
            val rC = RouterProfile("rc", "Router C", "MikroTik", RouterConnectorType.MIKROTIK_REST_HTTPS, "https://192.168.1.1", 443, networkProfileId = "prof-C")
            val lan192 = LocalNetworkSnapshot(isConnected = true, transportType = "WI-FI", localIp = "192.168.1.25", subnetCidr = "192.168.1.0/24", gatewayIp = "192.168.1.1")
            assertEquals("rb", NetworkContextManager.matchRouterForNetwork(listOf(rA, rB, rC), lan192, "prof-B")?.id)
            assertEquals("rc", NetworkContextManager.matchRouterForNetwork(listOf(rA, rB, rC), lan192, "prof-C")?.id)
            assertNull("Round $round: Unbound profile D must NOT steal router bound to A/B/C", NetworkContextManager.matchRouterForNetwork(listOf(rA, rB, rC), lan192, "prof-D"))

            // 5. 1000-line ConfigDiff scale performance (fastSetDiff path) & Dual Experience Mode contract
            val bigOld = (1..1000).joinToString("\n") { "line-$it-r$round" }
            val bigNew = (1..1000).joinToString("\n") { if (it == 500) "line-500-MODIFIED-r$round" else "line-$it-r$round" }
            val bigDiffSummary = ConfigDiffEngine.computeDiff(bigOld, bigNew)
            val bigDiffTxt = bigDiffSummary.toUnifiedText()
            assertEquals(1, bigDiffSummary.addedCount)
            assertEquals(1, bigDiffSummary.removedCount)
            assertEquals(999, bigDiffSummary.unchangedCount)
            assertTrue(bigDiffTxt.contains("- [L500] line-500-r$round") && bigDiffTxt.contains("+ [L500] line-500-MODIFIED-r$round"))

            assertEquals(2, AppExperienceMode.entries.size)
            assertTrue(AppExperienceMode.SIMPLE.labelVi.isNotBlank() && AppExperienceMode.IT_PRO.labelVi.isNotBlank())
        }
    }
}
