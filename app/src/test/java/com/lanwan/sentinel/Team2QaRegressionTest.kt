package com.lanwan.sentinel

import com.lanwan.sentinel.engine.ai.AiNetworkAnalyzer
import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.dpi.DpiInspector
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.lan.PrivilegedKernelBridge
import com.lanwan.sentinel.engine.mgmt.ConfigDiffEngine
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.SnmpClient
import com.lanwan.sentinel.engine.mgmt.WakeOnLanSender
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * Team 2 QA Regression Test Suite (v2.5.1-qa-hardened).
 * Locks in fixes for all P0/P1 security, parser, protocol, and logic bugs discovered in the 2-Team audit.
 */
class Team2QaRegressionTest {

    @Test
    fun test_01_nested_brackets_in_web_and_router_actions() {
        val webText = """
            [WEB_ACTION:FILL|[name="dns1"]|1.1.1.1|Điền DNS [chính] 1.1.1.1]
            [WEB_ACTION:FILL|input[name="ssid"]|Office_5G|Đổi tên Wi-Fi]
            [WEB_ACTION:CLICK|#btn_apply||Bấm nút Lưu]
        """.trimIndent()
        val webActs = WebViewAiBridge.extractWebActions(webText)
        assertEquals(3, webActs.size)
        assertEquals("""[name="dns1"]""", webActs[0].selectorOrTarget)
        assertEquals("1.1.1.1", webActs[0].value)
        assertEquals("""input[name="ssid"]""", webActs[1].selectorOrTarget)
        assertEquals("Office_5G", webActs[1].value)

        val routerText = """
            [ROUTER_CMD:SSH_CLI|EXEC|uci set firewall.@defaults[0].input='REJECT' && uci commit|Siết WAN Input [OpenWrt]|uci set firewall.@defaults[0].input='ACCEPT']
            [ROUTER_CMD:MIKROTIK_BLOCK_IP|ADD|192.168.1.99|Chặn máy lạ|/ip firewall address-list remove [find address=192.168.1.99]]
        """.trimIndent()
        val routerActs = RouterAutomationEngine.extractRouterActions(routerText)
        assertEquals(2, routerActs.size)
        assertTrue(routerActs[0].payload.contains("firewall.@defaults[0].input='REJECT'"))
        assertTrue(routerActs[0].rollbackHint.contains("firewall.@defaults[0].input='ACCEPT'"))
        assertTrue(routerActs[1].rollbackHint.contains("[find address=192.168.1.99]"))
    }

    @Test
    fun test_02_router_read_only_allowlist_blocks_mutation_and_chaining() {
        // Safe read-only commands
        assertTrue(MainViewModel.isSafeReadOnlyRouterCommand("/ip arp print"))
        assertTrue(MainViewModel.isSafeReadOnlyRouterCommand("/ip firewall filter print"))
        assertTrue(MainViewModel.isSafeReadOnlyRouterCommand("show ip route"))
        assertTrue(MainViewModel.isSafeReadOnlyRouterCommand("uci show network"))
        assertTrue(MainViewModel.isSafeReadOnlyRouterCommand("ip route"))
        assertTrue(MainViewModel.isSafeReadOnlyRouterCommand("iptables -L -n"))

        // Mutating / chained / destructive commands MUST be rejected
        assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("/ip arp print; /system reboot"))
        assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("uci show network && reboot"))
        assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("show ip route | tee /tmp/pwn"))
        assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("/ip service set telnet disabled=no"))
        assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("iptables -F"))
        assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("reboot"))
        assertFalse(MainViewModel.isSafeReadOnlyRouterCommand("cat /etc/shadow"))
    }

    @Test
    fun test_03_snmp_mac_oid_forces_hex_even_for_printable_ascii_bytes() {
        // 6-byte MAC where EVERY byte is printable ASCII (0x41..0x46 = "ABCDEF")
        // Previously SnmpClient decoded this as OctetString "ABCDEF" instead of HexString "41:42:43:44:45:46"!
        val macOid = SnmpClient.encodeOid("1.3.6.1.2.1.4.22.1.2.2.192.168.1.42")
        val macBytes = byteArrayOf(0x41, 0x42, 0x43, 0x44, 0x45, 0x46)

        fun tlv(tag: Int, v: ByteArray): ByteArray = ByteArrayOutputStream().apply {
            write(tag); write(v.size); write(v)
        }.toByteArray()

        val vb = tlv(0x30, tlv(0x06, macOid) + tlv(0x04, macBytes))
        val vbList = tlv(0x30, vb)
        val pduBody = tlv(0x02, byteArrayOf(0x01)) + tlv(0x02, byteArrayOf(0x00)) + tlv(0x02, byteArrayOf(0x00)) + vbList
        val pdu = tlv(SnmpClient.PDU_GET_RESPONSE, pduBody)
        val msg = tlv(0x30, tlv(0x02, byteArrayOf(0x01)) + tlv(0x04, "public".toByteArray()) + pdu)

        val decoded = SnmpClient.decodeSnmpResponse(msg)
        assertEquals(1, decoded.size)
        assertEquals("HexString", decoded[0].type)
        assertEquals("41:42:43:44:45:46", decoded[0].value)
    }

    @Test
    fun test_04_kernel_ipv6_little_endian_word_decode_and_netstat_fallback() {
        // Linux /proc/net/tcp6 encodes 2001:0db8:0000:0000:0000:0000:0000:0001 as 4 LE 32-bit words:
        // word0=b80d0120, word1=00000000, word2=00000000, word3=01000000
        assertEquals("2001:db8:0:0:0:0:0:1", PrivilegedKernelBridge.decodeProcHexIpv6("B80D0120000000000000000001000000"))
        assertEquals("::1", PrivilegedKernelBridge.decodeProcHexIpv6("00000000000000000000000001000000"))
        assertEquals("::", PrivilegedKernelBridge.decodeProcHexIpv6("00000000000000000000000000000000"))

        val netstatSample = """
            Active Internet connections (servers and established)
            Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
            tcp        0      0 0.0.0.0:5555            0.0.0.0:*               LISTEN      812/adbd
            udp        0      0 0.0.0.0:5353            0.0.0.0:*                           410/mdnsd
        """.trimIndent()
        val parsed = PrivilegedKernelBridge.parseSsOutput(netstatSample)
        assertEquals(2, parsed.size)
        assertEquals(5555, parsed[0].localPort)
        assertEquals("LISTEN", parsed[0].state)
        assertEquals("adbd(pid=812)", parsed[0].processName)
        assertEquals(5353, parsed[1].localPort)
        assertEquals("mdnsd(pid=410)", parsed[1].processName)
    }

    @Test
    fun test_05_dns_blocked_response_truncates_edns0_opt_and_ssrf_guard() {
        // Build DNS query for "evil.test" with trailing 11-byte EDNS0 OPT record (ARCOUNT=1)
        val qHeader = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, // ID=0x1234, RD=1
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 // QD=1, AR=1
        )
        val qName = byteArrayOf(4, 'e'.code.toByte(), 'v'.code.toByte(), 'i'.code.toByte(), 'l'.code.toByte(),
            4, 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte(), 0)
        val qTail = byteArrayOf(0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN
        val ednsOpt = byteArrayOf(0x00, 0x00, 0x29, 0x04, 0xD0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val fullQuery = qHeader + qName + qTail + ednsOpt

        val blocked = DpiInspector.buildDnsBlockedResponse(fullQuery)
        assertNotNull(blocked)
        // Must truncate the 11 trailing EDNS0 bytes so size == header + question only
        assertEquals(qHeader.size + qName.size + qTail.size, blocked!!.size)
        assertEquals(0, PacketCodec.readU16(blocked, 10)) // ARCOUNT = 0
        assertEquals(3, PacketCodec.readU16(blocked, 2) and 0x0F) // NXDOMAIN

        // Strict LAN non-loopback SSRF guard
        assertTrue(PacketCodec.isLanNonLoopbackIp("192.168.1.1"))
        assertTrue(PacketCodec.isLanNonLoopbackIp("10.0.0.5"))
        assertTrue(PacketCodec.isLanNonLoopbackIp("172.16.4.1"))
        assertFalse(PacketCodec.isLanNonLoopbackIp("127.0.0.1"))
        assertFalse(PacketCodec.isLanNonLoopbackIp("0.0.0.0"))
        assertFalse(PacketCodec.isLanNonLoopbackIp("224.0.0.1"))
        assertFalse(PacketCodec.isLanNonLoopbackIp("8.8.8.8"))
    }

    @Test
    fun test_06_network_context_public_wan_validation_and_profile_tiebreaker() {
        assertFalse(NetworkContextManager.isValidPublicWanIp("0.0.0.0"))
        assertFalse(NetworkContextManager.isValidPublicWanIp("127.0.0.1"))
        assertFalse(NetworkContextManager.isValidPublicWanIp("192.168.1.1"))
        assertFalse(NetworkContextManager.isValidPublicWanIp("100.64.0.1"))
        assertFalse(NetworkContextManager.isValidPublicWanIp("fe80::1"))
        assertFalse(NetworkContextManager.isValidPublicWanIp("fc00::1"))
        assertFalse(NetworkContextManager.isValidPublicWanIp("fd12::1"))
        assertFalse(NetworkContextManager.isValidPublicWanIp("::1"))
        assertTrue(NetworkContextManager.isValidPublicWanIp("113.161.44.10"))
        assertTrue(NetworkContextManager.isValidPublicWanIp("2402:800:6105::1"))

        // Profile tie-breaker must compare full Long lastActiveAtMs (never modulo-wrapped!)
        val snap = LocalNetworkSnapshot(isConnected = true, transportType = "WI-FI", wifiSsid = "Office_5G", subnetCidr = "192.168.10.0/24", gatewayIp = "192.168.10.1")
        val older = NetworkProfile(id = "p-old", name = "Old", transportType = "WI-FI", ssid = "Office_5G", subnetCidr = "192.168.10.0/24", gatewayIp = "192.168.10.1", lastActiveAtMs = 1_700_009_999_000L)
        val newer = NetworkProfile(id = "p-new", name = "New", transportType = "WI-FI", ssid = "Office_5G", subnetCidr = "192.168.10.0/24", gatewayIp = "192.168.10.1", lastActiveAtMs = 1_700_010_001_000L)
        val winner = NetworkContextManager.findBestProfileForNetwork(listOf(older, newer), snap)
        assertEquals("p-new", winner?.id)
    }

    @Test
    fun test_07_ai_multimodal_content_tool_arg3_and_history_sanitization() {
        // JsonArray content blocks (OpenAI Responses / Claude proxy style)
        val arrayBody = """{"choices":[{"message":{"content":[{"type":"text","text":"Chào "},{"type":"output_text","text":"NetSentinel!"}]}}]}"""
        assertEquals("Chào NetSentinel!", AiNetworkAnalyzer.extractCompletionContent(arrayBody))

        // Distinct arg3 preserved in extractAiToolCalls
        val toolPrompt = """
            [AI_TOOL:DNS_DIG|google.com|A|1.1.1.1]
            [AI_TOOL:DNS_DIG|google.com|A|8.8.8.8]
        """.trimIndent()
        val calls = AiNetworkAnalyzer.extractAiToolCalls(toolPrompt)
        assertEquals(2, calls.size)
        assertEquals("1.1.1.1", calls[0].arg3)
        assertEquals("8.8.8.8", calls[1].arg3)

        // Strict alternating user/assistant history sanitization
        val messy = listOf(
            "assistant" to "leading assistant dropped",
            "user" to "u1",
            "user" to "u2",
            "assistant" to "a1",
            "assistant" to "a2",
            "user" to "trailing user dropped"
        )
        val clean = AiNetworkAnalyzer.sanitizeAlternatingHistory(messy)
        assertEquals(2, clean.size)
        assertEquals("user", clean[0].first)
        assertTrue(clean[0].second.contains("u1") && clean[0].second.contains("u2"))
        assertEquals("assistant", clean[1].first)
        assertTrue(clean[1].second.contains("a1") && clean[1].second.contains("a2"))

        // Offline/not-configured report does not lie about AI being active
        val offlineRep = AiUserReportParser.buildLocalFallbackUserReport(
            userRequest = "check",
            localNet = LocalNetworkSnapshot(isConnected = false),
            wan = WanTelemetry(),
            devices = emptyList(),
            wifiScan = WifiScanSnapshot(),
            correlation = CorrelationReport(),
            aiConfigured = false
        )
        assertEquals(SimpleHealthStatus.CAN_CHU_Y, offlineRep.status)
        assertTrue(offlineRep.headline.contains("chưa kết nối", ignoreCase = true))
    }

    @Test
    fun test_08_config_diff_multiset_wol_strict_mac_dns_soa_srv_and_ota_manifest() {
        // Large config (>400k matrix -> multiset fallback) with duplicate lines must still count removed duplicates
        val oldBig = (1..700).joinToString("\n") { if (it <= 5) "permit ip any any" else "line-$it" }
        val newBig = (1..700).joinToString("\n") { if (it <= 3) "permit ip any any" else if (it <= 5) "deny ip any any" else "line-$it" }
        val diff = ConfigDiffEngine.computeDiff(oldBig, newBig)
        assertEquals(2, diff.removedCount)
        assertEquals(2, diff.addedCount)

        // Wake-on-LAN strict 2-hex octet check
        assertEquals(102, WakeOnLanSender.buildMagicPacket("AA:BB:CC:11:22:33").size)
        assertThrows(IllegalArgumentException::class.java) {
            WakeOnLanSender.buildMagicPacket("A:BB:CC:11:22:33")
        }
        assertThrows(IllegalArgumentException::class.java) {
            WakeOnLanSender.buildMagicPacket("0xAA:BB:CC:11:22:33")
        }

        // CIDR /30 split produces /31 with 2 hosts (RFC 3021), NOT 0 hosts
        val sub30 = DnsWhoisSubnetTools.calculateSubnet("192.168.1.0/30").getOrThrow()
        assertEquals(2, sub30.splitHalves.size)
        assertTrue(sub30.splitHalves[0].contains("/31") && sub30.splitHalves[0].contains("2 hosts"))

        // DNS dig parser handles truncated MX (rdLen < 2) without IndexOutOfBounds & decodes SRV (33)
        val hdr = byteArrayOf(
            0x00, 0x01, 0x81.toByte(), 0x80.toByte(),
            0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00 // QD=0, AN=2
        )
        val rrName = byteArrayOf(1, 'a'.code.toByte(), 0)
        // RR1: truncated MX (type=15, rdLen=1)
        val rr1 = rrName + byteArrayOf(0, 15, 0, 1, 0, 0, 0, 60, 0, 1, 0x00)
        // RR2: SRV (type=33, prio=10, weight=5, port=5060, target="s")
        val srvTarget = byteArrayOf(1, 's'.code.toByte(), 0)
        val srvRdata = byteArrayOf(0, 10, 0, 5, 0x13, 0xC4.toByte()) + srvTarget
        val rr2 = rrName + byteArrayOf(0, 33, 0, 1, 0, 0, 0, 60, 0, srvRdata.size.toByte()) + srvRdata
        val dig = DnsWhoisSubnetTools.parseDnsDigResponse(domain = "a", recordType = "SRV", server = "1.1.1.1", rttMs = 12L, data = hdr + rr1 + rr2)
        assertEquals(2, dig.answers.size)
        assertEquals("", dig.answers[0].value)
        assertEquals("10 5 5060 s", dig.answers[1].value)

        // OTA manifest parsing
        val parsedOta = OtaUpdater.parseUpdateManifest(
            """{"versionCode":19,"versionName":"2.5.1-qa-hardened","apkUrl":"https://soc.tuannguyenminh.com/downloads/NetSentinelOS.apk","sha256":"${"a".repeat(64)}","releaseNotes":"ok"}"""
        )
        assertEquals(19, parsedOta.versionCode)
        assertEquals("2.5.1-qa-hardened", parsedOta.versionName)
    }
}
