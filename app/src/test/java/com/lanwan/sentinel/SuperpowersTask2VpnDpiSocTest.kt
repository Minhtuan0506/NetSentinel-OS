package com.lanwan.sentinel

import com.lanwan.sentinel.engine.dpi.DpiInspector
import com.lanwan.sentinel.engine.dpi.FirewallDlpEngine
import com.lanwan.sentinel.engine.dpi.NetSentinelVpnService
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.dpi.PcapWriter
import com.lanwan.sentinel.engine.soc.BackgroundWatchdogService
import com.lanwan.sentinel.engine.soc.ThreatCorrelationEngine
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.model.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock

/**
 * NetSentinel OS v2.6.1 Superpowers Hardening — Task 2 TDD Suite.
 * Covers PacketCodec, DpiInspector, FirewallDlpEngine, PcapWriter,
 * NetSentinelVpnService TCP/DPI pure logic, BackgroundWatchdogService logic,
 * and ThreatCorrelationEngine hardening.
 */
class SuperpowersTask2VpnDpiSocTest {

    private fun buildTlsClientHelloRecord(
        sni: String,
        padBeforeSniBytes: Int = 0,
        trailingJunkAfterHandshake: ByteArray = ByteArray(0)
    ): ByteArray {
        val hostname = sni.toByteArray(Charsets.US_ASCII)
        val sniEntry = ByteArrayOutputStream().apply {
            write(0x00)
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
            if (padBeforeSniBytes > 0) {
                // Simulate PQ X25519MLKEM768 key_share extension (0x0033) pushing SNI past 1360 bytes
                write(0x00); write(0x33)
                write((padBeforeSniBytes ushr 8) and 0xFF)
                write(padBeforeSniBytes and 0xFF)
                write(ByteArray(padBeforeSniBytes) { 0x42 })
            }
            write(0x00); write(0x00) // server_name
            write((sniExtData.size ushr 8) and 0xFF)
            write(sniExtData.size and 0xFF)
            write(sniExtData)
        }.toByteArray()

        val clientHelloBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // legacy version TLS 1.2 (also used in TLS 1.3)
            write(ByteArray(32) { 0x11 }) // Random
            write(0x00) // Session ID len 0
            write(0x00); write(0x02); write(0x13); write(0x01) // TLS_AES_128_GCM_SHA256
            write(0x01); write(0x00) // null compression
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

        val recordPayloadSize = handshake.size + trailingJunkAfterHandshake.size
        return ByteArrayOutputStream().apply {
            write(0x16); write(0x03); write(0x01)
            write((recordPayloadSize ushr 8) and 0xFF)
            write(recordPayloadSize and 0xFF)
            write(handshake)
            write(trailingJunkAfterHandshake)
        }.toByteArray()
    }

    // ==================== 1. PACKET CODEC (D1, A7, Minor #3) ====================

    @Test
    fun test_01_packetCodec_rejects_octal_and_signed_ipv4() {
        assertNull("Leading-zero octal IPv4 must be rejected", PacketCodec.parseIpv4Bytes("010.8.8.8"))
        assertNull("Leading-zero 0172 IPv4 must be rejected", PacketCodec.parseIpv4Bytes("0172.16.1.1"))
        assertNull("Leading-zero 00 octet must be rejected", PacketCodec.parseIpv4Bytes("192.168.00.1"))
        assertNull("Leading-zero 01 octet must be rejected", PacketCodec.parseIpv4Bytes("192.168.1.01"))
        assertNull("Plus-signed octet must be rejected", PacketCodec.parseIpv4Bytes("+10.0.0.1"))
        assertNull("Minus-signed octet must be rejected", PacketCodec.parseIpv4Bytes("-10.0.0.1"))
        assertNull("Internal plus sign must be rejected", PacketCodec.parseIpv4Bytes("192.168.+1.1"))
        assertFalse("Octal 0172.16.1.1 must not bypass isLanNonLoopbackIp", PacketCodec.isLanNonLoopbackIp("0172.16.1.1"))
        assertFalse("Signed +10.0.0.1 must not bypass isLanNonLoopbackIp", PacketCodec.isLanNonLoopbackIp("+10.0.0.1"))

        // Valid strict decimal IPv4 must still parse cleanly
        assertNotNull(PacketCodec.parseIpv4Bytes("0.0.0.0"))
        assertNotNull(PacketCodec.parseIpv4Bytes("10.0.0.1"))
        assertNotNull(PacketCodec.parseIpv4Bytes("192.168.1.255"))
        assertTrue(PacketCodec.isLanNonLoopbackIp("10.0.0.1"))
        assertTrue(PacketCodec.isLanNonLoopbackIp("172.16.0.1"))
        assertTrue(PacketCodec.isLanNonLoopbackIp("192.168.1.1"))
        assertTrue(PacketCodec.isLanNonLoopbackIp("169.254.1.1"))
        assertFalse(PacketCodec.isLanNonLoopbackIp("127.0.0.1"))
    }

    @Test
    fun test_02_packetCodec_rejects_ipv4_truncation_fragments_and_bad_bounds() {
        // 1. Truncated IPv4 packet: declared totalLength=60 but buffer length=28 -> must return null
        val validUdp = PacketCodec.buildIpv4UdpPacket(
            byteArrayOf(10, 0, 0, 1), 12345, byteArrayOf(8, 8, 8, 8), 53, ByteArray(10)
        )
        val truncatedIp = validUdp.copyOf(28) // declared totalLen=38 > 28
        assertNull("Truncated IPv4 packet (declaredTotalLen > length) must return null", PacketCodec.parseIpv4(truncatedIp))

        // 2. IPv4 More-Fragments (MF=1, fragOff=0) must be rejected by both parseTcp and parseUdp
        val tcpPkt = PacketCodec.buildIpv4TcpPacket(
            byteArrayOf(10, 0, 0, 1), 50000, byteArrayOf(1, 1, 1, 1), 443,
            seqNum = 100L, ackNum = 0L, flags = PacketCodec.TCP_SYN
        )
        PacketCodec.writeU16(tcpPkt, 6, 0x2000) // MF=1, fragOffset=0
        val mfTcpIp = PacketCodec.parseIpv4(tcpPkt)!!
        assertNull("IPv4 MF=1 fragmented TCP must return null", PacketCodec.parseTcp(tcpPkt, mfTcpIp))

        val udpMfPkt = validUdp.copyOf()
        PacketCodec.writeU16(udpMfPkt, 6, 0x2000) // MF=1
        val mfUdpIp = PacketCodec.parseIpv4(udpMfPkt)!!
        assertNull("IPv4 MF=1 fragmented UDP must return null", PacketCodec.parseUdp(udpMfPkt, mfUdpIp))

        // 3. IPv4 non-zero fragmentOffset must be rejected by parseUdp
        val udpFragOff = validUdp.copyOf()
        PacketCodec.writeU16(udpFragOff, 6, 0x0001) // fragOffset=8
        val fragOffIp = PacketCodec.parseIpv4(udpFragOff)!!
        assertNull("IPv4 fragmentOffset>0 UDP must return null", PacketCodec.parseUdp(udpFragOff, fragOffIp))

        // 4. UDP declaredUdpLen > ip.payloadLength must return null (not clamped!)
        val udpOversized = validUdp.copyOf()
        PacketCodec.writeU16(udpOversized, 24, 500) // claims 500B UDP inside 18B IP payload
        val oversIp = PacketCodec.parseIpv4(udpOversized)!!
        assertNull("Truncated UDP (declaredUdpLen > ip.payloadLength) must return null", PacketCodec.parseUdp(udpOversized, oversIp))

        // 5. Builders reject >65535 total length
        assertThrows(IllegalArgumentException::class.java) {
            PacketCodec.buildIpv4UdpPacket(byteArrayOf(10, 0, 0, 1), 1000, byteArrayOf(8, 8, 8, 8), 53, ByteArray(65520))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PacketCodec.buildIpv4TcpPacket(
                byteArrayOf(10, 0, 0, 1), 1000, byteArrayOf(8, 8, 8, 8), 443,
                seqNum = 1L, ackNum = 1L, flags = PacketCodec.TCP_ACK, payload = ByteArray(65520)
            )
        }

        // 6. formatHexDump guards negative offset
        assertEquals("", PacketCodec.formatHexDump(byteArrayOf(1, 2, 3, 4), offset = -1, length = 4))
    }

    // ==================== 2. DPI INSPECTOR (A8, A9, Minor #4) ====================

    @Test
    fun test_03_dpiInspector_redacts_cleartext_pass_and_user_secrets() {
        val passPayload = "PASS SuperSecretP@ss99!\r\n".toByteArray(Charsets.US_ASCII)
        val passVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.215.0.1", 40000, "198.51.100.5", 21, passPayload)
        assertEquals(RiskLevel.HIGH, passVerdict.risk)
        assertFalse("Cleartext password MUST NOT appear in threatReason", passVerdict.threatReason.contains("SuperSecretP@ss99"))
        assertFalse("Cleartext password MUST NOT appear in summary", passVerdict.summary.contains("SuperSecretP@ss99"))
        assertTrue("Expected PASS [REDACTED] message", passVerdict.threatReason.contains("PASS [REDACTED]"))

        val userPayload = "USER secret_admin_user\r\n".toByteArray(Charsets.US_ASCII)
        val userVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.215.0.1", 40001, "198.51.100.5", 110, userPayload)
        assertEquals(RiskLevel.HIGH, userVerdict.risk)
        assertFalse("Cleartext username MUST NOT appear in threatReason", userVerdict.threatReason.contains("secret_admin_user"))
        assertTrue("Expected USER [REDACTED] message", userVerdict.threatReason.contains("USER [REDACTED]"))
    }

    @Test
    fun test_04_dpiInspector_tls_handshake_bound_http_host_port_dns_malformed_and_benign_uuid() {
        // 1. TLS ClientHello with trailing forged SNI extension beyond 9 + handshakeLen MUST NOT be parsed past handshakeLen
        val fakeTrailingSni = byteArrayOf(
            0x00, 0x00, 0x00, 0x0F, 0x00, 0x0D, 0x00, 0x00, 0x0A,
            'e'.code.toByte(), 'v'.code.toByte(), 'i'.code.toByte(), 'l'.code.toByte(), '.'.code.toByte(),
            'l'.code.toByte(), 'o'.code.toByte(), 'c'.code.toByte(), 'a'.code.toByte(), 'l'.code.toByte()
        )
        // Build ClientHello with NO extensions inside handshakeLen, but fake extension in same record after handshakeLen
        val emptyChBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03)
            write(ByteArray(32) { 0x22 })
            write(0x00) // session id 0
            write(0x00); write(0x02); write(0x13); write(0x01)
            write(0x01); write(0x00)
            // Claim extTotalLen = fakeTrailingSni.size inside body? Better: extensions len = 20 pointing past handshakeLen!
            write(0x00); write(fakeTrailingSni.size)
        }.toByteArray()
        val craftedHandshake = ByteArrayOutputStream().apply {
            write(0x01)
            write((emptyChBody.size ushr 16) and 0xFF)
            write((emptyChBody.size ushr 8) and 0xFF)
            write(emptyChBody.size and 0xFF)
            write(emptyChBody)
        }.toByteArray()
        val craftedRecordLen = craftedHandshake.size + fakeTrailingSni.size
        val craftedTls = ByteArrayOutputStream().apply {
            write(0x16); write(0x03); write(0x01)
            write((craftedRecordLen ushr 8) and 0xFF)
            write(craftedRecordLen and 0xFF)
            write(craftedHandshake)
            write(fakeTrailingSni)
        }.toByteArray()
        assertNull("TLS extension parsing must stop strictly at 9 + handshakeLen", DpiInspector.extractTlsSni(craftedTls))

        // 2. HTTP Host:port strips :port cleanly so domain blocking matches
        val httpWithPort = "GET /paste HTTP/1.1\r\nHost: raw.pastebin.com:80\r\n\r\n".toByteArray()
        val httpInfo = DpiInspector.extractHttpInfo(httpWithPort)!!
        assertEquals("raw.pastebin.com", httpInfo.host)

        val httpIpv6 = "GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n".toByteArray()
        assertEquals("[2001:db8::1]", DpiInspector.extractHttpInfo(httpIpv6)!!.host)

        // 3. DNS malformed: compression pointer < 12, premature EOF without 0x00, >64 labels, qdCount=0
        val ptrIntoHeader = ByteArray(18)
        PacketCodec.writeU16(ptrIntoHeader, 0, 0x1234)
        PacketCodec.writeU16(ptrIntoHeader, 4, 1)
        ptrIntoHeader[12] = 0xC0.toByte()
        ptrIntoHeader[13] = 0x04.toByte() // ptr=4 < 12!
        assertNull("DNS pointer < 12 into header must return null", DpiInspector.readDnsName(ptrIntoHeader, 12))

        val noTerminator = byteArrayOf(
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            4, 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte()
            // missing terminating 0x00!
        )
        assertNull("DNS name missing 0x00 root terminator must return null", DpiInspector.readDnsName(noTerminator, 12))

        val tooManyLabels = ByteArrayOutputStream().apply {
            write(ByteArray(12))
            repeat(70) { write(1); write('a'.code) }
            write(0)
        }.toByteArray()
        assertNull("DNS name exceeding 64 labels must return null (not truncated)", DpiInspector.readDnsName(tooManyLabels, 12))

        val zeroQd = ByteArray(12)
        PacketCodec.writeU16(zeroQd, 0, 0x9999)
        PacketCodec.writeU16(zeroQd, 4, 0) // qdCount = 0
        assertNull("buildDnsBlockedResponse must return null when qdCount == 0", DpiInspector.buildDnsBlockedResponse(zeroQd))

        // 4. Negative payloadOffset must not throw in inspect()
        val safeNeg = DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.0.0.1", 1234, "1.1.1.1", 443, byteArrayOf(1, 2, 3), payloadOffset = -5, payloadLength = 3)
        assertEquals(PacketProtocol.TLS, safeNeg.protocol)

        // 5. Benign UUID / AWS / DKIM subdomains must NOT false-alarm single-packet DNS tunneling
        val uuidDns = DnsWhoisSubnetTools.buildDnsQueryPacket("550e8400-e29b-41d4-a716-446655440000.cdn.example.com", 1)
        assertFalse("Benign UUID subdomain must not false-alarm DNS tunnel", DpiInspector.parseDnsPacket(uuidDns)!!.suspectedTunneling)

        val dkimDns = DnsWhoisSubnetTools.buildDnsQueryPacket("selector1-contoso-com01b._domainkey.contoso.onmicrosoft.com", 16)
        assertFalse("Benign DKIM TXT query must not false-alarm DNS tunnel", DpiInspector.parseDnsPacket(dkimDns)!!.suspectedTunneling)
    }

    // ==================== 3. FIREWALL & DLP ENGINE (A6, A9, Important #8) ====================

    @Test
    fun test_05_firewallDlp_hostPort_turkishLocale_and_scaledRatioThreshold() {
        // 1. Host:port stripping in matchesDomain
        assertTrue("Host:port must still match BLOCK_DOMAIN", FirewallDlpEngine.matchesDomain("*.pastebin.com", "raw.pastebin.com:80"))
        assertTrue("Exact Host:port must match BLOCK_DOMAIN", FirewallDlpEngine.matchesDomain("pastebin.com", "pastebin.com:443"))

        // 2. Turkish locale safety (I -> ı bug)
        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertTrue("Turkish locale must not break domain matching on uppercase I", FirewallDlpEngine.matchesDomain("info.example.com", "INFO.EXAMPLE.COM"))
        } finally {
            Locale.setDefault(prevLocale)
        }

        // 3. Scaled highOutRatio threshold: when user sets thresholdMb=50, 6MB upload must NOT false-alarm DLP!
        val fw = FirewallDlpEngine()
        val evt6Mb = fw.recordFlowTraffic(
            dstIp = "45.33.32.156",
            hostOrSni = "backup.example.com",
            bytesOut = 6L * 1024L * 1024L,
            bytesIn = 0L,
            thresholdMb = 50
        )
        assertNull("6MB upload under thresholdMb=50 must NOT trip hardcoded 5MB highOutRatio!", evt6Mb)

        // Exceeding half of thresholdMb (26MB >= 25MB floor) with high out/in ratio DOES trip DLP
        val evt26Mb = fw.recordFlowTraffic(
            dstIp = "45.33.32.156",
            hostOrSni = "backup.example.com",
            bytesOut = 20L * 1024L * 1024L,
            bytesIn = 0L,
            thresholdMb = 50
        )
        assertNotNull("26MB pure outbound under thresholdMb=50 must trip scaled highOutRatio DLP", evt26Mb)
    }

    @Test
    fun test_06_firewallDlp_8thread_concurrent_eviction_timSort_stress() {
        val fw = FirewallDlpEngine()
        // Pre-fill 2050 distinct public IPs so every new insert hits the >=2000 eviction path
        for (i in 1..2050) {
            val a = 11 + (i / 250)
            val b = (i % 250) + 1
            fw.recordFlowTraffic("$a.1.$b.1", "host-$i.example.com", 100L, 100L, thresholdMb = 100)
        }
        val pool = Executors.newFixedThreadPool(8)
        val gate = CountDownLatch(1)
        try {
            val tasks = (0 until 8).map { tid ->
                Callable {
                    gate.await(3, TimeUnit.SECONDS)
                    for (iter in 0 until 150) {
                        val ip = if (iter % 2 == 0) {
                            // Mutate existing flow lastSeenMs concurrently
                            val idx = ((tid * 17 + iter) % 2000) + 1
                            "${11 + (idx / 250)}.1.${(idx % 250) + 1}.1"
                        } else {
                            // Insert brand-new public IP to trigger >=2000 sort & eviction
                            "${80 + tid}.2.${iter + 1}.1"
                        }
                        fw.recordFlowTraffic(ip, "stress-$tid-$iter.example.com", 512L, 512L, thresholdMb = 100)
                    }
                    true
                }
            }
            val futures = tasks.map { pool.submit(it) }
            gate.countDown()
            futures.forEach { assertTrue(it.get(15, TimeUnit.SECONDS)) }
        } finally {
            pool.shutdownNow()
        }
    }

    // ==================== 4. THREAT CORRELATION ENGINE (Important #7) ====================

    @Test
    fun test_07_threatCorrelation_wps_not_critical_evilTwin_nonArp_alerts_blocked_pkts_and_dhcp() {
        // 1. WPA2-PSK with [WPS] on same SSID must emit WARNING, NOT CRITICAL Evil Twin!
        val wpsWifi = WifiScanSnapshot(
            accessPoints = listOf(
                WifiApRecord("HomeWiFi", "AA:BB:CC:00:00:01", "TP-Link", -48, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false, true),
                WifiApRecord("HomeWiFi", "AA:BB:CC:00:00:02", "TP-Link", -52, 2437, 6, "2.4 GHz", 20, "[WPA2-PSK-CCMP][WPS][ESS]", "WPA2 + WPS (Nên tắt WPS)", true, false)
            )
        )
        val wpsReport = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1", wifiSsid = "HomeWiFi"),
            wan = WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true),
            wifiScan = wpsWifi,
            devices = emptyList(),
            alerts = emptyList(),
            packets = emptyList(),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null
        )
        assertEquals("WPA2+WPS AP must NOT count as Evil Twin", 0, wpsReport.evilTwinCount)
        assertTrue("WPA2+WPS must NOT emit CRITICAL corr-evil-twin", wpsReport.findings.none { it.id == "corr-evil-twin" && it.severity == AlertSeverity.CRITICAL })
        assertTrue("WPA2+WPS should emit a WARNING finding", wpsReport.findings.any { it.severity == AlertSeverity.WARNING })

        // 2. Non-ARP CRITICAL/HIGH unacked alerts (DNS_TUNNEL, ATTACK_INTRUSION, SYSLOG_SECURITY) must correlate
        val activeAlerts = listOf(
            SecurityAlert("a1", severity = AlertSeverity.HIGH, category = AlertCategory.DNS_TUNNEL, title = "DNS Tunnel", detail = "Entropy 4.7", sourceIp = "192.168.1.20"),
            SecurityAlert("a2", severity = AlertSeverity.CRITICAL, category = AlertCategory.ATTACK_INTRUSION, title = "C2 Port 4444", detail = "Metasploit", sourceIp = "192.168.1.21")
        )
        val alertReport = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = emptyList(),
            alerts = activeAlerts,
            packets = emptyList(),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null
        )
        assertTrue("Unacked HIGH/CRITICAL non-ARP alerts must produce correlated findings", alertReport.findings.size >= 2)
        assertTrue("Unacked HIGH/CRITICAL non-ARP alerts must lower healthScore", alertReport.healthScore < 80)

        // 3. BLOCKED outbound packets must NOT trigger exposedOutboundCount CRITICAL finding
        val riskyDev = NetworkDevice(
            ip = "192.168.1.64",
            isTrusted = true,
            riskLevel = RiskLevel.HIGH,
            openPorts = listOf(PortFinding(554, "TCP", "RTSP", risk = RiskLevel.HIGH))
        )
        val blockedPkt = PacketRecord(
            id = 1L,
            protocol = PacketProtocol.TCP,
            direction = TrafficDirection.OUTBOUND,
            srcIp = "192.168.1.64",
            srcPort = 50000,
            dstIp = "45.33.32.156",
            dstPort = 443,
            sizeBytes = 64,
            action = PacketAction.BLOCKED
        )
        val blockedReport = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = listOf(riskyDev),
            alerts = emptyList(),
            packets = listOf(blockedPkt),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null
        )
        assertEquals("BLOCKED packets must NOT trigger exposedOutboundCount", 0, blockedReport.exposedOutboundCount)

        // 4. DHCP lease validation: reject invalid IP and ignore placeholder MAC 00:00:00:00:00:00
        val badLeases = listOf(
            DhcpLeaseEntry("999.999.999.999", "AA:BB:CC:11:22:33", "bad-ip", "bound"),
            DhcpLeaseEntry("010.0.0.5", "AA:BB:CC:11:22:34", "octal-ip", "bound"),
            DhcpLeaseEntry("192.168.1.77", "00:00:00:00:00:00", "zero-mac-host", "bound")
        )
        val (fused, _) = ThreatCorrelationEngine.fuseRouterLeasesIntoDevices(emptyList(), badLeases, "192.168.1.1")
        assertEquals("Invalid & octal DHCP lease IPs must be rejected", 1, fused.size)
        assertEquals("192.168.1.77", fused[0].ip)
        assertEquals("Placeholder 00:00:00:00:00:00 MAC must be ignored", "", fused[0].mac)
    }

    // ==================== 5. REDACTED HEX PREVIEW & MULTI-SEGMENT TLS 1.3 PQ SNI ====================

    @Test
    fun test_08_dpiInspector_hexPreview_redaction_and_tls13_multiSegment_sni_reassembly() {
        // 1. Cleartext PASS / HTTP Authorization / AWS Key must redact hexPreview
        val passVerdict = DpiInspector.inspect(
            PacketCodec.PROTO_TCP, "10.215.0.1", 40000, "198.51.100.5", 21,
            "PASS VerySecret123!\r\n".toByteArray(Charsets.US_ASCII)
        )
        assertTrue(passVerdict.containsSensitiveData)
        assertEquals(DpiInspector.REDACTED_HEX_PREVIEW, passVerdict.hexPreview)
        assertFalse(passVerdict.hexPreview.contains("56 65 72 79")) // hex for "Very"

        val httpAuthVerdict = DpiInspector.inspect(
            PacketCodec.PROTO_TCP, "10.215.0.1", 40001, "198.51.100.5", 80,
            "GET /login HTTP/1.1\r\nHost: bank.example.com:80\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n\r\n".toByteArray()
        )
        assertTrue(httpAuthVerdict.containsSensitiveData)
        assertEquals(DpiInspector.REDACTED_HEX_PREVIEW, httpAuthVerdict.hexPreview)
        assertEquals("bank.example.com", httpAuthVerdict.hostOrSni)

        val benignHttpVerdict = DpiInspector.inspect(
            PacketCodec.PROTO_TCP, "10.215.0.1", 40002, "198.51.100.5", 80,
            "GET /health HTTP/1.1\r\nHost: status.example.com:8080\r\n\r\n".toByteArray()
        )
        assertFalse(benignHttpVerdict.containsSensitiveData)
        assertTrue(benignHttpVerdict.hexPreview.isNotBlank())
        assertNotEquals(DpiInspector.REDACTED_HEX_PREVIEW, benignHttpVerdict.hexPreview)

        // 2. TLS 1.3 PQ ClientHello (~1700B with X25519MLKEM768 key_share) split across 2 TCP segments
        val pqClientHello = buildTlsClientHelloRecord("blocked.pastebin.com", padBeforeSniBytes = 1500)
        assertTrue("Expected PQ ClientHello > 1500 bytes", pqClientHello.size > 1500)
        val seg1 = pqClientHello.copyOfRange(0, 1360)
        val seg2 = pqClientHello.copyOfRange(1360, pqClientHello.size)

        // Single segment 1 alone does NOT have SNI yet
        assertFalse("Partial TLS record in seg1 must wait for seg2", DpiInspector.isTcpInitialPayloadComplete(seg1))
        val dpiBuf = NetSentinelVpnService.InitialDpiBuffer()
        assertNull("Segment 1 must be buffered until TLS record completes", dpiBuf.append(seg1))
        val reassembled = dpiBuf.append(seg2)
        assertNotNull("Segment 2 completes TLS record", reassembled)
        assertEquals(pqClientHello.size, reassembled!!.size)

        val tlsVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.215.0.1", 51234, "104.20.1.1", 443, reassembled)
        assertEquals(PacketProtocol.TLS, tlsVerdict.protocol)
        assertEquals("blocked.pastebin.com", tlsVerdict.hostOrSni)

        val fw = FirewallDlpEngine()
        val blockRule = listOf(FirewallRule("r1", RuleType.BLOCK_DOMAIN, "*.pastebin.com"))
        assertTrue("Reassembled multi-segment TLS 1.3 SNI must trigger BLOCK_DOMAIN", fw.evaluateRules(blockRule, "104.20.1.1", 443, tlsVerdict.hostOrSni).blocked)

        // 3. Split HTTP headers across 2 TCP segments
        val httpBuf = NetSentinelVpnService.InitialDpiBuffer()
        val httpSeg1 = "GET /secret HTTP/1.1\r\nUser-Agent: Test\r\n".toByteArray()
        val httpSeg2 = "Host: raw.pastebin.com:80\r\n\r\n".toByteArray()
        assertNull("HTTP without \\r\\n\\r\\n must buffer", httpBuf.append(httpSeg1))
        val fullHttp = httpBuf.append(httpSeg2)!!
        val splitHttpVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.215.0.1", 51235, "104.20.1.1", 80, fullHttp)
        assertEquals("raw.pastebin.com", splitHttpVerdict.hostOrSni)
        assertTrue(fw.evaluateRules(blockRule, "104.20.1.1", 80, splitHttpVerdict.hostOrSni).blocked)

        // 4. InitialDpiBuffer crossing 8KB cap MUST preserve all bytes of the final chunk (zero dropped TCP bytes!)
        val largeBuf = NetSentinelVpnService.InitialDpiBuffer(maxBytes = 8192)
        val hdrStart = ("GET /big HTTP/1.1\r\nX-Pad: " + "A".repeat(7474)).toByteArray() // 7500 bytes, no \r\n\r\n yet
        assertNull(largeBuf.append(hdrStart))
        val crossingChunk = ByteArray(1360) { 0x42 } // pushes total to 8860 bytes (>8192)
        val emitted = largeBuf.append(crossingChunk)
        assertNotNull("Crossing 8KB cap must flush immediately", emitted)
        assertEquals("Zero bytes may be dropped when final chunk crosses 8KB cap", 7500 + 1360, emitted!!.size)
    }

    // ==================== 6. PER-DST-IP PORT SCAN & STALE DLP WINDOW ====================

    @Test
    fun test_09_firewallDlp_perDstIp_portScanBurst_and_staleWindowReset() {
        val fw = FirewallDlpEngine()
        val t0 = 1_700_000_000_000L

        // 1. Local VPN (srcIp=10.215.0.1) hitting 20 DIFFERENT destination IPs on different ports is normal browsing, NOT port scan!
        for (i in 1..20) {
            val hit = fw.checkPortScanBurst("10.215.0.1", "198.51.100.$i", 1000 + i, nowMs = t0 + i * 20L)
            assertFalse("Different destination hosts from 10.215.0.1 must NOT false-alarm port scan (i=$i)", hit)
        }

        // 2. Same srcIp -> SAME dstIp across 15 distinct ports within 5s MUST trigger port scan!
        var detected = false
        for (port in 2001..2016) {
            if (fw.checkPortScanBurst("10.215.0.1", "203.0.113.99", port, nowMs = t0 + 1000L + (port - 2001) * 20L)) {
                detected = true
                break
            }
        }
        assertTrue("15 distinct ports to same dstIp within 5s must trigger port scan", detected)

        // 3. Stale window reset (>10 min): accumulated bytes & alerted flag reset cleanly on new window
        val tStart = 1_700_000_000_000L
        assertNull(fw.recordFlowTraffic("45.33.32.156", "upload.example.com", 20L * 1024 * 1024, 10L * 1024 * 1024, thresholdMb = 30, nowMs = tStart))
        // 11 minutes later, another 20MB upload starts a fresh window (total in window = 20MB < 30MB, NOT 40MB!)
        assertNull(
            "After >10 min idle window, flow counters must reset so cumulative daily traffic does not false-alarm",
            fw.recordFlowTraffic("45.33.32.156", "upload.example.com", 20L * 1024 * 1024, 10L * 1024 * 1024, thresholdMb = 30, nowMs = tStart + 11 * 60_000L)
        )
    }

    // ==================== 7. PCAP WRITER CAP, FREE-SPACE GUARD & FLUSH ====================

    @Test
    fun test_10_pcapWriter_sizeCap_minFreeBytes_flushSafe_and_validWiresharkFormat() {
        val pkt = PacketCodec.buildIpv4UdpPacket(
            byteArrayOf(10, 215.toByte(), 0, 1), 50000, byteArrayOf(1, 1, 1, 1), 53, ByteArray(40) { 0x5A }
        ) // 20 + 8 + 40 = 68 bytes; record = 16 + 68 = 84 bytes
        // Global header (24B) + 2 records (168B) = 192B <= 220B; 3rd record (276B) > 220B -> auto-stop cleanly!
        val tmpCap = File.createTempFile("netsentinel_cap_", ".pcap")
        try {
            PcapWriter(tmpCap, maxCaptureBytes = 220L, minFreeBytes = 0L).use { writer ->
                writer.writePacket(pkt, pkt.size, 1_700_000_000_100L)
                writer.writePacket(pkt, pkt.size, 1_700_000_000_200L)
                writer.flushSafe()
                assertFalse(writer.limitReached)
                assertEquals(2L, writer.packetCount)
                assertEquals(24 + 2 * (16 + pkt.size), tmpCap.length().toInt())

                // 3rd write hits cap and sets limitReached without writing a partial record
                writer.writePacket(pkt, pkt.size, 1_700_000_000_300L)
                assertTrue("maxCaptureBytes must trigger limitReached", writer.limitReached)
                assertEquals(2L, writer.packetCount)
            }
            // Verify exact Wireshark PCAP integrity (zero half-written trailing bytes)
            val bytes = tmpCap.readBytes()
            assertEquals(24 + 2 * (16 + pkt.size), bytes.size)
            val bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            assertEquals(0xa1b2c3d4.toInt(), bb.int)
            // flushSafe after close must never throw
        } finally {
            tmpCap.delete()
        }

        // Low disk space guard (minFreeBytes = Long.MAX_VALUE) stops cleanly at 0 packets
        val tmpDisk = File.createTempFile("netsentinel_lowdisk_", ".pcap")
        try {
            PcapWriter(tmpDisk, maxCaptureBytes = PcapWriter.MAX_CAPTURE_BYTES, minFreeBytes = Long.MAX_VALUE).use { writer ->
                writer.writePacket(pkt, pkt.size, 1_700_000_000_100L)
                assertTrue("Low usableSpace below minFreeBytes must trigger limitReached", writer.limitReached)
                assertEquals(0L, writer.packetCount)
            }
            assertEquals("Only 24-byte global header should be on disk", 24L, tmpDisk.length())
        } finally {
            tmpDisk.delete()
        }
    }

    // ==================== 8. THREAT CORRELATION PROFILE ISOLATION, WINDOW & BSSID ====================

    @Test
    fun test_11_threatCorrelation_profileIdIsolation_slidingWindow_and_expectedBssidMismatch() {
        val now = 1_700_000_000_000L
        val oldAlert = SecurityAlert(
            id = "a-old", timestampMs = now - 2 * 60 * 60_000L, // 2h ago (outside 60m window)
            severity = AlertSeverity.CRITICAL, category = AlertCategory.DNS_TUNNEL,
            title = "Old DNS Tunnel", detail = "Stale", profileId = "prof-home"
        )
        val otherProfileAlert = SecurityAlert(
            id = "a-other", timestampMs = now - 60_000L,
            severity = AlertSeverity.CRITICAL, category = AlertCategory.ATTACK_INTRUSION,
            title = "Office Intrusion", detail = "Other profile", profileId = "prof-office"
        )
        val activeProfileAlert = SecurityAlert(
            id = "a-active", timestampMs = now - 30_000L,
            severity = AlertSeverity.HIGH, category = AlertCategory.SYSLOG_SECURITY,
            title = "Syslog SSH Brute", detail = "Home router", profileId = "prof-home"
        )
        val report = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = emptyList(),
            alerts = listOf(oldAlert, otherProfileAlert, activeProfileAlert),
            packets = emptyList(),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null,
            activeProfileId = "prof-home",
            nowMs = now
        )
        assertTrue("Recent active-profile SYSLOG_SECURITY alert must correlate", report.findings.any { it.id == "corr-alert-syslog_security" })
        assertTrue("Other-profile ATTACK_INTRUSION alert must be excluded", report.findings.none { it.id == "corr-alert-attack_intrusion" })
        assertTrue("Stale (>60m) DNS_TUNNEL alert must be excluded", report.findings.none { it.id == "corr-alert-dns_tunnel" })

        // expectedBssid mismatch triggers CRITICAL Evil Twin even if rogue AP uses WPA2-PSK!
        val site = CompanySiteProfile(id = "s1", name = "HQ", expectedSsid = "CorpWiFi", expectedBssid = "AA:BB:CC:11:22:33")
        val rogueWifi = WifiScanSnapshot(
            accessPoints = listOf(
                WifiApRecord("CorpWiFi", "AA:BB:CC:11:22:33", "Ubiquiti", -55, 5180, 36, "5 GHz", 80, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false, true),
                WifiApRecord("CorpWiFi", "DE:AD:BE:EF:99:99", "Không xác định", -40, 2412, 1, "2.4 GHz", 20, "[WPA2-PSK-CCMP][ESS]", "WPA2-PSK", false, false)
            )
        )
        val bssidReport = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1", wifiSsid = "CorpWiFi"),
            wan = WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true),
            wifiScan = rogueWifi,
            devices = emptyList(),
            alerts = emptyList(),
            packets = emptyList(),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = site,
            nowMs = now
        )
        assertEquals("Mismatched expectedBssid must count as Evil Twin", 1, bssidReport.evilTwinCount)
        assertTrue(bssidReport.findings.any { it.id == "corr-evil-twin" && it.severity == AlertSeverity.CRITICAL })
    }

    // ==================== 9. VPN TCP STATE MACHINE, FLOW CONTROL, HALF-CLOSE & DNS/MULTICAST ====================

    @Test
    fun test_12_vpnTcpStateMachine_windowThrottle_retransmit_halfClose_dupSyn_and_unknownRst() {
        // 1. Duplicate SYN while CONNECTING must be recognized and NOT close session
        val initClientSeq = 10_000L
        val initServerSeq = 0xFFFFFF00L // near 32-bit wrap-around!
        val ctrl = NetSentinelVpnService.TcpProxyControl(
            initialClientSeq = initClientSeq + 1,
            initialServerSeq = initServerSeq,
            initialClientWindow = 4096
        )
        assertEquals(NetSentinelVpnService.TcpState.CONNECTING, ctrl.state)
        assertTrue("Retransmitted SYN with same ISN must be detected as duplicate", ctrl.isDuplicateConnectingSyn(initClientSeq))
        assertFalse("SYN with different ISN is not a duplicate", ctrl.isDuplicateConnectingSyn(initClientSeq + 500))

        // 2. Transition CONNECTING -> ESTABLISHED on SYN-ACK, verify 32-bit wrap-around window throttling
        val synAckDummy = byteArrayOf(1, 2, 3)
        ctrl.onSynAckSent(synAckDummy, nowMs = 1000L)
        assertEquals(NetSentinelVpnService.TcpState.ESTABLISHED, ctrl.state)
        assertEquals(1, ctrl.unackedCount())

        // Client ACKs SYN-ACK with window=4096
        assertFalse(ctrl.onClientAck((initServerSeq + 1) and 0xFFFFFFFFL, windowSize = 4096))
        assertEquals(0, ctrl.unackedCount())
        assertFalse("0 in-flight bytes must not throttle", ctrl.shouldThrottleUpstreamRead())

        // Send 3 * 1360 = 4080 bytes (crosses 32-bit wrap 0xFFFFFFFF -> 0x00000EF1), then 4th crosses 4096 -> throttle!
        for (i in 1..4) {
            ctrl.recordServerDataSent(1360, byteArrayOf(i.toByte()), nowMs = 1100L + i * 10L)
        }
        assertEquals(5440L, ctrl.inFlightBytes())
        assertTrue("In-flight 5440 >= clientWindow 4096 must throttle upstream read", ctrl.shouldThrottleUpstreamRead())

        // 3. Retransmission timer fires after 500ms RTO, then ACK drains unacked queue & unthrottles
        assertTrue(ctrl.checkRetransmission(nowMs = 1400L, rtoMs = 500L) is NetSentinelVpnService.RetransmitDecision.None)
        val rtx1 = ctrl.checkRetransmission(nowMs = 1700L, rtoMs = 500L, maxRetries = 3)
        assertTrue("Expected Retransmit after >=500ms RTO", rtx1 is NetSentinelVpnService.RetransmitDecision.Retransmit)

        // Client ACKs all 5440 bytes -> unacked drained & unthrottled!
        assertFalse(ctrl.onClientAck(ctrl.serverSeq, windowSize = 65535))
        assertEquals(0, ctrl.unackedCount())
        assertEquals(0L, ctrl.inFlightBytes())
        assertFalse(ctrl.shouldThrottleUpstreamRead())

        // Separate stalled session: exceeding maxRetries requests ResetSession & transitions to CLOSED
        val stalled = NetSentinelVpnService.TcpProxyControl(initialClientSeq = 100L, initialServerSeq = 200L)
        stalled.onSynAckSent(byteArrayOf(1), nowMs = 1000L)
        assertTrue(stalled.checkRetransmission(nowMs = 1600L, rtoMs = 500L, maxRetries = 1) is NetSentinelVpnService.RetransmitDecision.Retransmit)
        assertTrue(stalled.checkRetransmission(nowMs = 2200L, rtoMs = 500L, maxRetries = 1) is NetSentinelVpnService.RetransmitDecision.ResetSession)
        assertEquals(NetSentinelVpnService.TcpState.CLOSED, stalled.state)

        // 4. Client FIN half-close: out-of-order FIN ignored, exact FIN enters CLOSE_WAIT (NOT CLOSED!)
        assertEquals(
            NetSentinelVpnService.FinResult.IGNORED_OUT_OF_ORDER,
            ctrl.onClientFin((ctrl.clientSeq + 99) and 0xFFFFFFFFL)
        )
        assertEquals(NetSentinelVpnService.TcpState.ESTABLISHED, ctrl.state)

        assertEquals(
            NetSentinelVpnService.FinResult.ENTERED_CLOSE_WAIT_SEND_ACK,
            ctrl.onClientFin(ctrl.clientSeq)
        )
        assertEquals(NetSentinelVpnService.TcpState.CLOSE_WAIT, ctrl.state)
        assertTrue(ctrl.clientFinReceived)

        // 5. Upstream EOF in CLOSE_WAIT -> LAST_ACK, then client ACK -> CLOSED!
        ctrl.onUpstreamEof(byteArrayOf(9, 9), nowMs = 3000L)
        assertEquals(NetSentinelVpnService.TcpState.LAST_ACK, ctrl.state)
        assertTrue("Client ACK of server FIN in LAST_ACK must transition to CLOSED", ctrl.onClientAck(ctrl.serverSeq, 65535))
        assertEquals(NetSentinelVpnService.TcpState.CLOSED, ctrl.state)

        // 5b. Upstream EOF first in ESTABLISHED -> FIN_WAIT_1, then client FIN -> CLOSED!
        val serverFirstClose = NetSentinelVpnService.TcpProxyControl(initialClientSeq = 500L, initialServerSeq = 900L)
        serverFirstClose.onSynAckSent(byteArrayOf(1), nowMs = 100L)
        serverFirstClose.onClientAck(901L, 65535)
        serverFirstClose.onUpstreamEof(byteArrayOf(2), nowMs = 200L)
        assertEquals(NetSentinelVpnService.TcpState.FIN_WAIT_1, serverFirstClose.state)
        assertEquals(NetSentinelVpnService.FinResult.CLOSED_SEND_ACK, serverFirstClose.onClientFin(500L))
        assertEquals(NetSentinelVpnService.TcpState.CLOSED, serverFirstClose.state)

        // 6. Unknown session non-SYN/non-RST builds RFC 793 RST (seq = tcp.ackNum, flags = TCP_RST)
        val strayPkt = PacketCodec.buildIpv4TcpPacket(
            srcIp = byteArrayOf(10, 215.toByte(), 0, 1), srcPort = 44444,
            dstIp = byteArrayOf(1, 1, 1, 1), dstPort = 443,
            seqNum = 5000L, ackNum = 77777L, flags = PacketCodec.TCP_ACK
        )
        val strayIp = PacketCodec.parseIpv4(strayPkt)!!
        val strayTcp = PacketCodec.parseTcp(strayPkt, strayIp)!!
        val rstRaw = NetSentinelVpnService.buildUnknownSessionRstPacket(
            strayIp.dstIpBytes, strayTcp.dstPort, strayIp.srcIpBytes, strayTcp.srcPort, strayTcp
        )
        val rstIp = PacketCodec.parseIpv4(rstRaw)!!
        val rstTcp = PacketCodec.parseTcp(rstRaw, rstIp)!!
        assertEquals(77777L, rstTcp.seqNum)
        assertEquals(PacketCodec.TCP_RST, rstTcp.flags)

        // 7. Outbound queue backpressure & DNS NAT & multicast/broadcast filtering
        assertEquals(0, NetSentinelVpnService.advertisedWindowForQueue(queuedCount = 29, capacity = 32))
        assertTrue(NetSentinelVpnService.advertisedWindowForQueue(queuedCount = 2, capacity = 32) > 0)

        assertEquals("8.8.8.8", NetSentinelVpnService.selectUpstreamDnsIp(listOf("10.215.0.2", "invalid", "8.8.8.8", "1.1.1.1")))
        assertEquals("1.1.1.1", NetSentinelVpnService.selectUpstreamDnsIp(listOf("10.215.0.2", "127.0.0.1")))
        assertEquals("8.8.8.8", NetSentinelVpnService.resolveTargetIp("10.215.0.2", 53, "8.8.8.8"))
        assertEquals("10.215.0.2", NetSentinelVpnService.resolveTargetIp("10.215.0.2", 443, "8.8.8.8"))

        assertTrue(NetSentinelVpnService.isMulticastOrBroadcastIpv4(byteArrayOf(224.toByte(), 0, 0, 251.toByte())))
        assertTrue(NetSentinelVpnService.isMulticastOrBroadcastIpv4(byteArrayOf(239.toByte(), 255.toByte(), 255.toByte(), 250.toByte())))
        assertTrue(NetSentinelVpnService.isMulticastOrBroadcastIpv4(byteArrayOf(255.toByte(), 255.toByte(), 255.toByte(), 255.toByte())))
        assertFalse(NetSentinelVpnService.isMulticastOrBroadcastIpv4(byteArrayOf(1, 1, 1, 1)))
    }

    // ==================== 10. BACKGROUND WATCHDOG OUTAGE & COOLDOWN ====================

    @Test
    fun test_13_backgroundWatchdog_twoResolverOutage_and_alertNotificationCooldown() {
        val tracker = BackgroundWatchdogService.WanOutageTracker(requiredConsecutiveFailures = 2)
        // Single resolver failure (1.1.1.1 down, 8.8.8.8 up) -> NOT an outage
        assertFalse(tracker.recordProbe(primaryRttMs = -1L, secondaryRttMs = 22L))
        // 1st consecutive dual-resolver failure -> still wait for 2nd confirmation
        assertFalse(tracker.recordProbe(primaryRttMs = -1L, secondaryRttMs = -1L))
        // 2nd consecutive dual-resolver failure -> confirmed WAN_OUTAGE!
        assertTrue(tracker.recordProbe(primaryRttMs = -1L, secondaryRttMs = -1L))
        // Recovery resets streak
        assertFalse(tracker.recordProbe(primaryRttMs = 15L, secondaryRttMs = -1L))
        assertFalse(tracker.recordProbe(primaryRttMs = -1L, secondaryRttMs = -1L))

        // Per-(profileEpoch, notifKey) 15-minute notification cooldown
        val cd = BackgroundWatchdogService.AlertCooldownTracker(defaultCooldownMs = 15 * 60_000L)
        val t0 = 1_700_000_000_000L
        assertTrue("First alert for epoch 1 must be posted", cd.shouldAllowAndRecord(1L, "WAN_OUTAGE", t0))
        assertFalse("Duplicate alert within 15m on same epoch must be suppressed", cd.shouldAllowAndRecord(1L, "WAN_OUTAGE", t0 + 5 * 60_000L))
        assertTrue("Different alert key on same epoch must be allowed", cd.shouldAllowAndRecord(1L, "EVIL_TWIN", t0 + 5 * 60_000L))
        assertTrue("Same alert key on NEW profile epoch must be allowed immediately", cd.shouldAllowAndRecord(2L, "WAN_OUTAGE", t0 + 5 * 60_000L))
        assertTrue("Same alert key after 15m cooldown elapsed must be allowed", cd.shouldAllowAndRecord(1L, "WAN_OUTAGE", t0 + 15 * 60_000L))
    }

    // ==================== 11. FIX ROUND 1 REGRESSION TESTS (FINDINGS #1, #2, #3) ====================

    @Test(timeout = 10_000)
    fun test_14_vpnTcpSocket_plainBoundFullDuplex_noBlockingLockDeadlock() {
        ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { server ->
            val client = NetSentinelVpnService.createBoundFullDuplexTcpSocket()
            try {
                // Must be a real bound PlainSocketImpl Socket (NOT a SocketChannel SocketAdaptor!)
                assertTrue("Socket must already be bound so native OS FD exists prior to protect()", client.isBound)
                assertNull("Socket must NOT wrap a SocketChannel (avoids Android ojluni blockingLock deadlock)", client.channel)

                client.tcpNoDelay = true
                client.soTimeout = 30_000
                client.connect(InetSocketAddress("127.0.0.1", server.localPort), 3_000)

                val accepted = server.accept()
                accepted.soTimeout = 3_000
                try {
                    val readerStarted = CountDownLatch(1)
                    val readerDone = CountDownLatch(1)
                    val readerThread = Thread {
                        readerStarted.countDown()
                        runCatching {
                            // Blocks waiting for server bytes (with 30s soTimeout)
                            client.getInputStream().read(ByteArray(64))
                        }
                        readerDone.countDown()
                    }.apply { isDaemon = true; start() }

                    assertTrue(readerStarted.await(2, TimeUnit.SECONDS))
                    Thread.sleep(60L) // Let reader enter blocking read()

                    // Concurrently write on another thread while reader is blocked in 30s read():
                    // must succeed immediately (< 1s) without blocking on a shared blockingLock!
                    val t0 = System.nanoTime()
                    val msg = "FULL_DUPLEX_OK".toByteArray(Charsets.US_ASCII)
                    client.getOutputStream().write(msg)
                    client.getOutputStream().flush()
                    val writeMs = (System.nanoTime() - t0) / 1_000_000L
                    assertTrue("Concurrent write while blocked in 30s read() must not deadlock (took ${writeMs}ms)", writeMs < 1_000L)

                    val recvBuf = ByteArray(msg.size)
                    var off = 0
                    while (off < msg.size) {
                        val r = accepted.getInputStream().read(recvBuf, off, msg.size - off)
                        assertTrue(r > 0)
                        off += r
                    }
                    assertEquals("FULL_DUPLEX_OK", String(recvBuf, Charsets.US_ASCII))

                    // Closing client socket immediately unblocks the reader thread
                    client.close()
                    assertTrue("Closing socket must immediately unblock reader", readerDone.await(2, TimeUnit.SECONDS))
                    readerThread.join(1_000)
                } finally {
                    runCatching { accepted.close() }
                }
            } finally {
                runCatching { client.close() }
            }
        }
    }

    @Test
    fun test_15_vpnOutboundHalfCloseQueue_fullQueueDefersShutdownUntilAllChunksDrained() {
        // 1. Full queue when client FIN arrives: MUST drain every single queued chunk BEFORE calling shutdownOutput()
        val q = NetSentinelVpnService.OutboundHalfCloseQueue(capacity = 4)
        assertTrue(q.enqueueData("chunk-1".toByteArray()))
        assertTrue(q.enqueueData("chunk-2".toByteArray()))
        assertTrue(q.enqueueData("chunk-3".toByteArray()))
        assertTrue(q.enqueueData("chunk-4".toByteArray()))
        assertFalse("5th chunk rejected when full", q.enqueueData("overflow".toByteArray()))

        // Client FIN arrives while outboundQueue is 100% full (FIN_SENTINEL cannot be offered!)
        q.requestGracefulHalfClose()
        assertTrue("pendingShutdownOutput must be set when FIN arrives on full queue", q.pendingShutdownOutput)

        val written = mutableListOf<String>()
        val shutdownCalls = AtomicInteger(0)

        // Drain step 1..3: shutdownOutput must NOT be called yet
        repeat(3) { idx ->
            val keepGoing = q.drainStep(
                timeoutMs = 50L,
                onWrite = { written += String(it) },
                onShutdownOutput = { shutdownCalls.incrementAndGet() }
            )
            assertTrue("Must keep draining while chunks remain (step ${idx + 1})", keepGoing)
            assertEquals("Must NOT call shutdownOutput() prematurely before queue empties", 0, shutdownCalls.get())
        }

        // Drain step 4: writes last chunk AND immediately calls shutdownOutput() once queue becomes empty!
        val afterLast = q.drainStep(
            timeoutMs = 50L,
            onWrite = { written += String(it) },
            onShutdownOutput = { shutdownCalls.incrementAndGet() }
        )
        assertFalse("Writer loop must stop cleanly after draining final chunk + shutdownOutput()", afterLast)
        assertEquals(listOf("chunk-1", "chunk-2", "chunk-3", "chunk-4"), written)
        assertEquals("shutdownOutput() must be called exactly once after all chunks drain", 1, shutdownCalls.get())

        // 2. Empty queue when client FIN arrives: wakes immediately via FIN_SENTINEL and calls shutdownOutput() once
        val emptyQ = NetSentinelVpnService.OutboundHalfCloseQueue(capacity = 4)
        emptyQ.requestGracefulHalfClose()
        val emptyShutdown = AtomicInteger(0)
        val keepRunning = emptyQ.drainStep(
            timeoutMs = 500L,
            onWrite = { fail("No data expected on empty queue") },
            onShutdownOutput = { emptyShutdown.incrementAndGet() }
        )
        assertFalse(keepRunning)
        assertEquals(1, emptyShutdown.get())
    }

    @Test
    fun test_16_vpnSubsequentTcpPayload_blockedKeepAliveEvaluatedBeforeEnqueue() {
        val fw = FirewallDlpEngine()
        val rules = listOf(FirewallRule("r-paste", RuleType.BLOCK_DOMAIN, "*.pastebin.com"))
        val lock = ReentrantLock()
        val ctrl = NetSentinelVpnService.TcpProxyControl(initialClientSeq = 5000L, initialServerSeq = 9000L)
        ctrl.onSynAckSent(byteArrayOf(1), nowMs = 100L)
        ctrl.onClientAck(9001L, 65535)
        val outbound = NetSentinelVpnService.OutboundHalfCloseQueue(capacity = 4)

        // Mid-session HTTP keep-alive request to a BLOCKED domain on an already dpiInspected connection
        val blockedKeepAlive = "GET /raw/leak HTTP/1.1\r\nHost: raw.pastebin.com:80\r\nConnection: keep-alive\r\n\r\n".toByteArray()
        val blockedEval = NetSentinelVpnService.evaluateAndEnqueueSubsequentTcpPayload(
            firewallEngine = fw,
            rules = rules,
            srcIp = "10.215.0.1",
            srcPort = 52000,
            actualDstIp = "104.20.1.1",
            dstPort = 80,
            sessionHostOrSni = "allowed-cdn.example.com",
            payload = blockedKeepAlive,
            expectedSeq = 5000L,
            stateLock = lock,
            isSessionClosed = { false },
            control = ctrl,
            outboundQueue = outbound
        )
        assertEquals(NetSentinelVpnService.SubsequentPayloadOutcome.BLOCKED_BEFORE_ENQUEUE, blockedEval.outcome)
        assertTrue(blockedEval.ruleMatch.blocked)
        assertEquals("Blocked keep-alive payload MUST NOT be enqueued to outboundQueue!", 0, outbound.size)
        assertEquals("Blocked keep-alive payload MUST NOT advance clientSeq!", 5000L, ctrl.clientSeq)

        // Allowed subsequent HTTP keep-alive payload MUST enqueue cleanly and advance clientSeq
        val allowedKeepAlive = "GET /ok HTTP/1.1\r\nHost: allowed-cdn.example.com\r\n\r\n".toByteArray()
        val allowedEval = NetSentinelVpnService.evaluateAndEnqueueSubsequentTcpPayload(
            firewallEngine = fw,
            rules = rules,
            srcIp = "10.215.0.1",
            srcPort = 52000,
            actualDstIp = "104.20.1.1",
            dstPort = 80,
            sessionHostOrSni = "allowed-cdn.example.com",
            payload = allowedKeepAlive,
            expectedSeq = 5000L,
            stateLock = lock,
            isSessionClosed = { false },
            control = ctrl,
            outboundQueue = outbound
        )
        assertEquals(NetSentinelVpnService.SubsequentPayloadOutcome.ENQUEUED_AND_ADVANCED, allowedEval.outcome)
        assertFalse(allowedEval.ruleMatch.blocked)
        assertEquals(1, outbound.size)
        assertEquals(5000L + allowedKeepAlive.size.toLong(), ctrl.clientSeq)
    }
}
