package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.engine.soc.ThreatCorrelationEngine
import com.lanwan.sentinel.model.AlertSeverity
import com.lanwan.sentinel.model.DeepForensicsReport
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.PacketAction
import com.lanwan.sentinel.model.PacketProtocol
import com.lanwan.sentinel.model.PacketRecord
import com.lanwan.sentinel.model.PortFinding
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.RuleType
import com.lanwan.sentinel.model.ShieldPackId
import com.lanwan.sentinel.model.TrafficDirection
import com.lanwan.sentinel.model.WanTelemetry
import com.lanwan.sentinel.model.WifiScanSnapshot
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class CompiledFirewallAndQuicIdsTest {

    private fun resolveShieldPackFile(assetFileName: String): File {
        val candidates = listOf(
            File("app/src/main/assets/shield_packs/$assetFileName"),
            File("src/main/assets/shield_packs/$assetFileName")
        )
        return candidates.firstOrNull { it.exists() } ?: candidates.first()
    }

    private fun createRealAssetShieldPackManager(): ShieldPackManager =
        ShieldPackManager { assetFileName ->
            val file = resolveShieldPackFile(assetFileName)
            if (file.exists()) FileInputStream(file) else null
        }

    // ==================== 1. COMPILED FIREWALL INDEX & PRECEDENCE ====================

    @Test
    fun whitelistOverridesBlockRuleAndShieldPack() {
        val now = 1_700_000_000_000L
        val rules = listOf(
            FirewallRule(
                id = "blk-dom",
                type = RuleType.BLOCK_DOMAIN,
                value = "*.evil-tracker.com",
                enabled = true,
                description = "Block tracker parent"
            ),
            FirewallRule(
                id = "allow-dom",
                type = RuleType.ALLOW_DOMAIN,
                value = "safe.evil-tracker.com",
                enabled = true,
                description = "Explicit whitelist override"
            ),
            FirewallRule(
                id = "blk-ip",
                type = RuleType.BLOCK_IP,
                value = "203.0.113.0/24",
                enabled = true,
                description = "Block CIDR"
            ),
            FirewallRule(
                id = "allow-ip",
                type = RuleType.ALLOW_IP,
                value = "203.0.113.42",
                enabled = true,
                description = "Allow specific host"
            ),
            FirewallRule(
                id = "expired-blk",
                type = RuleType.BLOCK_DOMAIN,
                value = "expired-ttl.example.com",
                enabled = true,
                expiresAtEpochMs = now - 1_000L
            ),
            FirewallRule(
                id = "active-ttl-blk",
                type = RuleType.BLOCK_DOMAIN,
                value = "active-ttl.example.com",
                enabled = true,
                expiresAtEpochMs = now + 60_000L
            ),
            FirewallRule(
                id = "blk-port",
                type = RuleType.BLOCK_PORT,
                value = "4444",
                enabled = true
            )
        )
        val packs = mapOf(
            ShieldPackId.MALWARE_C2 to setOf("c2-host.bad", "safe.evil-tracker.com", "whitelisted-pack.bad")
        )
        val rulesWithPackAllow = rules + FirewallRule(
            id = "allow-pack-dom",
            type = RuleType.ALLOW_DOMAIN,
            value = "whitelisted-pack.bad",
            enabled = true
        )

        val idx = CompiledFirewallIndex.compile(rulesWithPackAllow, packs, nowMs = now)

        // Whitelist ALLOW_DOMAIN beats BLOCK_DOMAIN and Shield Pack
        val allowSub = idx.evaluate("198.51.100.1", 443, "safe.evil-tracker.com")
        assertEquals(FirewallVerdict.ALLOW_WHITELIST, allowSub.verdict)
        assertEquals("allow-dom", allowSub.matchedRuleId)

        val allowPack = idx.evaluate("198.51.100.2", 443, "whitelisted-pack.bad")
        assertEquals(FirewallVerdict.ALLOW_WHITELIST, allowPack.verdict)
        assertEquals("allow-pack-dom", allowPack.matchedRuleId)

        // Sibling subdomain not whitelisted still hits BLOCK_DOMAIN
        val blkSub = idx.evaluate("198.51.100.3", 443, "ads.evil-tracker.com")
        assertEquals(FirewallVerdict.BLOCK_RULE, blkSub.verdict)
        assertEquals("blk-dom", blkSub.matchedRuleId)

        // Whitelist ALLOW_IP beats BLOCK_IP CIDR and even BLOCK_PORT
        val allowIp = idx.evaluate("203.0.113.42", 4444, "c2-host.bad")
        assertEquals(FirewallVerdict.ALLOW_WHITELIST, allowIp.verdict)
        assertEquals("allow-ip", allowIp.matchedRuleId)

        val blkIp = idx.evaluate("203.0.113.99", 443, "ok.example.com")
        assertEquals(FirewallVerdict.BLOCK_RULE, blkIp.verdict)
        assertEquals("blk-ip", blkIp.matchedRuleId)

        // Expired TTL rule is excluded; active TTL rule is enforced
        assertEquals(
            FirewallVerdict.ALLOW_DEFAULT,
            idx.evaluate("198.51.100.4", 443, "expired-ttl.example.com").verdict
        )
        assertEquals(
            FirewallVerdict.BLOCK_RULE,
            idx.evaluate("198.51.100.4", 443, "active-ttl.example.com").verdict
        )

        // Shield Pack hit
        val packHit = idx.evaluate("198.51.100.5", 443, "sub.c2-host.bad")
        assertEquals(FirewallVerdict.BLOCK_SHIELD_PACK, packHit.verdict)
        assertEquals(ShieldPackId.MALWARE_C2, packHit.matchedPackId)

        // Port hit
        val portHit = idx.evaluate("198.51.100.6", 4444, "clean.example.com")
        assertEquals(FirewallVerdict.BLOCK_RULE, portHit.verdict)
        assertEquals("blk-port", portHit.matchedRuleId)

        // FirewallDlpEngine respects ALLOW_* and TTL too
        val fw = FirewallDlpEngine()
        assertFalse(fw.evaluateRules(rulesWithPackAllow, "198.51.100.1", 443, "safe.evil-tracker.com", now).blocked)
        assertFalse(fw.evaluateRules(rulesWithPackAllow, "198.51.100.4", 443, "expired-ttl.example.com", now).blocked)
        assertTrue(fw.evaluateRules(rulesWithPackAllow, "198.51.100.4", 443, "active-ttl.example.com", now).blocked)
    }

    // ==================== 2. 50K CAPACITY & <10µs BENCHMARK ====================

    @Test
    fun compiledIndexHandles50kDomainsUnder10MicrosecondsPerLookup() {
        val packDomains = LinkedHashSet<String>(50_000)
        for (i in 0 until 50_000) {
            packDomains.add("host$i.zone${i % 250}.bad-domain-${i % 100}.example")
        }
        val rules = listOf(
            FirewallRule("r-v4", RuleType.BLOCK_IP, "198.51.100.0/24", true),
            FirewallRule("r-v6", RuleType.BLOCK_IP, "2001:db8:dead::/48", true),
            FirewallRule("r-port", RuleType.BLOCK_PORT, "23,6000-6010", true),
            FirewallRule("r-allow-v6", RuleType.ALLOW_IP, "2001:db8:dead::1", true)
        )
        val idx = CompiledFirewallIndex.compile(
            rules = rules,
            packDomains = mapOf(ShieldPackId.MALWARE_C2 to packDomains),
            nowMs = 1_700_000_000_000L
        )

        // Accuracy assertions
        assertEquals(
            FirewallVerdict.BLOCK_SHIELD_PACK,
            idx.evaluate("1.1.1.1", 443, "sub.host49999.zone249.bad-domain-99.example").verdict
        )
        assertEquals(
            FirewallVerdict.BLOCK_RULE,
            idx.evaluate("2001:db8:dead::55", 443, "clean.example").verdict
        )
        assertEquals(
            FirewallVerdict.ALLOW_WHITELIST,
            idx.evaluate("2001:db8:dead::1", 443, "host1.zone1.bad-domain-1.example").verdict
        )
        assertEquals(
            FirewallVerdict.BLOCK_RULE,
            idx.evaluate("8.8.8.8", 6005, "clean.example").verdict
        )
        assertEquals(
            FirewallVerdict.ALLOW_DEFAULT,
            idx.evaluate("8.8.8.8", 443, "api.github.com").verdict
        )

        // Warmup JIT
        val testDomains = Array(1000) { i ->
            if (i % 2 == 0) "host${i * 49}.zone${(i * 49) % 250}.bad-domain-${(i * 49) % 100}.example"
            else "service-$i.normal-site.com"
        }
        repeat(5_000) { i ->
            idx.evaluate("8.8.8.8", 443, testDomains[i % testDomains.size])
        }

        val iterations = 50_000
        var blockedCount = 0
        val startNs = System.nanoTime()
        for (i in 0 until iterations) {
            val res = idx.evaluate("8.8.8.8", 443, testDomains[i % testDomains.size])
            if (res.verdict == FirewallVerdict.BLOCK_SHIELD_PACK) blockedCount++
        }
        val elapsedNs = System.nanoTime() - startNs
        val avgNs = elapsedNs.toDouble() / iterations.toDouble()

        assertTrue("Expected hits during benchmark", blockedCount > 10_000)
        assertTrue(
            "Average lookup must be < 10,000 ns (10 µs), was ${String.format(Locale.US, "%.1f", avgNs)} ns",
            avgNs < 10_000.0
        )
    }

    // ==================== 3. 5 REAL OFFLINE SHIELD PACK ASSETS ====================

    @Test
    fun allFiveShieldPackAssetsAreValidGzipNonEmptyAndSafeFromCoreAllowlist() {
        val manager = createRealAssetShieldPackManager()
        var totalCompressedBytes = 0L
        val loadedAll = mutableMapOf<ShieldPackId, Set<String>>()

        for (packId in ShieldPackId.entries) {
            val file = resolveShieldPackFile(packId.assetFileName)
            assertTrue("Missing asset ${file.path}", file.exists())
            totalCompressedBytes += file.length()

            val domains = manager.loadPackDomains(packId)
            assertTrue("Shield pack $packId must be non-empty", domains.isNotEmpty())
            assertTrue("getPackDomainCount must match loaded count", manager.getPackDomainCount(packId) == domains.size)
            assertTrue(
                "All domains in $packId must be lowercase normalized without whitespace",
                domains.all { d -> d == d.lowercase(Locale.ROOT).trim() && !d.contains(' ') && d.contains('.') }
            )
            loadedAll[packId] = domains
        }

        assertTrue(
            "Total compressed size of 5 shield packs must be < 150 KB (153600 B), was $totalCompressedBytes B",
            totalCompressedBytes < 150L * 1024L
        )

        val fullIndex = manager.rebuildIndex(emptyList(), ShieldPackId.entries.toSet())
        val coreProtectedDomains = listOf(
            "soc.tuannguyenminh.com",
            "github.com",
            "api.github.com",
            "googleapis.com",
            "google.com",
            "www.google.com",
            "apple.com",
            "android.com",
            "cloudflare.com",
            "microsoft.com"
        )
        for (core in coreProtectedDomains) {
            val res = fullIndex.evaluate("1.1.1.1", 443, core)
            assertEquals(
                "Core domain '$core' must NEVER be blocked by any Shield Pack (got ${res.matchedPackId})",
                FirewallVerdict.ALLOW_DEFAULT,
                res.verdict
            )
        }

        // Verify runtime core allowlist guard strips protected domains even if injected in stream
        val guardedBytes = ByteArrayOutputStream().apply {
            java.util.zip.GZIPOutputStream(this).bufferedWriter(Charsets.UTF_8).use { w ->
                w.write("# test guard\n0.0.0.0 google.com\nsoc.tuannguyenminh.com\ntuannguyenminh.com\n127.0.0.1 injected-c2.bad\n")
            }
        }.toByteArray()
        val guardedMgr = ShieldPackManager { java.io.ByteArrayInputStream(guardedBytes) }
        val filtered = guardedMgr.loadPackDomains(ShieldPackId.MALWARE_C2)
        assertEquals(setOf("injected-c2.bad"), filtered)
    }

    // ==================== 4. C2/D3 NON-HTTP PREFIX NO-STALL FIX ====================

    @Test
    fun nonHttpPrefixLikeSingleByteOrRedisDoesNotStallInitialDpi() {
        // 1-byte prefixes from banner/interactive protocols MUST NOT stall
        assertTrue(DpiInspector.isTcpInitialPayloadComplete("G".toByteArray(Charsets.US_ASCII)))
        assertTrue(DpiInspector.isTcpInitialPayloadComplete("P".toByteArray(Charsets.US_ASCII)))
        assertTrue(DpiInspector.isTcpInitialPayloadComplete("H".toByteArray(Charsets.US_ASCII)))

        // Non-HTTP protocol using GET verb without HTTP/ version (e.g. Redis) MUST NOT stall
        assertTrue(DpiInspector.isTcpInitialPayloadComplete("GET key\r\n".toByteArray(Charsets.US_ASCII)))
        assertTrue(DpiInspector.isTcpInitialPayloadComplete("PING\r\n".toByteArray(Charsets.US_ASCII)))

        // Bogus TLS record length > 16384 MUST NOT stall
        assertTrue(
            DpiInspector.isTcpInitialPayloadComplete(
                byteArrayOf(0x16, 0x03, 0x01, 0xFF.toByte(), 0xFF.toByte(), 0x01)
            )
        )

        // Genuine fragmented HTTP request (first line has HTTP/1.1, header terminator not arrived yet) MUST return false
        assertFalse(
            DpiInspector.isTcpInitialPayloadComplete(
                "GET /index HTTP/1.1\r\nHost: ex".toByteArray(Charsets.US_ASCII)
            )
        )

        // Complete HTTP request MUST return true
        assertTrue(
            DpiInspector.isTcpInitialPayloadComplete(
                "GET /index HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray(Charsets.US_ASCII)
            )
        )
    }

    // ==================== 5. RFC 9001 QUIC INITIAL SNI & JA4 ====================

    @Test
    fun extractQuicInitialSniDecryptsRfc9001InitialAndComputesJa4() {
        val dcid = byteArrayOf(0x83.toByte(), 0x94.toByte(), 0xc8.toByte(), 0xf0.toByte(), 0x3e, 0x51, 0x57, 0x08)
        val scid = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        val clientHelloHandshake = buildTlsHandshakeClientHello(
            sni = "blocked.example.com",
            alpn = "h3",
            ciphers = listOf(0x1A1A, 0x1301, 0x1302, 0x1303),
            sigAlgs = listOf(0x0403, 0x0804)
        )

        val quicPacketV1 = buildEncryptedQuicInitialPacket(
            version = 0x00000001L,
            dcid = dcid,
            scid = scid,
            packetNumber = 1L,
            cryptoPayload = clientHelloHandshake
        )

        val parsedV1 = DpiInspector.extractQuicInitialSni(quicPacketV1)
        assertNotNull("Valid RFC 9001 QUIC v1 Initial must decrypt cleanly", parsedV1)
        assertEquals("blocked.example.com", parsedV1!!.sni)
        assertEquals("h3", parsedV1.alpn)
        assertEquals(0x00000001L, parsedV1.quicVersion)
        assertTrue("Expected JA4 starting with q13d03", parsedV1.ja4.startsWith("q13d03"))
        assertTrue("Expected ALPN h3 in JA4_a", parsedV1.ja4.substringBefore('_').endsWith("h3"))
        assertEquals(3, parsedV1.ja4.split('_').size)
        assertEquals(12, parsedV1.ja4.split('_')[1].length)
        assertEquals(12, parsedV1.ja4.split('_')[2].length)

        // Verify QUIC v2 (RFC 9369) also decrypts cleanly
        val quicPacketV2 = buildEncryptedQuicInitialPacket(
            version = 0x6b3343cfL,
            dcid = dcid,
            scid = scid,
            packetNumber = 2L,
            cryptoPayload = clientHelloHandshake
        )
        val parsedV2 = DpiInspector.extractQuicInitialSni(quicPacketV2)
        assertNotNull("Valid RFC 9369 QUIC v2 Initial must decrypt cleanly", parsedV2)
        assertEquals("blocked.example.com", parsedV2!!.sni)
        assertEquals(0x6b3343cfL, parsedV2.quicVersion)

        // Verify computeJa4FromClientHello works for both TCP record and raw handshake
        val tcpJa4 = DpiInspector.computeJa4FromClientHello(clientHelloHandshake, isQuic = false)
        assertTrue(tcpJa4.startsWith("t13d03"))
        assertEquals(parsedV1.ja4.substringAfter('_'), tcpJa4.substringAfter('_'))

        // Verify DpiInspector.inspect extracts QUIC Initial SNI and JA4 on UDP/443
        val udpVerdict = DpiInspector.inspect(
            ipProto = PacketCodec.PROTO_UDP,
            srcIp = "10.215.0.1",
            srcPort = 54321,
            dstIp = "172.64.155.1",
            dstPort = 443,
            payload = quicPacketV1
        )
        assertEquals("blocked.example.com", udpVerdict.hostOrSni)
        assertEquals(parsedV1.ja4, udpVerdict.ja4Fingerprint)
    }

    // ==================== 6. MALFORMED UDP/443 FAIL-OPEN (REVIEW FOCUS #2) ====================

    @Test
    fun malformedUdp443PayloadsFailOpenWithoutException() {
        val malformedPayloads = listOf(
            ByteArray(0),
            byteArrayOf(0x00),
            byteArrayOf(0xC0.toByte(), 0x00, 0x00, 0x00, 0x01), // truncated QUIC
            // DTLS ClientHello (contentType 22, DTLS 1.2 0xFE 0xFD)
            ByteArray(64) { i -> when (i) { 0 -> 0x16; 1 -> 0xFE.toByte(); 2 -> 0xFD.toByte(); else -> i.toByte() } },
            // WireGuard Handshake Initiation (type 1, reserved 0,0,0)
            ByteArray(148) { i -> if (i == 0) 0x01 else 0x00 },
            // STUN Binding Request (0x0001 + magic cookie 0x2112A442)
            byteArrayOf(0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4.toByte(), 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12),
            // QUIC v1 header claiming oversized DCID length 255
            ByteArray(40) { i ->
                when (i) {
                    0 -> 0xC0.toByte()
                    4 -> 0x01
                    5 -> 0xFF.toByte()
                    else -> 0x11
                }
            },
            // QUIC v1 Version Negotiation (version == 0)
            ByteArray(40) { i -> if (i == 0) 0xC0.toByte() else 0x00 },
            // Tampered / random QUIC-like long header failing GCM auth tag
            ByteArray(1200) { i ->
                when (i) {
                    0 -> 0xC3.toByte()
                    1, 2, 3 -> 0x00
                    4 -> 0x01
                    5 -> 0x08
                    else -> (i * 37).toByte()
                }
            }
        )

        for ((idx, payload) in malformedPayloads.withIndex()) {
            val res = DpiInspector.extractQuicInitialSni(payload)
            assertNull("Malformed payload #$idx must fail-open returning null without exception", res)
        }
    }

    // ==================== 7. DNS AAAA + CNAME PARSING ====================

    @Test
    fun dnsParserExtractsAaaaAndCnameRecords() {
        val dnsResp = buildDnsResponseWithCnameAndAaaa(
            qName = "ipv6.example.com",
            cnameTarget = "dualstack.cdn.example.net",
            ipv6Bytes = byteArrayOf(
                0x20, 0x01, 0x0d, 0xb8.toByte(),
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x01
            )
        )

        val parsed = DpiInspector.parseDnsPacket(dnsResp)
        assertNotNull(parsed)
        assertTrue(parsed!!.isResponse)
        assertEquals("ipv6.example.com", parsed.qName)
        assertEquals(28, parsed.qType)
        assertEquals("AAAA", parsed.qTypeName)
        assertTrue("Expected 2001:db8::1 in answerIps, got ${parsed.answerIps}", parsed.answerIps.contains("2001:db8::1"))
        assertTrue(
            "Expected dualstack.cdn.example.net in answerCnames, got ${parsed.answerCnames}",
            parsed.answerCnames.contains("dualstack.cdn.example.net")
        )
    }

    // ==================== 8. BEHAVIORAL IDS DETECTORS ====================

    @Test
    fun behavioralIdsDetectsHorizontalWormScanC2BeaconAndSlowDnsTunnel() {
        val fw = FirewallDlpEngine()
        val t0 = 1_700_000_000_000L

        // A. Horizontal Worm Scan Matrix (>= 8 distinct dstIps on same dstPort in 10s)
        // Negative check: hitting SAME dstIp 15 times must NOT trigger
        for (i in 0 until 15) {
            assertNull(fw.recordHorizontalScanProbe("192.168.1.40", "192.168.1.10", 445, t0 + i * 100L))
        }
        // Negative check: spreading probes >10s apart stays under 8 in sliding window
        for (host in 1..7) {
            assertNull(fw.recordHorizontalScanProbe("192.168.1.41", "192.168.1.$host", 445, t0 + host * 2_000L))
        }
        assertNull(
            "Old target from >10s ago must evict before 8th target arrives",
            fw.recordHorizontalScanProbe("192.168.1.41", "192.168.1.99", 445, t0 + 15_000L)
        )
        // Positive check: 8 distinct LAN hosts probed on port 445 within 10s -> HIGH
        var scanHit: FirewallDlpEngine.HorizontalScanEvent? = null
        for (host in 11..18) {
            val evt = fw.recordHorizontalScanProbe("192.168.1.40", "192.168.1.$host", 445, t0 + 2_000L + host * 50L)
            if (evt != null) {
                scanHit = evt
                break
            }
        }
        assertNotNull("8 distinct targets on same port within 10s must fire HorizontalScanEvent", scanHit)
        assertEquals(AlertSeverity.HIGH, scanHit!!.severity)
        assertEquals(445, scanHit.dstPort)
        assertTrue(scanHit.distinctTargetCount >= 8)

        // B. C2 Beaconing Detector (samples >= 10, meanIat in 5s..600s, CV < 0.22, cvSize < 0.25)
        // Negative check: random human intervals & varying sizes must NOT trigger
        val humanIntervals = listOf(1_000L, 45_000L, 3_000L, 120_000L, 5_000L, 90_000L, 2_000L, 200_000L, 12_000L, 7_000L, 80_000L, 4_000L)
        val humanSizes = listOf(120, 1450, 64, 980, 420, 1300, 88, 512, 1100, 74, 600, 1400)
        var humanTs = t0
        for (i in humanIntervals.indices) {
            humanTs += humanIntervals[i]
            assertNull(
                "Irregular human traffic must NOT trigger C2 beacon",
                fw.recordBeaconFlowSample("192.168.1.20", "198.51.100.80", 443, humanSizes[i], humanTs)
            )
        }
        // Positive check: periodic 30s beacon with ~128B payload
        var beaconHit: FirewallDlpEngine.C2BeaconEvent? = null
        var beaconTs = t0
        for (i in 0..12) {
            beaconTs += 30_000L + ((i % 3) - 1) * 500L // ~30s +/- 0.5s
            val evt = fw.recordBeaconFlowSample("192.168.1.99", "45.33.32.200", 8443, 128 + (i % 2) * 4, beaconTs)
            if (evt != null) {
                beaconHit = evt
                break
            }
        }
        assertNotNull("Periodic 30s beacon with stable payload size must trigger C2BeaconEvent", beaconHit)
        assertTrue(beaconHit!!.iatCv < 0.22)
        assertTrue(beaconHit.sizeCv < 0.25)

        // C. Multi-Query Apex DNS Tunneling Detector
        // Negative check: normal low-entropy A queries on benign.example
        val normalLabels = listOf(
            "www", "api", "cdn", "static", "img", "auth", "mail", "docs", "blog", "shop",
            "app", "dev", "stage", "help", "status", "news", "media", "video", "chat", "pay",
            "login", "portal", "assets", "fonts", "icons", "search", "map", "support"
        )
        for ((idx, lbl) in normalLabels.withIndex()) {
            assertNull(
                "Normal browsing subdomains must NOT trigger apex DNS tunnel",
                fw.recordDnsApexObservation("$lbl.benign-site.com", qType = 1, isNxDomain = false, nowMs = t0 + idx * 1_000L)
            )
        }

        // Positive check: >= 25 unique high-entropy subdomains with TXT/NXDOMAIN on same apex in 10m
        var tunnelHit: FirewallDlpEngine.DnsTunnelApexEvent? = null
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        for (i in 0 until 28) {
            val payloadLabel = buildString {
                var v = i * 977 + 1234567
                repeat(24) { step ->
                    v = (v * 1103515245 + 12345 + step * 31) and 0x7FFFFFFF
                    append(alphabet[v % alphabet.length])
                }
            }
            val evt = fw.recordDnsApexObservation(
                qName = "$payloadLabel.exfil-c2.example",
                qType = 16, // TXT
                isNxDomain = i % 2 == 0,
                nowMs = t0 + i * 5_000L
            )
            if (evt != null) {
                tunnelHit = evt
                break
            }
        }
        assertNotNull("28 high-entropy TXT/NXDOMAIN subdomains under same apex must fire DnsTunnelApexEvent", tunnelHit)
        assertEquals("exfil-c2.example", tunnelHit!!.apexDomain)
        assertTrue(tunnelHit.uniqueSubdomains >= 25)
        assertTrue(tunnelHit.meanSubdomainEntropy >= 3.6)

        // D. DomainTrafficAggregator per-profile isolation & lock-free recording
        val agg = DomainTrafficAggregator()
        agg.record("prof-a", "Tracker.Example.COM:443", bytesOut = 1000, bytesIn = 2000, blocked = true, packId = ShieldPackId.ADS_TRACKERS, nowMs = t0)
        agg.record("prof-a", "tracker.example.com", bytesOut = 500, bytesIn = 0, blocked = false, nowMs = t0 + 100)
        agg.record("prof-b", "other.example.com", bytesOut = 900, bytesIn = 100, blocked = false, nowMs = t0 + 200)

        val snapA = agg.snapshot("prof-a")
        val snapB = agg.snapshot("prof-b")
        assertEquals(1, snapA.size)
        assertEquals("tracker.example.com", snapA[0].domain)
        assertEquals(2L, snapA[0].queryCount)
        assertEquals(1500L, snapA[0].bytesOut)
        assertEquals(2000L, snapA[0].bytesIn)
        assertEquals(1L, snapA[0].blockedCount)
        assertEquals(ShieldPackId.ADS_TRACKERS.name, snapA[0].categoryPackId)
        assertEquals(1, snapB.size)
        assertEquals("other.example.com", snapB[0].domain)

        agg.clearProfile("prof-a")
        assertTrue(agg.snapshot("prof-a").isEmpty())
        assertEquals(1, agg.snapshot("prof-b").size)
    }

    // ==================== 9. THREAT CORRELATION VPN VIP + DEEP FORENSICS CGNAT ====================

    @Test
    fun threatCorrelationMapsVpnVirtualIpsAndUsesDeepForensicsCgnat() {
        val now = 1_700_000_000_000L
        val localDevice = NetworkDevice(
            ip = "192.168.1.50",
            mac = "AA:BB:CC:DD:EE:01",
            hostname = "pixel-phone",
            category = DeviceCategory.MOBILE,
            isLocalDevice = true,
            isTrusted = true,
            riskLevel = RiskLevel.HIGH,
            openPorts = listOf(PortFinding(5555, "TCP", "ADB", risk = RiskLevel.CRITICAL))
        )

        val vpnV4Packet = PacketRecord(
            id = 1L,
            timestampMs = now - 5_000L,
            protocol = PacketProtocol.TLS,
            direction = TrafficDirection.OUTBOUND,
            srcIp = "10.215.0.1",
            srcPort = 51000,
            dstIp = "45.33.32.156",
            dstPort = 443,
            sizeBytes = 512,
            hostOrSni = "exfil.example.com",
            action = PacketAction.ALLOWED
        )
        val vpnV6Packet = PacketRecord(
            id = 2L,
            timestampMs = now - 4_000L,
            protocol = PacketProtocol.TLS,
            direction = TrafficDirection.OUTBOUND,
            srcIp = "fd00:215::1",
            srcPort = 51001,
            dstIp = "2606:4700:4700::1111",
            dstPort = 443,
            sizeBytes = 512,
            hostOrSni = "ipv6-exfil.example.com",
            action = PacketAction.ALLOWED
        )

        val corrV4 = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "203.0.113.10", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = listOf(localDevice),
            alerts = emptyList(),
            packets = listOf(vpnV4Packet),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null,
            nowMs = now,
            deepForensics = DeepForensicsReport(cgnatDetected = true, doubleNatDetected = false, natPathSummary = "Hop2 100.64.12.1 (CGNAT)")
        )
        assertEquals("VPN virtual IPv4 10.215.0.1 must correlate to localNet.localIp", 1, corrV4.exposedOutboundCount)
        assertTrue(corrV4.findings.any { it.id == "corr-exposed-out-192.168.1.50" })
        assertTrue("deepForensics.cgnatDetected must fire corr-cgnat", corrV4.findings.any { it.id == "corr-cgnat" })

        val corrV6 = ThreatCorrelationEngine.correlate(
            localNet = LocalNetworkSnapshot(isConnected = true, localIp = "192.168.1.50", gatewayIp = "192.168.1.1"),
            wan = WanTelemetry(publicIp = "100.64.5.5", dnsIntegrityOk = true),
            wifiScan = WifiScanSnapshot(),
            devices = listOf(localDevice),
            alerts = emptyList(),
            packets = listOf(vpnV6Packet),
            dlpStats = emptyList(),
            pingTargets = emptyList(),
            activeSite = null,
            nowMs = now,
            deepForensics = DeepForensicsReport(cgnatDetected = false, doubleNatDetected = false)
        )
        assertEquals("VPN virtual IPv6 fd00:215::1 must correlate to localNet.localIp", 1, corrV6.exposedOutboundCount)
        assertFalse(
            "corr-cgnat must rely on deepForensics instead of wan.publicIp heuristic",
            corrV6.findings.any { it.id == "corr-cgnat" }
        )
    }

    // ==================== 10. FIX ROUND 1 REGRESSION TESTS ====================

    @Test
    fun firewallDlpRuleCacheUsesIdentityFastPathAndHandlesBackwardTimestamp() {
        val t0 = 1_700_000_000_000L
        val backing = (1..100).map { idx ->
            FirewallRule("r-$idx", RuleType.BLOCK_DOMAIN, "blocked-$idx.example.com", enabled = true)
        } + FirewallRule(
            id = "r-ttl",
            type = RuleType.BLOCK_DOMAIN,
            value = "ttl-target.example.com",
            enabled = true,
            expiresAtEpochMs = t0 + 1_000L
        )

        var elementAccesses = 0
        val spyList = object : AbstractList<FirewallRule>() {
            override val size: Int get() = backing.size
            override fun get(index: Int): FirewallRule {
                elementAccesses++
                return backing[index]
            }
        }

        val fw = FirewallDlpEngine()
        // 1. First evaluation compiles index and accesses elements
        assertTrue(fw.evaluateRules(spyList, "1.1.1.1", 443, "blocked-50.example.com", nowMs = t0).blocked)
        assertTrue("Expected initial compile to read elements", elementAccesses > 0)

        // 2. Repeated evaluations with same List instance MUST hit O(1) identity fast-path (0 element scans)
        elementAccesses = 0
        repeat(50) { i ->
            assertTrue(fw.evaluateRules(spyList, "1.1.1.1", 443, "blocked-${(i % 100) + 1}.example.com", nowMs = t0 + 10L).blocked)
            assertFalse(fw.evaluateRules(spyList, "1.1.1.1", 443, "clean-$i.example.com", nowMs = t0 + 10L).blocked)
        }
        assertEquals("Repeated calls with identical List reference must not scan elements", 0, elementAccesses)

        // 3. Backward nowMs after a TTL rule already expired MUST recompile instead of reusing stale index
        val ttlOnly = listOf(
            FirewallRule(
                id = "r-ttl-back",
                type = RuleType.BLOCK_DOMAIN,
                value = "ttl-back.example.com",
                enabled = true,
                expiresAtEpochMs = t0 + 1_000L
            )
        )
        val fwBack = FirewallDlpEngine()
        assertFalse(
            "At t0+2000 TTL rule is expired so must allow",
            fwBack.evaluateRules(ttlOnly, "1.1.1.1", 443, "ttl-back.example.com", nowMs = t0 + 2_000L).blocked
        )
        assertTrue(
            "Stepping nowMs backward to t0+500 must recompile and enforce active TTL rule",
            fwBack.evaluateRules(ttlOnly, "1.1.1.1", 443, "ttl-back.example.com", nowMs = t0 + 500L).blocked
        )
        assertFalse(
            "Stepping forward again past expiry t0+1500 must expire TTL rule",
            fwBack.evaluateRules(ttlOnly, "1.1.1.1", 443, "ttl-back.example.com", nowMs = t0 + 1_500L).blocked
        )

        // 4. In-place MutableList size growth invalidates cache cleanly
        val mutList = mutableListOf(FirewallRule("r-m1", RuleType.BLOCK_DOMAIN, "m1.example.com"))
        assertTrue(fwBack.evaluateRules(mutList, "1.1.1.1", 443, "m1.example.com", nowMs = t0).blocked)
        assertFalse(fwBack.evaluateRules(mutList, "1.1.1.1", 443, "m2.example.com", nowMs = t0).blocked)
        mutList.add(FirewallRule("r-m2", RuleType.BLOCK_DOMAIN, "m2.example.com"))
        assertTrue(fwBack.evaluateRules(mutList, "1.1.1.1", 443, "m2.example.com", nowMs = t0).blocked)
    }

    @Test
    fun horizontalScanAndDnsApexMapsStrictlyEnforce512KeyBoundDuringActiveBursts() {
        val fw = FirewallDlpEngine()
        val t0 = 1_700_000_000_000L

        // 1. Active burst of 700 distinct (srcIp, dstPort) keys within < 1s (none expired!)
        for (port in 1..700) {
            fw.recordHorizontalScanProbe("192.168.1.55", "192.168.1.10", port, nowMs = t0 + port.toLong())
            assertTrue(
                "horizontalScansBySrcPort must strictly stay <= 512 during active burst (step $port, size=${fw.horizontalScanMapSize()})",
                fw.horizontalScanMapSize() <= 512
            )
        }
        // Most recent key (port 700) must still be tracked and fire at 8 distinct targets
        var recentHit: FirewallDlpEngine.HorizontalScanEvent? = null
        for (host in 20..27) {
            val evt = fw.recordHorizontalScanProbe("192.168.1.55", "192.168.1.$host", 700, nowMs = t0 + 800L + host)
            if (evt != null) {
                recentHit = evt
                break
            }
        }
        assertNotNull("Most recent port 700 key must remain tracked after active eviction", recentHit)

        // 2. Active burst of 700 distinct apex domains within < 1s (none expired!)
        for (i in 0 until 700) {
            fw.recordDnsApexObservation("www.apex-$i.example", qType = 1, isNxDomain = false, nowMs = t0 + i.toLong())
            assertTrue(
                "dnsApexWindows must strictly stay <= 512 during active burst (step $i, size=${fw.dnsApexWindowMapSize()})",
                fw.dnsApexWindowMapSize() <= 512
            )
        }
        // Most recent apex (apex-699.example) must still be tracked and fire on slow DNS tunnel burst
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        var recentDnsHit: FirewallDlpEngine.DnsTunnelApexEvent? = null
        for (i in 0 until 26) {
            val sub = buildString {
                var v = i * 977 + 654321
                repeat(24) { step ->
                    v = (v * 1103515245 + 12345 + step * 31) and 0x7FFFFFFF
                    append(alphabet[v % alphabet.length])
                }
            }
            val evt = fw.recordDnsApexObservation("$sub.apex-699.example", qType = 16, isNxDomain = true, nowMs = t0 + 800L + i * 10L)
            if (evt != null) {
                recentDnsHit = evt
                break
            }
        }
        assertNotNull("Most recent apex domain must remain tracked after active eviction", recentDnsHit)
        assertEquals("apex-699.example", recentDnsHit!!.apexDomain)
    }

    // ==================== TEST PACKET BUILDERS (REAL CRYPTO / WIRE BYTES) ====================

    private fun buildTlsHandshakeClientHello(
        sni: String,
        alpn: String,
        ciphers: List<Int>,
        sigAlgs: List<Int>
    ): ByteArray {
        val extOut = ByteArrayOutputStream()

        // 0x0000 server_name
        val hostBytes = sni.toByteArray(Charsets.US_ASCII)
        val sniEntryLen = 3 + hostBytes.size
        val sniExtLen = 2 + sniEntryLen
        extOut.write(0x00); extOut.write(0x00)
        extOut.write((sniExtLen ushr 8) and 0xFF); extOut.write(sniExtLen and 0xFF)
        extOut.write((sniEntryLen ushr 8) and 0xFF); extOut.write(sniEntryLen and 0xFF)
        extOut.write(0x00)
        extOut.write((hostBytes.size ushr 8) and 0xFF); extOut.write(hostBytes.size and 0xFF)
        extOut.write(hostBytes)

        // 0x0010 ALPN
        val alpnBytes = alpn.toByteArray(Charsets.US_ASCII)
        val alpnListLen = 1 + alpnBytes.size
        val alpnExtLen = 2 + alpnListLen
        extOut.write(0x00); extOut.write(0x10)
        extOut.write((alpnExtLen ushr 8) and 0xFF); extOut.write(alpnExtLen and 0xFF)
        extOut.write((alpnListLen ushr 8) and 0xFF); extOut.write(alpnListLen and 0xFF)
        extOut.write(alpnBytes.size and 0xFF)
        extOut.write(alpnBytes)

        // 0x002B supported_versions (TLS 1.3 = 0x0304)
        extOut.write(0x00); extOut.write(0x2B)
        extOut.write(0x00); extOut.write(0x03)
        extOut.write(0x02)
        extOut.write(0x03); extOut.write(0x04)

        // 0x000D signature_algorithms
        val sigListLen = sigAlgs.size * 2
        val sigExtLen = 2 + sigListLen
        extOut.write(0x00); extOut.write(0x0D)
        extOut.write((sigExtLen ushr 8) and 0xFF); extOut.write(sigExtLen and 0xFF)
        extOut.write((sigListLen ushr 8) and 0xFF); extOut.write(sigListLen and 0xFF)
        for (s in sigAlgs) {
            extOut.write((s ushr 8) and 0xFF); extOut.write(s and 0xFF)
        }

        val extensions = extOut.toByteArray()
        val body = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // legacy TLS 1.2
            write(ByteArray(32) { 0x44 }) // Random
            write(0x00) // Session ID len
            val cipherLen = ciphers.size * 2
            write((cipherLen ushr 8) and 0xFF); write(cipherLen and 0xFF)
            for (c in ciphers) {
                write((c ushr 8) and 0xFF); write(c and 0xFF)
            }
            write(0x01); write(0x00) // null compression
            write((extensions.size ushr 8) and 0xFF); write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((body.size ushr 16) and 0xFF)
            write((body.size ushr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()
    }

    private fun buildEncryptedQuicInitialPacket(
        version: Long,
        dcid: ByteArray,
        scid: ByteArray,
        packetNumber: Long,
        cryptoPayload: ByteArray
    ): ByteArray {
        val isV2 = version == 0x6b3343cfL
        val salt = if (isV2) {
            hexToBytes("0dede3def700a6db819381be6e269dcbf9bd2ed9")
        } else {
            hexToBytes("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
        }
        val initialSecret = hkdfExtract(salt, dcid)
        val clientInitialSecret = hkdfExpandLabel(initialSecret, "client in", ByteArray(0), 32)
        val key = hkdfExpandLabel(clientInitialSecret, if (isV2) "quicv2 key" else "quic key", ByteArray(0), 16)
        val iv = hkdfExpandLabel(clientInitialSecret, if (isV2) "quicv2 iv" else "quic iv", ByteArray(0), 12)
        val hpKey = hkdfExpandLabel(clientInitialSecret, if (isV2) "quicv2 hp" else "quic hp", ByteArray(0), 16)

        // Build CRYPTO frame (type 0x06, offset=0, length=varint, bytes) + PADDING to ensure >= 20B ciphertext+pn
        val frameOut = ByteArrayOutputStream()
        frameOut.write(0x06)
        writeQuicVarInt2(frameOut, 0)
        writeQuicVarInt2(frameOut, cryptoPayload.size)
        frameOut.write(cryptoPayload)
        while (frameOut.size() < 32) {
            frameOut.write(0x00) // PADDING
        }
        val plaintext = frameOut.toByteArray()

        // 2-byte PN (pnLen = 2 -> low 2 bits = 0x01)
        val pnLen = 2
        val typeBits = if (isV2) 0x10 else 0x00
        val unprotectedFirst = 0xC0 or typeBits or (pnLen - 1)
        val pnBytes = byteArrayOf(((packetNumber ushr 8) and 0xFF).toByte(), (packetNumber and 0xFF).toByte())

        val payloadAndPnLen = pnLen + plaintext.size + 16
        val headerOut = ByteArrayOutputStream().apply {
            write(unprotectedFirst)
            write(((version ushr 24) and 0xFF).toInt())
            write(((version ushr 16) and 0xFF).toInt())
            write(((version ushr 8) and 0xFF).toInt())
            write((version and 0xFF).toInt())
            write(dcid.size)
            write(dcid)
            write(scid.size)
            write(scid)
            write(0x00) // token len = 0
            writeQuicVarInt2(this, payloadAndPnLen)
        }
        val pnOffset = headerOut.size()
        headerOut.write(pnBytes)
        val aad = headerOut.toByteArray()

        val nonce = iv.copyOf()
        for (i in 0 until 8) {
            val b = ((packetNumber ushr (56 - i * 8)) and 0xFF).toInt()
            nonce[4 + i] = (nonce[4 + i].toInt() xor b).toByte()
        }
        val gcm = Cipher.getInstance("AES/GCM/NoPadding")
        gcm.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        gcm.updateAAD(aad)
        val ciphertext = gcm.doFinal(plaintext)

        val packet = aad + ciphertext
        val sampleOffset = pnOffset + 4
        val sample = packet.copyOfRange(sampleOffset, sampleOffset + 16)
        val ecb = Cipher.getInstance("AES/ECB/NoPadding")
        ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(hpKey, "AES"))
        val mask = ecb.doFinal(sample)

        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x0F)).toByte()
        for (i in 0 until pnLen) {
            packet[pnOffset + i] = (packet[pnOffset + i].toInt() xor (mask[1 + i].toInt() and 0xFF)).toByte()
        }
        return packet
    }

    private fun writeQuicVarInt2(out: ByteArrayOutputStream, value: Int) {
        if (value < 64) {
            out.write(value)
        } else {
            out.write(0x40 or ((value ushr 8) and 0x3F))
            out.write(value and 0xFF)
        }
    }

    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        return mac.doFinal(ikm)
    }

    private fun hkdfExpandLabel(secret: ByteArray, label: String, context: ByteArray, len: Int): ByteArray {
        val fullLabel = ("tls13 $label").toByteArray(Charsets.US_ASCII)
        val info = ByteArrayOutputStream().apply {
            write((len ushr 8) and 0xFF)
            write(len and 0xFF)
            write(fullLabel.size)
            write(fullLabel)
            write(context.size)
            write(context)
        }.toByteArray()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < len) {
            mac.reset()
            mac.update(prev)
            mac.update(info)
            mac.update(counter.toByte())
            prev = mac.doFinal()
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOf(len)
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun buildDnsResponseWithCnameAndAaaa(
        qName: String,
        cnameTarget: String,
        ipv6Bytes: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream()
        // Header: txId=0x1234, QR=1|RD=1|RA=1 (0x8180), QD=1, AN=2, NS=0, AR=0
        out.write(0x12); out.write(0x34)
        out.write(0x81); out.write(0x80)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x02)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)

        fun writeDnsName(name: String) {
            for (lbl in name.split('.')) {
                val b = lbl.toByteArray(Charsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
            out.write(0x00)
        }

        // Question: qName, QTYPE=AAAA (28), QCLASS=IN (1)
        writeDnsName(qName)
        out.write(0x00); out.write(28)
        out.write(0x00); out.write(0x01)

        // Answer 1: pointer to qName (0xC00C), TYPE=CNAME (5), CLASS=IN, TTL=300
        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(5)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00); out.write(0x01); out.write(0x2C)
        val cnameWire = ByteArrayOutputStream().apply {
            for (lbl in cnameTarget.split('.')) {
                val b = lbl.toByteArray(Charsets.US_ASCII)
                write(b.size)
                write(b)
            }
            write(0x00)
        }.toByteArray()
        out.write((cnameWire.size ushr 8) and 0xFF); out.write(cnameWire.size and 0xFF)
        val cnameRdataOffset = out.size()
        out.write(cnameWire)

        // Answer 2: pointer to cnameTarget (0xC000 | cnameRdataOffset), TYPE=AAAA (28), CLASS=IN, TTL=300
        out.write(0xC0 or ((cnameRdataOffset ushr 8) and 0x3F))
        out.write(cnameRdataOffset and 0xFF)
        out.write(0x00); out.write(28)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00); out.write(0x01); out.write(0x2C)
        out.write(0x00); out.write(16)
        out.write(ipv6Bytes)

        return out.toByteArray()
    }

    @Test
    fun tlsClientHelloSplitUnderFiveBytesHoldsForFullSniInsteadOfBypassingDpi() {
        assertFalse(DpiInspector.isTcpInitialPayloadComplete(byteArrayOf(0x16)))
        assertFalse(DpiInspector.isTcpInitialPayloadComplete(byteArrayOf(0x16, 0x03)))
        assertFalse(DpiInspector.isTcpInitialPayloadComplete(byteArrayOf(0x16, 0x03, 0x01)))
        assertFalse(DpiInspector.isTcpInitialPayloadComplete(byteArrayOf(0x16, 0x03, 0x01, 0x00)))

        val hs = buildTlsHandshakeClientHello(
            sni = "blocked-split.example",
            alpn = "h2",
            ciphers = listOf(0x1301, 0x1302),
            sigAlgs = listOf(0x0403)
        )
        val record = byteArrayOf(
            0x16, 0x03, 0x01,
            ((hs.size ushr 8) and 0xFF).toByte(),
            (hs.size and 0xFF).toByte()
        ) + hs

        val sm = TcpSessionStateMachine(
            isIpv6 = false,
            srcIpBytes = byteArrayOf(10, 215.toByte(), 0, 1),
            srcPort = 54321,
            dstIpBytes = byteArrayOf(93, 184.toByte(), 216.toByte(), 34),
            dstPort = 443,
            initialClientSeq = 1000L,
            initialServerSeq = 5000L,
            createdAtMs = 10_000L
        )
        sm.onUpstreamConnected(10_005L)
        sm.onClientAck(5001L, 65535, 10_010L)

        // Segment 1: only 2 bytes (0x16, 0x03) -> MUST be held, NOT inspected or flushed
        val seg1 = record.copyOfRange(0, 2)
        val res1 = sm.onClientSegment(
            seqNum = 1000L,
            ackNum = 5001L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = seg1,
            nowMs = 10_015L
        )
        assertFalse("2-byte TLS header fragment must keep waiting for SNI", sm.dpiInspected)
        assertNull("2-byte TLS header fragment must NOT release completedInitialDpiPayload yet", res1.completedInitialDpiPayload)
        assertEquals(0, sm.outboundQueueSize())

        // Segment 2: rest of TLS ClientHello -> triggers full inspection with extracted SNI
        val seg2 = record.copyOfRange(2, record.size)
        val res2 = sm.onClientSegment(
            seqNum = 1002L,
            ackNum = 5001L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = seg2,
            nowMs = 10_025L
        )
        assertTrue(sm.dpiInspected)
        assertNotNull(res2.completedInitialDpiPayload)
        val verdict = DpiInspector.inspect(
            ipProto = PacketCodec.PROTO_TCP,
            srcIp = "10.215.0.1",
            srcPort = 54321,
            dstIp = "93.184.216.34",
            dstPort = 443,
            payload = res2.completedInitialDpiPayload!!
        )
        assertEquals("blocked-split.example", verdict.hostOrSni)
    }

    @Test
    fun scrubbedShieldPacksNeverBlockSmartDeviceControlPlanesCryptoOrSharedCdnInfra() {
        val manager = createRealAssetShieldPackManager()
        var totalBytes = 0L
        for (packId in ShieldPackId.entries) {
            val f = resolveShieldPackFile(packId.assetFileName)
            assertTrue("Missing pack ${f.path}", f.exists())
            totalBytes += f.length()
            assertTrue("Pack $packId must remain non-empty after scrubbing", manager.loadPackDomains(packId).isNotEmpty())
        }
        assertTrue("All 5 scrubbed packs must stay < 120 KB total (was $totalBytes B)", totalBytes < 120L * 1024L)

        val fullIndex = manager.rebuildIndex(emptyList(), ShieldPackId.entries.toSet())
        val protectedFunctionalDomains = listOf(
            // Crypto exchanges, wallets & Microsoft infra scrubbed from malware_c2
            "binance.com",
            "api.binance.com",
            "binance.cloud",
            "binancechain.io",
            "bitfinex.com",
            "bitkub.com",
            "blockchain.com",
            "bitstamp.net",
            "bithumb.com",
            "bitpay.com",
            "bittrex.com",
            "atomicwallet.io",
            "1inch.io",
            "antpool.com",
            "bitcoin.com",
            "coinbase.com",
            "crypto.com",
            "0.r.msn.com",
            // Smart TV, IP Camera, MQTT, OTA, NTP & UniFi control-plane domains scrubbed from iot_telemetry
            "alarm.cloud.xmeye.net",
            "p2p.cloud.xmeye.net",
            "alarm.ezvizlife.com",
            "cloudservices.roku.com",
            "eu-auth2.samsungosp.com",
            "gld.push.samsungosp.com",
            "time.samsungcloudsolution.com",
            "samsungcloudsolution.com",
            "samsungcloudsolution.net",
            "samsungotn.net",
            "ocfconnect-shard-eu02-euwest1.samsungiotcloud.com",
            "uimetadata.samsungiotcloud.com",
            "lgtvonline.lge.com",
            "smartshare.lgtvsdp.com",
            "rdx2.lgtvsdp.com",
            "us.lgtvsdp.com",
            "us.rdx2.lgtvsdp.com",
            "us.ibs.lgappstv.com",
            "ping.ubnt.com",
            "az43064.vo.msecnd.net",
            "m1.tuyaus.com",
            // Developer error-reporting, push & shared CDN roots scrubbed from ads_trackers
            "sentry-cdn.com",
            "browser.sentry-cdn.com",
            "onesignal.com",
            "cdn.onesignal.com",
            "b-cdn.net",
            "my-app.b-cdn.net",
            "azureedge.net",
            "static.azureedge.net",
            "cdn77.org",
            "assets.cdn77.org"
        )
        for (host in protectedFunctionalDomains) {
            val res = fullIndex.evaluate("1.1.1.1", 443, host)
            assertEquals(
                "Protected functional domain '$host' MUST NOT match ${res.matchedPackId}",
                FirewallVerdict.ALLOW_DEFAULT,
                res.verdict
            )
        }

        // True threats, trackers & IoT ad-telemetry must still be blocked
        assertEquals(FirewallVerdict.BLOCK_SHIELD_PACK, fullIndex.evaluate("1.1.1.1", 443, "coinhive.com").verdict)
        assertEquals(FirewallVerdict.BLOCK_SHIELD_PACK, fullIndex.evaluate("1.1.1.1", 443, "doubleclick.net").verdict)
        assertEquals(FirewallVerdict.BLOCK_SHIELD_PACK, fullIndex.evaluate("1.1.1.1", 443, "samsungads.com").verdict)
        assertEquals(FirewallVerdict.BLOCK_SHIELD_PACK, fullIndex.evaluate("1.1.1.1", 443, "analytics.hikvision.com").verdict)
    }
}
