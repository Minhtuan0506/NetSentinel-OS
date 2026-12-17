package com.lanwan.sentinel.engine.dpi

import com.lanwan.sentinel.data.CredentialVault
import com.lanwan.sentinel.data.FastPrefsSnapshot
import com.lanwan.sentinel.data.InMemorySentinelStateStore
import com.lanwan.sentinel.data.SentinelFastPrefs
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.data.VaultKeyProvider
import com.lanwan.sentinel.model.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wave 2 Apex v4.0.0 Verification Suite:
 * Covers rulesPolicyVersion, domainStats preservation, event-driven Selector, TTL/ambiguous CDN IP handling,
 * virtual DNS ALLOW_IP bypass fix, CNAME cloaking (UDP/53 & TCP/53), single-count NXDOMAIN ratio,
 * TYPE 65 HTTPS/TC/TCP DNS parsing, PQ QUIC multi-packet reassembly, ECH, multi-record TLS, JA4 without SNI,
 * TCP OOO zero-window preservation, monotonic RCV.WND, single-sample RTT, retransmit ACK/window refresh,
 * RFC 6528 ISN, protect() RST, lowRamDevice scaling, TLS upload fast-path, ShieldPack allowlist, DLP, IPv6 CIDR,
 * async PcapWriter, and Android 10-16 VPN networking helpers.
 */
class VpnDpiApexV4Test {

    private class LocalFakeVaultKeyProvider : VaultKeyProvider {
        private val keys = ConcurrentHashMap<String, SecretKey>()
        override fun getKey(alias: String): SecretKey? = keys[alias]
        override fun getOrCreateKey(alias: String, forceRecreate: Boolean): SecretKey {
            if (forceRecreate) {
                return SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "AES").also {
                    keys[alias] = it
                }
            }
            return keys.computeIfAbsent(alias) {
                SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "AES")
            }
        }
        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
    }

    private class LocalInMemoryFastPrefs(
        private var current: FastPrefsSnapshot = FastPrefsSnapshot(),
        private var saved: Boolean = false
    ) : SentinelFastPrefs {
        override fun hasSavedValues(): Boolean = saved
        override fun read(): FastPrefsSnapshot = current
        override fun write(snapshot: FastPrefsSnapshot) {
            current = snapshot
            saved = true
        }
    }

    // ==================== 1. REPOSITORY POLICY VERSION & DOMAIN STATS PERSISTENCE ====================

    @Test
    fun rulesPolicyVersionBumpsOnStructuralEditsOnlyAndDomainStatsSurviveEmptyFlushes() {
        val stateDir = Files.createTempDirectory("ns_v4_repo_").toFile()
        val vaultDir = Files.createTempDirectory("ns_v4_vault_").toFile()
        try {
            val store = InMemorySentinelStateStore()
            val repo = SentinelRepository(
                stateDir = stateDir,
                vault = CredentialVault(vaultDirProvider = { vaultDir }, keyProvider = LocalFakeVaultKeyProvider()),
                stateStore = store,
                fastPrefs = LocalInMemoryFastPrefs()
            )
            repo.awaitHydratedSync()
            val profA = repo.createNewProfile("Net A", bindCurrentNetwork = false)
            val v0 = repo.currentRulesPolicyVersion()

            assertTrue(repo.addFirewallRule(RuleType.BLOCK_DOMAIN, "bad.example.com", "Block bad"))
            val v1 = repo.currentRulesPolicyVersion()
            assertTrue("addFirewallRule must increment rulesPolicyVersion", v1 > v0)

            val addedRule = repo.rules.value.first { it.value == "bad.example.com" }
            repo.incrementRuleHitFast(addedRule.id)
            repo.incrementRuleHitFast(addedRule.id)
            repo.flushRuleHitsNow()
            assertEquals(
                "flushRuleHitsNow() MUST NEVER bump rulesPolicyVersion",
                v1,
                repo.currentRulesPolicyVersion()
            )
            assertEquals(2L, repo.rules.value.first { it.id == addedRule.id }.hitCount)

            repo.toggleFirewallRule(addedRule.id)
            val v2 = repo.currentRulesPolicyVersion()
            assertTrue("toggleFirewallRule must bump rulesPolicyVersion", v2 > v1)

            repo.reconcileVpsRules(listOf(FirewallRule("vps-1", RuleType.BLOCK_DOMAIN, "vps-bad.example", origin = "VPS")))
            val v3 = repo.currentRulesPolicyVersion()
            assertTrue("reconcileVpsRules must bump rulesPolicyVersion", v3 > v2)

            repo.setShieldPackEnabled(ShieldPackId.MALWARE_C2, true)
            val v4 = repo.currentRulesPolicyVersion()
            assertTrue("setShieldPackEnabled must bump rulesPolicyVersion", v4 > v3)

            repo.deleteFirewallRule(addedRule.id)
            val v5 = repo.currentRulesPolicyVersion()
            assertTrue("deleteFirewallRule must bump rulesPolicyVersion", v5 > v4)

            // Domain stats preservation across empty flush and profile switch
            val statA = listOf(DomainTrafficStat("alpha.example.com", queryCount = 7L, bytesOut = 700L, bytesIn = 1400L))
            repo.updateDomainStats(statA)
            assertEquals(1, repo.domainStats.value.size)

            // Empty flush from fresh/unseeded aggregator MUST NOT wipe persisted domainStats!
            repo.updateDomainStats(emptyList())
            assertEquals("Empty flush must not wipe non-empty domainStats", 1, repo.domainStats.value.size)
            assertEquals("alpha.example.com", repo.domainStats.value[0].domain)

            val profB = repo.createNewProfile("Net B", bindCurrentNetwork = false)
            val v6 = repo.currentRulesPolicyVersion()
            assertTrue("createNewProfile / applyProfile must bump rulesPolicyVersion", v6 > v5)
            assertTrue(repo.domainStats.value.isEmpty())

            // Switch back to Net A: persisted stats restored and protected from empty flush
            repo.switchToProfile(profA.id)
            assertEquals(1, repo.domainStats.value.size)
            repo.updateDomainStats(emptyList())
            assertEquals(1, repo.domainStats.value.size)

            // Explicit resetCurrentNetworkData clears domainStats and bumps policy version
            val vBeforeReset = repo.currentRulesPolicyVersion()
            repo.resetCurrentNetworkData()
            assertTrue(repo.currentRulesPolicyVersion() > vBeforeReset)
            assertTrue(repo.domainStats.value.isEmpty())

            // DomainTrafficAggregator.seedProfile initializes from persisted stats without clobbering
            val agg = DomainTrafficAggregator()
            agg.seedProfile(profB.id, statA)
            agg.record(profB.id, "alpha.example.com", bytesOut = 300L)
            val seededSnap = agg.snapshot(profB.id)
            assertEquals(8L, seededSnap.first().queryCount)
            assertEquals(1000L, seededSnap.first().bytesOut)
        } finally {
            stateDir.deleteRecursively()
            vaultDir.deleteRecursively()
        }
    }

    // ==================== 2. SHARED CDN IP, VIRTUAL DNS ALLOW_IP, NXDOMAIN SINGLE-COUNT & CNAME CLOAKING ====================

    @Test(timeout = 15_000)
    fun sharedCdnIpAmbiguityDoesNotCollateralBlockAndVirtualDnsAllowIpDoesNotBypassDomainRules() {
        val cdnIp = "127.0.0.1"
        val initialRules = listOf(
            // Whitelist upstream DNS resolver 127.0.0.1! Must NOT bypass BLOCK_DOMAIN on virtual DNS 10.215.0.53:53
            FirewallRule("allow-dns-resolver", RuleType.ALLOW_IP, "127.0.0.1", enabled = true),
            FirewallRule("blk-evil-cdn", RuleType.BLOCK_DOMAIN, "evil-cdn.example", enabled = true),
            FirewallRule("blk-cloaked-target", RuleType.BLOCK_DOMAIN, "cloak-tracker.bad", enabled = true)
        )
        val compiledRef = AtomicReference(CompiledFirewallIndex.compile(initialRules, emptyMap()))
        val recorded = CopyOnWriteArrayList<PacketRecord>()
        val tunInbound = CopyOnWriteArrayList<ByteArray>()

        // Mock upstream UDP DNS responder + real TCP TLS server on 127.0.0.1
        val dnsServer = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val tcpServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)

        val dnsThread = Thread {
            val buf = ByteArray(1024)
            while (running.get()) {
                val dp = DatagramPacket(buf, buf.size)
                try {
                    dnsServer.receive(dp)
                    val q = dp.data.copyOf(dp.length)
                    val parsed = DpiInspector.parseDnsPacket(q) ?: continue
                    val resp = when (parsed.qName) {
                        "good-cdn.example", "evil-cdn.example", "second-apex.example", "bad-later.example" -> buildDnsAResponse(
                            parsed.qName, parsed.transactionId, byteArrayOf(127, 0, 0, 1), ttlSec = 120
                        )
                        "innocent-app.example" -> buildDnsCnameAndAResponse(
                            parsed.qName, parsed.transactionId, "cloak-tracker.bad", byteArrayOf(93, 184.toByte(), 216.toByte(), 34)
                        )
                        else -> buildDnsAResponse(parsed.qName, parsed.transactionId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34), ttlSec = 60)
                    }
                    dnsServer.send(DatagramPacket(resp, resp.size, dp.address, dp.port))
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val tcpAcceptedData = CountDownLatch(1)
        val tcpThread = Thread {
            while (running.get()) {
                try {
                    val sock = tcpServer.accept()
                    val readBuf = ByteArray(2048)
                    val n = sock.getInputStream().read(readBuf)
                    if (n > 0) tcpAcceptedData.countDown()
                    sock.close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val synAcks = ConcurrentHashMap<Int, Long>()
        val rstCount = AtomicInteger(0)

        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                tunInbound += pkt
                val ip = PacketCodec.parseIpv4(pkt) ?: return@VpnNioEngine
                if (ip.protocol == PacketCodec.PROTO_TCP) {
                    val tcp = PacketCodec.parseTcp(pkt, ip) ?: return@VpnNioEngine
                    if (tcp.isSyn && tcp.isAck) synAcks[tcp.dstPort] = tcp.seqNum
                    if (tcp.isRst) rstCount.incrementAndGet()
                }
            },
            compiledIndexProvider = { compiledRef.get() },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-cdn" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            upstreamDnsPortProvider = { dnsServer.localPort },
            onPacketRecorded = { pkt, _ -> recorded += pkt }
        )

        try {
            engine.start()
            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val virtualDns = byteArrayOf(10, 215.toByte(), 0, 53)
            val cdnIpBytes = byteArrayOf(127, 0, 0, 1)

            // 1. Virtual DNS query for BLOCKED domain evil-cdn.example must BE BLOCKED despite ALLOW_IP on 127.0.0.1!
            val blockedDnsQ = buildDnsQuery("evil-cdn.example", txId = 0x1001)
            engine.enqueueTunPacket(PacketCodec.buildIpv4UdpPacket(clientIp, 51001, virtualDns, 53, blockedDnsQ))

            val deadline1 = System.currentTimeMillis() + 2_000L
            while (tunInbound.none { isNxDomainUdpReply(it, 0x1001) } && System.currentTimeMillis() < deadline1) {
                Thread.sleep(15L)
            }
            assertTrue("Virtual DNS ALLOW_IP 127.0.0.1 must NOT bypass BLOCK_DOMAIN evil-cdn.example",
                tunInbound.any { isNxDomainUdpReply(it, 0x1001) })

            // 2. CNAME cloaking: query innocent-app.example -> upstream returns CNAME cloak-tracker.bad -> synthesized NXDOMAIN!
            val cnameQ = buildDnsQuery("innocent-app.example", txId = 0x1002)
            engine.enqueueTunPacket(PacketCodec.buildIpv4UdpPacket(clientIp, 51002, virtualDns, 53, cnameQ))
            val deadlineCname = System.currentTimeMillis() + 2_000L
            while (tunInbound.none { isNxDomainUdpReply(it, 0x1002) } && System.currentTimeMillis() < deadlineCname) {
                Thread.sleep(15L)
            }
            assertTrue("Blocked CNAME hop must synthesize NXDOMAIN back to TUN",
                tunInbound.any { isNxDomainUdpReply(it, 0x1002) })

            // 3. Shared CDN IP ambiguity: bad-later.example (cached first!) + second-apex.example both resolve to 127.0.0.1
            val qFirst = buildDnsQuery("bad-later.example", txId = 0x1003)
            engine.enqueueTunPacket(PacketCodec.buildIpv4UdpPacket(clientIp, 51003, virtualDns, 53, qFirst))
            val deadlineFirst = System.currentTimeMillis() + 2_000L
            while (engine.cachedDomainEntryCount() == 0 && System.currentTimeMillis() < deadlineFirst) {
                Thread.sleep(15L)
            }
            val qSecond = buildDnsQuery("second-apex.example", txId = 0x1004)
            engine.enqueueTunPacket(PacketCodec.buildIpv4UdpPacket(clientIp, 51004, virtualDns, 53, qSecond))

            val deadlineAmb = System.currentTimeMillis() + 2_000L
            while (!engine.isCachedDomainAmbiguous(cdnIp) && System.currentTimeMillis() < deadlineAmb) {
                Thread.sleep(15L)
            }
            assertTrue("Second distinct apex resolving to 127.0.0.1 must mark ipToDomainCache ambiguous=true",
                engine.isCachedDomainAmbiguous(cdnIp))

            // Drop ALLOW_IP 127.0.0.1 before direct TCP CDN tests (since 127.0.0.1 is our mock CDN server)
            // and block cached primary domain bad-later.example; ambiguous=true MUST prevent SYN RST!
            compiledRef.set(
                CompiledFirewallIndex.compile(
                    initialRules.filterNot { it.id == "allow-dns-resolver" } +
                        FirewallRule("blk-later", RuleType.BLOCK_DOMAIN, "bad-later.example", enabled = true),
                    emptyMap()
                )
            )
            // connect TCP to 127.0.0.1:tcpServer.localPort and send TLS ClientHello with SNI=good-cdn.example -> ALLOWED!
            val syn = PacketCodec.buildIpv4TcpPacket(clientIp, 55000, cdnIpBytes, tcpServer.localPort, 1000L, 0L, PacketCodec.TCP_SYN)
            engine.enqueueTunPacket(syn)
            val deadlineSyn = System.currentTimeMillis() + 3_000L
            while (!synAcks.containsKey(55000) && System.currentTimeMillis() < deadlineSyn) {
                Thread.sleep(15L)
            }
            assertTrue("Shared ambiguous CDN IP must NOT be RSTed at TCP SYN", synAcks.containsKey(55000))

            val serverIsn = synAcks[55000]!!
            val goodTls = buildTlsRecord(buildTlsClientHello("good-cdn.example", "h2"))
            val tlsPkt = PacketCodec.buildIpv4TcpPacket(
                clientIp, 55000, cdnIpBytes, tcpServer.localPort, 1001L, serverIsn + 1L,
                PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, payload = goodTls
            )
            engine.enqueueTunPacket(tlsPkt)
            assertTrue("Good SNI on shared CDN IP must succeed through TLS L7", tcpAcceptedData.await(3, TimeUnit.SECONDS))

            // Bad SNI bad-later.example on the same shared CDN IP MUST still be blocked at TLS L7 with RST
            engine.enqueueTunPacket(
                PacketCodec.buildIpv4TcpPacket(clientIp, 55001, cdnIpBytes, tcpServer.localPort, 2000L, 0L, PacketCodec.TCP_SYN)
            )
            val deadlineSyn2 = System.currentTimeMillis() + 3_000L
            while (!synAcks.containsKey(55001) && System.currentTimeMillis() < deadlineSyn2) {
                Thread.sleep(15L)
            }
            assertTrue(synAcks.containsKey(55001))
            val rstBefore = rstCount.get()
            val badTls = buildTlsRecord(buildTlsClientHello("bad-later.example", "h2"))
            engine.enqueueTunPacket(
                PacketCodec.buildIpv4TcpPacket(
                    clientIp, 55001, cdnIpBytes, tcpServer.localPort, 2001L, synAcks[55001]!! + 1L,
                    PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, payload = badTls
                )
            )
            val deadlineRst = System.currentTimeMillis() + 2_000L
            while (rstCount.get() == rstBefore && System.currentTimeMillis() < deadlineRst) {
                Thread.sleep(15L)
            }
            assertTrue("Blocked SNI bad-later.example on shared CDN IP must trigger TCP L7 RST", rstCount.get() > rstBefore)

            // Verify requestResetSessions clears ipToDomainCache
            engine.requestResetSessions()
            val deadlineClr = System.currentTimeMillis() + 2_000L
            while (engine.cachedDomainEntryCount() > 0 && System.currentTimeMillis() < deadlineClr) {
                Thread.sleep(15L)
            }
            assertEquals("requestResetSessions() must clear ipToDomainCache", 0, engine.cachedDomainEntryCount())
        } finally {
            running.set(false)
            runCatching { dnsServer.close() }
            runCatching { tcpServer.close() }
            engine.stop()
            dnsThread.join(1_000)
            tcpThread.join(1_000)
        }
    }

    @Test(timeout = 15_000)
    fun nxdomainRatioSingleCountsOncePerDnsTransactionOnReplyAndTcp53CnameCloakingSynthesizesNxdomain() {
        val rules = listOf(FirewallRule("blk-cloak-tcp", RuleType.BLOCK_DOMAIN, "bad-cname.example"))
        val compiled = CompiledFirewallIndex.compile(rules, emptyMap())
        val alerts = CopyOnWriteArrayList<Triple<AlertCategory, String, String>>()
        val tunInbound = CopyOnWriteArrayList<ByteArray>()

        // UDP DNS server returning NXDOMAIN (rCode=3) for 26 unique subdomains of tunnel-nx.example
        val udpDns = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val tcpDns = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)

        val udpThread = Thread {
            val buf = ByteArray(1024)
            while (running.get()) {
                val dp = DatagramPacket(buf, buf.size)
                try {
                    udpDns.receive(dp)
                    val q = dp.data.copyOf(dp.length)
                    val parsed = DpiInspector.parseDnsPacket(q) ?: continue
                    val nxResp = DpiInspector.buildDnsBlockedResponse(q) ?: continue
                    udpDns.send(DatagramPacket(nxResp, nxResp.size, dp.address, dp.port))
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val tcpThread = Thread {
            while (running.get()) {
                try {
                    val sock = tcpDns.accept()
                    val inStr = sock.getInputStream()
                    val lenBuf = ByteArray(2)
                    if (inStr.read(lenBuf) == 2) {
                        val msgLen = PacketCodec.readU16(lenBuf, 0)
                        val body = ByteArray(msgLen)
                        var off = 0
                        while (off < msgLen) {
                            val r = inStr.read(body, off, msgLen - off)
                            if (r <= 0) break
                            off += r
                        }
                        val parsed = DpiInspector.parseDnsPacket(body)
                        if (parsed != null) {
                            val rawResp = buildDnsCnameAndAResponse(
                                parsed.qName, parsed.transactionId, "bad-cname.example", byteArrayOf(198.toByte(), 51, 100, 10)
                            )
                            val framed = DpiInspector.frameDnsTcpMessage(rawResp)
                            // Send in 2 TCP chunks to exercise TCP DNS stream framing!
                            sock.getOutputStream().write(framed, 0, 5)
                            sock.getOutputStream().flush()
                            Thread.sleep(15L)
                            sock.getOutputStream().write(framed, 5, framed.size - 5)
                            sock.getOutputStream().flush()
                        }
                    }
                    sock.close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val fwEngine = FirewallDlpEngine()
        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { tunInbound += it },
            compiledIndexProvider = { compiled },
            firewallEngine = fwEngine,
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-nx" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            upstreamDnsPortProvider = { udpDns.localPort },
            onAlert = { _, cat, title, detail, _, _, _ -> alerts += Triple(cat, title, detail) }
        )

        try {
            engine.start()
            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val virtualDns = byteArrayOf(10, 215.toByte(), 0, 53)
            val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

            // Send 26 unique high-entropy A queries (qType=1) that receive 50% NXDOMAIN? Here 100% NXDOMAIN -> ratio MUST be 1.00 (not 0.50!)
            for (i in 0 until 26) {
                val sub = buildString {
                    var v = i * 977 + 333333
                    repeat(22) { step ->
                        v = (v * 1103515245 + 12345 + step * 31) and 0x7FFFFFFF
                        append(alphabet[v % alphabet.length])
                    }
                }
                val q = buildDnsQuery("$sub.tunnel-nx.example", txId = 0x2000 + i)
                engine.enqueueTunPacket(PacketCodec.buildIpv4UdpPacket(clientIp, 52000 + i, virtualDns, 53, q))
            }

            val deadline = System.currentTimeMillis() + 3_000L
            while (alerts.none { it.first == AlertCategory.DNS_TUNNEL } && System.currentTimeMillis() < deadline) {
                Thread.sleep(20L)
            }
            val tunnelAlert = alerts.firstOrNull { it.first == AlertCategory.DNS_TUNNEL }
            assertNotNull("26 NXDOMAIN A queries must trigger DNS_TUNNEL when counted once per transaction", tunnelAlert)
            assertTrue(
                "NXDOMAIN ratio must be 1.00 (not halved to 0.50 by double counting), got: ${tunnelAlert!!.third}",
                tunnelAlert.third.contains("ratio=1.00")
            )

            // TCP/53 CNAME cloaking verification (direct to 127.0.0.1:tcpDns.localPort? Note port 53 check in VpnNioEngine checks dstPort==53)
            // Also verify direct 50% NXDOMAIN via FirewallDlpEngine isn't halved
            val fwDirect = FirewallDlpEngine()
            var halfHit: FirewallDlpEngine.DnsTunnelApexEvent? = null
            for (i in 0 until 26) {
                val sub = "x${i}a9f8k3m2p7q4z1c8v5b0n2"
                val evt = fwDirect.recordDnsApexObservation("$sub.half-nx.example", qType = 1, isNxDomain = (i % 2 == 0), nowMs = 1_000_000L + i * 100L)
                if (evt != null) halfHit = evt
            }
            assertNotNull("50% NXDOMAIN ratio (>= 0.35) must fire DnsTunnelApexEvent", halfHit)
            assertTrue(halfHit!!.nxdomainRatio >= 0.45)

            // End-to-end TCP/53 CNAME cloaking verification through VpnNioEngine + chunked upstream tcpDns
            val tcpTunInbound = CopyOnWriteArrayList<ByteArray>()
            val tcpSynIsn = java.util.concurrent.atomic.AtomicLong(-1L)
            val tcpEngine = VpnNioEngine(
                protectTcpSocket = { true },
                protectUdpSocket = { true },
                writeToTun = { pkt ->
                    tcpTunInbound += pkt
                    val ip = PacketCodec.parseIpv4(pkt) ?: return@VpnNioEngine
                    val tcp = if (ip.protocol == PacketCodec.PROTO_TCP) PacketCodec.parseTcp(pkt, ip) else null
                    if (tcp != null && tcp.isSyn && tcp.isAck) tcpSynIsn.set(tcp.seqNum)
                },
                compiledIndexProvider = { compiled },
                firewallEngine = FirewallDlpEngine(),
                domainAggregator = DomainTrafficAggregator(),
                profileIdProvider = { "prof-tcp-dns" },
                epochProvider = { 1L },
                upstreamDnsV4Provider = { "127.0.0.1" },
                upstreamDnsPortProvider = { tcpDns.localPort }
            )
            try {
                tcpEngine.start()
                tcpEngine.enqueueTunPacket(PacketCodec.buildIpv4TcpPacket(clientIp, 57000, virtualDns, 53, 3000L, 0L, PacketCodec.TCP_SYN))
                val synDeadline = System.currentTimeMillis() + 3_000L
                while (tcpSynIsn.get() < 0L && System.currentTimeMillis() < synDeadline) {
                    Thread.sleep(15L)
                }
                assertTrue("TCP/53 virtual DNS SYN-ACK must arrive", tcpSynIsn.get() >= 0L)
                val tcpFramedQuery = DpiInspector.frameDnsTcpMessage(buildDnsQuery("innocent-tcp.example", txId = 0x6789))
                tcpEngine.enqueueTunPacket(
                    PacketCodec.buildIpv4TcpPacket(
                        clientIp, 57000, virtualDns, 53, 3001L, tcpSynIsn.get() + 1L,
                        PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, payload = tcpFramedQuery
                    )
                )
                val tcpRespDeadline = System.currentTimeMillis() + 3_000L
                var matchedTcpNx = false
                while (!matchedTcpNx && System.currentTimeMillis() < tcpRespDeadline) {
                    for (raw in tcpTunInbound) {
                        val ip = PacketCodec.parseIpv4(raw) ?: continue
                        val tcp = if (ip.protocol == PacketCodec.PROTO_TCP) PacketCodec.parseTcp(raw, ip) else null
                        if (tcp != null && tcp.srcPort == 53 && tcp.payloadLength >= 14) {
                            val wire = raw.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
                            val frame = DpiInspector.extractDnsTcpFrame(wire) ?: continue
                            val parsed = DpiInspector.parseDnsPacket(frame.first) ?: continue
                            if (parsed.isResponse && parsed.transactionId == 0x6789 && parsed.rCode == 3) {
                                matchedTcpNx = true
                                break
                            }
                        }
                    }
                    if (!matchedTcpNx) Thread.sleep(15L)
                }
                assertTrue("TCP/53 chunked upstream CNAME cloaking must synthesize framed NXDOMAIN back to TUN", matchedTcpNx)
            } finally {
                tcpEngine.stop()
            }

            // Test TCP/53 framing helpers directly
            val rawQuery = buildDnsQuery("masked.example", txId = 0x5555)
            val tcpFramed = DpiInspector.frameDnsTcpMessage(rawQuery)
            assertEquals(rawQuery.size + 2, tcpFramed.size)
            assertEquals(rawQuery.size, PacketCodec.readU16(tcpFramed, 0))
            val parsedTcpVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.215.0.1", 50000, "1.1.1.1", 53, tcpFramed)
            assertEquals(PacketProtocol.DNS, parsedTcpVerdict.protocol)
            assertEquals("masked.example", parsedTcpVerdict.hostOrSni)
        } finally {
            running.set(false)
            runCatching { udpDns.close() }
            runCatching { tcpDns.close() }
            engine.stop()
            udpThread.join(1_000)
            tcpThread.join(1_000)
        }
    }

    @Test
    fun dnsParserSupportsTruncatedFlagType65HttpsHintsAndTcpFraming() {
        val resp = buildDnsHttpsResponse(
            qName = "svc.example.com",
            txId = 0x7777,
            isTruncated = true,
            ttl = 180L,
            ipv4Hint = byteArrayOf(104, 16, 1, 2),
            ipv6Hint = PacketCodec.parseIpv6Bytes("2606:4700::6810:0102")!!
        )
        val parsed = DpiInspector.parseDnsPacket(resp)!!
        assertTrue("TC flag 0x0200 must set isTruncated=true", parsed.isTruncated)
        assertEquals(65, parsed.qType)
        assertEquals("HTTPS", parsed.qTypeName)
        assertEquals(180L, parsed.minTtlSeconds)
        assertTrue("Expected ipv4hint 104.16.1.2, got ${parsed.answerIps}", "104.16.1.2" in parsed.answerIps)
        assertTrue("Expected ipv6hint 2606:4700::6810:102, got ${parsed.answerIps}", "2606:4700::6810:102" in parsed.answerIps)

        // DNS-over-TCP framing: incomplete frame returns true/false properly and parseDnsTcpMessages extracts multi-frame
        val q1 = buildDnsQuery("one.example", 0x1111)
        val q2 = buildDnsQuery("two.example", 0x2222)
        val stream = DpiInspector.frameDnsTcpMessage(q1) + DpiInspector.frameDnsTcpMessage(q2)
        assertFalse(DpiInspector.isTcpInitialPayloadComplete(stream.copyOfRange(0, 10), 10, dstPort = 53))
        assertTrue(DpiInspector.isTcpInitialPayloadComplete(stream, q1.size + 2, dstPort = 53))
        val parsedMulti = DpiInspector.parseDnsTcpMessages(stream)
        assertEquals(listOf("one.example", "two.example"), parsedMulti.map { it.qName })
    }

    // ==================== 3. PQ QUIC REASSEMBLY, MULTI-RECORD TLS, ECH, JA4 WITHOUT SNI ====================

    @Test
    fun pqQuicMultiPacketReassemblyEchMultiRecordTlsAndIpDirectJa4WorkEndToEnd() {
        val dcid = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte(), 0x11, 0x22, 0x33, 0x44)
        val scid = byteArrayOf(0x01, 0x02, 0x03, 0x04)

        // 1. PQ QUIC ClientHello (~1700B with X25519MLKEM768 key_share + ECH 0xFE0D) split across 2 Initial UDP datagrams (sent out-of-order!)
        val pqCh = buildTlsClientHello(
            sni = "pq-quic.example.com",
            alpn = "h3",
            extraExtTypes = listOf(0xFE0D),
            padKeyShareBytes = 1350,
            supportedVersions = listOf(0x7F1C, 0x0304) // draft + final TLS 1.3 -> must prefer 0x0304!
        )
        assertTrue("PQ QUIC ClientHello should exceed single Initial datagram", pqCh.size > 1400)
        val splitAt = 1000
        val frag1 = pqCh.copyOfRange(0, splitAt)
        val frag2 = pqCh.copyOfRange(splitAt, pqCh.size)

        val quicPkt1 = buildEncryptedQuicInitialWithOffset(0x00000001L, dcid, scid, 0L, 0, frag1)
        val quicPkt2 = buildEncryptedQuicInitialWithOffset(0x00000001L, dcid, scid, 1L, splitAt, frag2)

        val cache = DpiInspector.QuicInitialReassemblyCache(maxEntries = 64, maxEntryBytes = 8192, ttlMs = 500L)
        val t0 = 5_000_000L
        // Deliver out-of-order: frag2 first, then frag1!
        assertNull("Partial fragment #2 waits for offset 0", DpiInspector.extractQuicInitialInfo(quicPkt2, nowMs = t0, quicCache = cache))
        assertEquals(1, cache.size())
        val reassembledQuic = DpiInspector.extractQuicInitialInfo(quicPkt1, nowMs = t0 + 20L, quicCache = cache)
        assertNotNull("Completing PQ ClientHello across 2 QUIC Initial packets must succeed", reassembledQuic)
        assertEquals("pq-quic.example.com", reassembledQuic!!.sni)
        assertEquals("h3", reassembledQuic.alpn)
        assertTrue("ECH extension 0xFE0D must set isEch=true", reassembledQuic.isEch)
        assertTrue("0x0304 must beat draft 0x7F1C in JA4 -> q13d...", reassembledQuic.ja4.startsWith("q13d"))
        assertEquals(0, cache.size())

        // Verify 500ms TTL eviction in QuicInitialReassemblyCache
        assertNull(DpiInspector.extractQuicInitialInfo(quicPkt2, nowMs = t0 + 1_000L, quicCache = cache))
        assertEquals(1, cache.size())
        assertNull(DpiInspector.extractQuicInitialInfo(quicPkt1, nowMs = t0 + 1_600L, quicCache = cache)) // expired > 500ms!

        // 2. IP-direct C2 ClientHello WITHOUT SNI still emits tlsVersion, alpn, ja4Fingerprint ('i' in JA4)
        val noSniCh = buildTlsClientHello(
            sni = null,
            alpn = "h\u00AB", // 1 alphanumeric ('h') + 1 non-alphanumeric (0xAB) -> JA4 ALPN tag MUST be "hb"!
            extraExtTypes = listOf(0xFE0D),
            supportedVersions = listOf(0x7F1C, 0x0304)
        )
        val noSniTlsRecord = buildTlsRecord(noSniCh)
        assertNull("extractTlsSni preserves null on no-SNI ClientHello", DpiInspector.extractTlsSni(noSniTlsRecord))
        val richTls = DpiInspector.extractTlsClientHello(noSniTlsRecord)!!
        assertEquals("", richTls.sni)
        assertEquals("1.3", richTls.tlsVersion)
        assertTrue(richTls.isEch)
        assertTrue("No-SNI JA4 must start with t13i and end JA4_a with hb (got ${richTls.ja4Fingerprint})",
            richTls.ja4Fingerprint.startsWith("t13i") && richTls.ja4Fingerprint.substringBefore('_').endsWith("hb"))

        val noSniVerdict = DpiInspector.inspect(PacketCodec.PROTO_TCP, "10.215.0.1", 51000, "45.33.32.156", 443, noSniTlsRecord)
        assertEquals(PacketProtocol.TLS, noSniVerdict.protocol)
        assertEquals(richTls.ja4Fingerprint, noSniVerdict.ja4Fingerprint)
        assertTrue(noSniVerdict.isEch)

        // 3. Multi-record TLS 0x16 handshake reassembly
        val fullCh = buildTlsClientHello(sni = "multi-record.example", alpn = "h2")
        val rec1 = buildTlsRecord(fullCh.copyOfRange(0, 60))
        val rec2 = buildTlsRecord(fullCh.copyOfRange(60, fullCh.size))
        assertFalse("Partial multi-record TLS handshake must wait for 2nd 0x16 record",
            DpiInspector.isTcpInitialPayloadComplete(rec1))
        val multiRecordTls = rec1 + rec2
        assertTrue(DpiInspector.isTcpInitialPayloadComplete(multiRecordTls))
        val parsedMulti = DpiInspector.extractTlsSni(multiRecordTls)
        assertNotNull(parsedMulti)
        assertEquals("multi-record.example", parsedMulti!!.sni)
    }

    // ==================== 4. TCP STATE MACHINE: OOO ZERO-WINDOW, MONOTONIC RCV.WND, SINGLE RTT, RETRANSMIT ====================

    @Test
    fun tcpOooPreservedOnZeroWindowMonotonicRcvWndSingleRttSampleAndRetransmitRefresh() {
        val srcIp = byteArrayOf(10, 215.toByte(), 0, 1)
        val dstIp = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)

        // A. Monotonic RCV.WND across 20 small 40-byte frames (RFC 1122 §4.2.2.16)
        val smWin = TcpSessionStateMachine(
            isIpv6 = false, srcIpBytes = srcIp, srcPort = 40001, dstIpBytes = dstIp, dstPort = 443,
            initialClientSeq = 1_000L, initialServerSeq = 5_000L,
            clientWindowScaleShift = 4, outboundQueueCapacity = 32, createdAtMs = 1_000L
        )
        smWin.onUpstreamConnected(1_005L)
        smWin.onClientAck(5_001L, 65535, 1_010L)
        val hello = "GET / HTTP/1.1\r\nHost: mono.test\r\n\r\n".toByteArray()
        smWin.onClientSegment(1_000L, 5_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, hello, 1_015L)

        var seq = 1_000L + hello.size
        var prevRightEdge = -1L
        for (i in 1..20) {
            val smallFrame = ByteArray(40) { i.toByte() }
            val res = smWin.onClientSegment(seq, 5_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, smallFrame, 1_020L + i)
            seq += 40L
            val ackRaw = res.packetsToTun.last()
            val ackTcp = PacketCodec.parseTcp(ackRaw, PacketCodec.parseIpv4(ackRaw)!!)!!
            val rightEdge = ackTcp.ackNum + (ackTcp.windowSize.toLong() shl 4)
            if (prevRightEdge >= 0L) {
                assertTrue(
                    "RFC 1122 §4.2.2.16: RCV.NXT + RCV.WND must NEVER shrink backward on small frames ($rightEdge < $prevRightEdge at i=$i)",
                    rightEdge >= prevRightEdge
                )
            }
            prevRightEdge = rightEdge
        }

        // B. Preserve oooBuffer on zero-window rejection!
        val smOoo = TcpSessionStateMachine(
            isIpv6 = false, srcIpBytes = srcIp, srcPort = 40002, dstIpBytes = dstIp, dstPort = 80,
            initialClientSeq = 2_000L, initialServerSeq = 6_000L,
            outboundQueueCapacity = 2, createdAtMs = 1_000L
        )
        smOoo.onUpstreamConnected(1_005L)
        smOoo.onClientAck(6_001L, 65535, 1_010L)
        val req1 = "GET /a HTTP/1.1\r\nHost: ooo.test\r\n\r\n".toByteArray()
        val req2 = "CHUNK2".toByteArray()
        var s = 2_000L
        smOoo.onClientSegment(s, 6_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, req1, 1_015L)
        s += req1.size
        smOoo.onClientSegment(s, 6_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, req2, 1_020L)
        s += req2.size
        // Queue is now 2/2 FULL. Send OOO segment at s + 5 BEFORE gap [s..s+5)
        smOoo.onClientSegment(s + 5L, 6_001L, PacketCodec.TCP_ACK, 65535, "WORLD".toByteArray(), 1_025L)
        assertEquals(1, smOoo.oooCount())

        // Now send gap [s..s+5) while queue is STILL FULL -> must advertise Zero-Window AND preserve oooBuffer!
        val rejRes = smOoo.onClientSegment(s, 6_001L, PacketCodec.TCP_ACK, 65535, "HELLO".toByteArray(), 1_030L)
        assertEquals(s, smOoo.clientSeq) // clientSeq did NOT advance
        assertEquals("oooBuffer MUST NOT be polled/dropped on zero-window rejection", 1, smOoo.oooCount())
        val rejTcp = PacketCodec.parseTcp(rejRes.packetsToTun.last(), PacketCodec.parseIpv4(rejRes.packetsToTun.last())!!)!!
        assertEquals(0, rejTcp.windowSize)

        // Drain outbound queue -> re-send gap "HELLO" -> coalesces HELLO + preserved WORLD!
        smOoo.drainOneOutboundChunk(1_040L) { it.size }
        smOoo.drainOneOutboundChunk(1_041L) { it.size }
        val okRes = smOoo.onClientSegment(s, 6_001L, PacketCodec.TCP_ACK, 65535, "HELLO".toByteArray(), 1_045L)
        assertEquals(0, smOoo.oooCount())
        assertEquals(s + 10L, smOoo.clientSeq)
        val out = ByteArrayOutputStream()
        while (smOoo.hasOutboundDataPending()) {
            val step = smOoo.drainOneOutboundChunk(1_050L) { b -> out.write(b); b.size }
            if (!step.moreToWrite) break
        }
        assertEquals("HELLOWORLD", String(out.toByteArray()))

        // C. Single-sample Karn/Jacobson RTT on cumulative ACK + Retransmit ACK/window refresh
        val smRtt = TcpSessionStateMachine(
            isIpv6 = false, srcIpBytes = srcIp, srcPort = 40003, dstIpBytes = dstIp, dstPort = 443,
            initialClientSeq = 3_000L, initialServerSeq = 9_000L,
            outboundQueueCapacity = 4, createdAtMs = 1_000L
        )
        smRtt.onUpstreamConnected(1_000L)
        smRtt.onClientAck(9_001L, 65535, nowMs = 0L)

        // Fill 3/4 outbound slots -> zeroWindowAdvertised, then emit upstream data (initially has window=0!)
        smRtt.onClientSegment(3_000L, 9_001L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, 65535, "GET / HTTP/1.1\r\nHost: r.test\r\n\r\n".toByteArray(), 1_010L)
        val nextS = smRtt.clientSeq
        repeat(3) { idx ->
            smRtt.onClientSegment(nextS + idx * 2L, 9_001L, PacketCodec.TCP_ACK, 65535, byteArrayOf(1, 2), 1_011L + idx)
        }
        val staleDataPkt = smRtt.onUpstreamData("BODY1".toByteArray(), nowMs = 2_000L)!!
        assertEquals(0, PacketCodec.parseTcp(staleDataPkt, PacketCodec.parseIpv4(staleDataPkt)!!)!!.windowSize)

        // Drain all outbound chunks + receive new client data so clientSeq & window both advance BEFORE RTO fires!
        repeat(4) { smRtt.drainOneOutboundChunk(2_010L) { it.size } }
        val rtxDecision = smRtt.checkRetransmission(2_300L) as TcpRetransmitDecision.Retransmit
        val rtxIp = PacketCodec.parseIpv4(rtxDecision.packet)!!
        val rtxTcp = PacketCodec.parseTcp(rtxDecision.packet, rtxIp)!!
        assertTrue("Retransmitted packet must refresh stale window=0 to > 0", rtxTcp.windowSize > 0)
        assertEquals(smRtt.clientSeq, rtxTcp.ackNum)
        assertEquals(
            "Refreshed retransmit TCP checksum must verify to 0",
            0,
            PacketCodec.computeTransportChecksum(rtxIp.srcIpBytes, rtxIp.dstIpBytes, PacketCodec.PROTO_TCP, rtxDecision.packet, rtxIp.payloadOffset, rtxIp.payloadLength)
        )

        // Now send 15 fresh segments and ACK all 15 in ONE cumulative ACK -> rttvarMs must NOT collapse!
        val smBurstRtt = TcpSessionStateMachine(
            isIpv6 = false, srcIpBytes = srcIp, srcPort = 40004, dstIpBytes = dstIp, dstPort = 443,
            initialClientSeq = 1_000L, initialServerSeq = 5_000L, createdAtMs = 1_000L
        )
        smBurstRtt.onUpstreamConnected(1_000L)
        smBurstRtt.onClientAck(5_001L, 65535, nowMs = 0L)
        repeat(15) {
            smBurstRtt.onUpstreamData(ByteArray(32) { 0x41 }, nowMs = 10_000L)
        }
        smBurstRtt.onClientAck(smBurstRtt.serverSeq, 65535, nowMs = 10_100L) // RTT=100ms
        // First single RTT sample: srtt=100, rttvar=50 (if updated 15 times, rttvar would be ~0.8ms!)
        assertEquals(100.0, smBurstRtt.srttMs, 0.01)
        assertEquals("Single cumulative ACK must sample RTT at most once", 50.0, smBurstRtt.rttvarMs, 0.01)
        assertTrue(smBurstRtt.isConnectTimedOut(20_000L).not())

        // CONNECTING timeout at 12_000L ms
        val smConn = TcpSessionStateMachine(
            isIpv6 = false, srcIpBytes = srcIp, srcPort = 40005, dstIpBytes = dstIp, dstPort = 443,
            initialClientSeq = 1L, initialServerSeq = 2L, createdAtMs = 10_000L
        )
        assertFalse(smConn.isConnectTimedOut(21_999L))
        assertTrue(smConn.isConnectTimedOut(22_000L))
    }

    // ==================== 5. NIO SCALING, PROTECT() RST, RFC 6528 ISN, TLS UPLOAD FAST-PATH, SELECTOR IDLE ====================

    @Test(timeout = 15_000)
    fun vpnNioEngineEnforcesLowRamProtectRstRfc6528IsnEventDrivenIdleAndTlsFastPath() {
        val tunOut = CopyOnWriteArrayList<ByteArray>()
        val protectRstLatch = CountDownLatch(1)
        val failProtectEngine = VpnNioEngine(
            protectTcpSocket = { false },
            protectUdpSocket = { false },
            writeToTun = { pkt ->
                tunOut += pkt
                val ip = PacketCodec.parseIpv4(pkt)
                val tcp = ip?.let { PacketCodec.parseTcp(pkt, it) }
                if (tcp != null && tcp.isRst) protectRstLatch.countDown()
            },
            compiledIndexProvider = { CompiledFirewallIndex.EMPTY },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-lowram" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            lowRamDevice = true
        )
        assertEquals(VpnNioEngine.LOW_RAM_MAX_TOTAL_SESSIONS, failProtectEngine.maxTotalSessionsLimit())
        assertEquals(-1L, failProtectEngine.computeNextSelectTimeoutMs(System.currentTimeMillis()))

        try {
            failProtectEngine.start()
            val syn = PacketCodec.buildIpv4TcpPacket(
                byteArrayOf(10, 215.toByte(), 0, 1), 54321,
                byteArrayOf(93, 184.toByte(), 216.toByte(), 34), 443,
                1000L, 0L, PacketCodec.TCP_SYN
            )
            failProtectEngine.enqueueTunPacket(syn)
            assertTrue("protect() failure must emit TCP RST back to TUN", protectRstLatch.await(3, TimeUnit.SECONDS))
            assertEquals(1L, failProtectEngine.protectFailureCount())
        } finally {
            failProtectEngine.stop()
        }

        // RFC 6528 distinct ISNs + TLS post-handshake upload skips DLP regex & beacon false positives
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val serverBytes = AtomicInteger(0)
        val serverDone = CountDownLatch(1)
        val serverThread = Thread {
            while (!server.isClosed) {
                try {
                    val c = server.accept()
                    val buf = ByteArray(4096)
                    while (true) {
                        val r = c.getInputStream().read(buf)
                        if (r <= 0) break
                        if (serverBytes.addAndGet(r) >= 12_000) serverDone.countDown()
                    }
                    c.close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val recordedPackets = CopyOnWriteArrayList<PacketRecord>()
        val alerts = CopyOnWriteArrayList<AlertCategory>()
        val synAcks = CopyOnWriteArrayList<Long>()
        val synAckLatch = CountDownLatch(2)

        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                val ip = PacketCodec.parseIpv4(pkt)
                val tcp = ip?.let { PacketCodec.parseTcp(pkt, it) }
                if (tcp != null && tcp.isSyn && tcp.isAck) {
                    synAcks += tcp.seqNum
                    synAckLatch.countDown()
                }
            },
            compiledIndexProvider = { CompiledFirewallIndex.EMPTY },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-tls" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            onPacketRecorded = { p, _ -> recordedPackets += p },
            onAlert = { _, cat, _, _, _, _, _ -> alerts += cat }
        )

        try {
            engine.start()
            val cIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val sIp = byteArrayOf(127, 0, 0, 1)

            // Connect two flows to verify RFC 6528 distinct ISNs
            engine.enqueueTunPacket(PacketCodec.buildIpv4TcpPacket(cIp, 56001, sIp, server.localPort, 100L, 0L, PacketCodec.TCP_SYN))
            engine.enqueueTunPacket(PacketCodec.buildIpv4TcpPacket(cIp, 56002, sIp, server.localPort, 200L, 0L, PacketCodec.TCP_SYN))
            assertTrue(synAckLatch.await(3, TimeUnit.SECONDS))
            assertNotEquals("Consecutive TCP SYNs must produce unpredictable distinct ISNs", synAcks[0], synAcks[1])

            // Send TLS ClientHello on port 56001, then 12 bulk TLS 0x17 application records containing "PASS fake" string
            // -> post-handshake TLS chunks MUST NOT run DLP regex or emit beacon alerts or flood PacketRecord!
            val ch = buildTlsRecord(buildTlsClientHello("upload.example.com", "h2"))
            engine.enqueueTunPacket(
                PacketCodec.buildIpv4TcpPacket(cIp, 56001, sIp, server.localPort, 101L, synAcks[0] + 1L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, payload = ch)
            )
            var seqCursor = 101L + ch.size
            for (chunkIdx in 0 until 12) {
                val appData = byteArrayOf(0x17, 0x03, 0x03, 0x04, 0x00) +
                    ("\nPASS encrypted_random_$chunkIdx " + "X".repeat(990)).toByteArray()
                engine.enqueueTunPacket(
                    PacketCodec.buildIpv4TcpPacket(cIp, 56001, sIp, server.localPort, seqCursor, synAcks[0] + 1L, PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, payload = appData)
                )
                seqCursor += appData.size
            }
            assertTrue("All 12 KB TLS upload bytes must reach upstream", serverDone.await(4, TimeUnit.SECONDS))
            assertTrue("Post-handshake TLS chunks must NOT trigger DLP or C2 beacon false positives", alerts.isEmpty())
            assertEquals("Encrypted TLS bulk upload must only record initial ClientHello PacketRecord", 1, recordedPackets.count { it.srcPort == 56001 })
        } finally {
            runCatching { server.close() }
            engine.stop()
            serverThread.join(1_000)
        }
    }

    // ==================== 6. DLP, SHIELDPACK, IPV6 CIDR, PACKETCODEC, PCAPWRITER & ANDROID VPN HELPERS ====================

    @Test
    fun dlpBoundaryShieldPackTrackersIpv6CidrPacketCodecAsyncPcapAndVpnHelpers() {
        // 1. DLP password= boundary fix: has_password=false must NOT false-positive
        val benignHttp = "GET /v1/users?has_password=false&require_passwd=0&use_api_key=false HTTP/1.1\r\nHost: api.example.com\r\n\r\n".toByteArray()
        val benignInfo = DpiInspector.extractHttpInfo(benignHttp)!!
        assertFalse("has_password=false must NOT trigger hasCleartextAuth", benignInfo.hasCleartextAuth)

        val leakyHttp = "POST /login HTTP/1.1\r\nHost: api.example.com\r\n\r\nuser=bob&password=MySecret123".toByteArray()
        assertTrue(DpiInspector.extractHttpInfo(leakyHttp)!!.hasCleartextAuth)
        val leakyJson = "POST /api HTTP/1.1\r\nHost: api.example.com\r\n\r\n{\"password\": \"MySecret123\"}".toByteArray()
        assertTrue(DpiInspector.extractHttpInfo(leakyJson)!!.hasCleartextAuth)

        // 2. ShieldPack CORE_ALLOWLIST: google.com allowed, adservice/analytics.google.com & telemetry.microsoft.com NOT exempt!
        val packBytes = ByteArrayOutputStream().apply {
            GZIPOutputStream(this).bufferedWriter(Charsets.UTF_8).use { w ->
                w.write("google.com\nadservice.google.com\nanalytics.google.com\ntelemetry.microsoft.com\niadsdk.apple.com\n")
            }
        }.toByteArray()
        val mgr = ShieldPackManager { ByteArrayInputStream(packBytes) }
        val loaded = mgr.loadPackDomains(ShieldPackId.ADS_TRACKERS)
        assertFalse("google.com must remain protected", "google.com" in loaded)
        assertTrue("adservice.google.com must NOT be exempted", "adservice.google.com" in loaded)
        assertTrue("analytics.google.com must NOT be exempted", "analytics.google.com" in loaded)
        assertTrue("telemetry.microsoft.com must NOT be exempted", "telemetry.microsoft.com" in loaded)
        assertTrue("iadsdk.apple.com must NOT be exempted", "iadsdk.apple.com" in loaded)

        // 3. FirewallDlpEngine.matchesIpOrCidr IPv6 & IPv6 CIDR matching
        assertTrue(FirewallDlpEngine.matchesIpOrCidr("2001:db8:dead::/48", "2001:db8:dead:1234::55"))
        assertFalse(FirewallDlpEngine.matchesIpOrCidr("2001:db8:dead::/48", "2001:db8:beef::1"))
        assertTrue(FirewallDlpEngine.matchesIpOrCidr("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"))
        assertTrue(FirewallDlpEngine.matchesIpOrCidr("192.0.2.0/24", "::ffff:192.0.2.44"))

        // 4. PacketCodec fragmentIpv6UdpPacket preserves hopLimit & flowLabel + parseIpv6Packet handles AH & ESP safely
        val srcV6 = PacketCodec.parseIpv6Bytes("fd00:215::1")!!
        val dstV6 = PacketCodec.parseIpv6Bytes("2001:4860:4860::8888")!!
        val fastV6 = PacketCodec.fragmentIpv6UdpPacket(srcV6, dstV6, 12345, 53, ByteArray(100), mtu = 1500, fragId = 9L, hopLimit = 42, flowLabel = 0x12345)
        val parsedFastV6 = PacketCodec.parseIpv6Packet(fastV6[0])!!
        assertEquals(42, parsedFastV6.hopLimit)
        assertEquals(0x12345, parsedFastV6.flowLabel)

        // AH header (nextHeader=51, len=1 -> (1+2)*4 = 12 bytes) wrapping UDP
        val udpBytes = ByteArray(12).also {
            PacketCodec.writeU16(it, 0, 5000); PacketCodec.writeU16(it, 2, 53)
            PacketCodec.writeU16(it, 4, 12); PacketCodec.writeU16(it, 6, 0)
        }
        val ahHeader = ByteArray(12).also {
            it[0] = PacketCodec.PROTO_UDP.toByte()
            it[1] = 1 // AH payload len: (1+2)*4 = 12 bytes
        }
        val ahPkt = ByteArray(40 + ahHeader.size + udpBytes.size).apply {
            this[0] = 0x60.toByte()
            PacketCodec.writeU16(this, 4, ahHeader.size + udpBytes.size)
            this[6] = PacketCodec.PROTO_IPV6_AH.toByte()
            this[7] = 64
            System.arraycopy(srcV6, 0, this, 8, 16)
            System.arraycopy(dstV6, 0, this, 24, 16)
            System.arraycopy(ahHeader, 0, this, 40, ahHeader.size)
            System.arraycopy(udpBytes, 0, this, 40 + ahHeader.size, udpBytes.size)
        }
        val parsedAhIp6 = PacketCodec.parseIpv6Packet(ahPkt)!!
        assertEquals(PacketCodec.PROTO_UDP, parsedAhIp6.nextHeader)
        assertEquals(53, PacketCodec.parseUdp(ahPkt, parsedAhIp6)!!.dstPort)

        // ESP header (nextHeader=50) stops cleanly without treating encrypted payload as UDP
        val espPkt = ahPkt.copyOf().also { it[6] = PacketCodec.PROTO_IPV6_ESP.toByte() }
        assertEquals(PacketCodec.PROTO_IPV6_ESP, PacketCodec.parseIpv6Packet(espPkt)!!.nextHeader)

        // 5. NetSentinelVpnService Android 10-16 networking helpers
        assertEquals(1400, NetSentinelVpnService.computeAdaptiveTunMtu(1500, isCellular = true))
        assertEquals(1360, NetSentinelVpnService.computeAdaptiveTunMtu(1360, isCellular = true))
        assertEquals(1400, NetSentinelVpnService.computeAdaptiveTunMtu(0, isCellular = true))
        assertEquals(1480, NetSentinelVpnService.computeAdaptiveTunMtu(1480, isCellular = false))
        assertEquals(1500, NetSentinelVpnService.computeAdaptiveTunMtu(0, isCellular = false))

        assertFalse(
            "Link-local fe80:: and NetSentinel fd00:215::1 must NOT trigger IPv6 VPN routes",
            NetSentinelVpnService.hasNonVirtualIpv6Addresses(
                listOf(
                    InetAddress.getByName("192.168.1.50"),
                    InetAddress.getByName("fe80::1"),
                    InetAddress.getByName("fd00:215::1")
                )
            )
        )
        assertTrue(
            "Global unicast IPv6 must enable IPv6 VPN routes",
            NetSentinelVpnService.hasNonVirtualIpv6Addresses(
                listOf(InetAddress.getByName("2001:db8::1234"))
            )
        )

        // 6. Async PcapWriter limitReached callback
        val tmpPcap = File.createTempFile("ns_v4_async_", ".pcap")
        try {
            val limitHit = CountDownLatch(1)
            val udpPkt = PacketCodec.buildIpv4UdpPacket(byteArrayOf(10, 215.toByte(), 0, 1), 1000, byteArrayOf(1, 1, 1, 1), 53, ByteArray(20))
            PcapWriter(tmpPcap, maxCaptureBytes = 24L + (16L + udpPkt.size) + 5L, minFreeBytes = 0L, onLimitReached = {
                limitHit.countDown()
            }).use { pw ->
                pw.writePacket(udpPkt)
                pw.writePacket(udpPkt) // exceeds cap -> triggers limitReached + callback
                assertTrue(pw.limitReached)
                assertTrue(limitHit.await(2, TimeUnit.SECONDS))
                pw.flushSafe()
                assertEquals(1L, pw.packetCount)
            }
        } finally {
            tmpPcap.delete()
        }
    }

    @Test(timeout = 15_000)
    fun sameApexDistinctSubdomainsOnSharedIpMarksAmbiguousAndPreventsCollateralRst() {
        val sharedIp = "127.0.0.1"
        val sharedIpBytes = byteArrayOf(127, 0, 0, 1)
        val initialRules = listOf(
            FirewallRule("blk-ads-google", RuleType.BLOCK_DOMAIN, "adservice.google.com", enabled = true)
        )
        val compiledRef = AtomicReference(CompiledFirewallIndex.compile(initialRules, emptyMap()))
        val tunInbound = CopyOnWriteArrayList<ByteArray>()

        val dnsServer = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val tcpServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)

        val dnsThread = Thread {
            val buf = ByteArray(1024)
            while (running.get()) {
                val dp = DatagramPacket(buf, buf.size)
                try {
                    dnsServer.receive(dp)
                    val q = dp.data.copyOf(dp.length)
                    val parsed = DpiInspector.parseDnsPacket(q) ?: continue
                    val resp = buildDnsAResponse(parsed.qName, parsed.transactionId, sharedIpBytes, ttlSec = 120)
                    dnsServer.send(DatagramPacket(resp, resp.size, dp.address, dp.port))
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val tcpAcceptedData = CountDownLatch(1)
        val tcpThread = Thread {
            while (running.get()) {
                try {
                    val sock = tcpServer.accept()
                    val readBuf = ByteArray(2048)
                    val n = sock.getInputStream().read(readBuf)
                    if (n > 0) tcpAcceptedData.countDown()
                    sock.close()
                } catch (_: Exception) {
                    break
                }
            }
        }.apply { isDaemon = true; start() }

        val synAcks = ConcurrentHashMap<Int, Long>()
        val rstCount = AtomicInteger(0)

        val engine = VpnNioEngine(
            protectTcpSocket = { true },
            protectUdpSocket = { true },
            writeToTun = { pkt ->
                tunInbound += pkt
                val ip = PacketCodec.parseIpv4(pkt) ?: return@VpnNioEngine
                if (ip.protocol == PacketCodec.PROTO_TCP) {
                    val tcp = PacketCodec.parseTcp(pkt, ip) ?: return@VpnNioEngine
                    if (tcp.isSyn && tcp.isAck) synAcks[tcp.dstPort] = tcp.seqNum
                    if (tcp.isRst) rstCount.incrementAndGet()
                }
            },
            compiledIndexProvider = { compiledRef.get() },
            firewallEngine = FirewallDlpEngine(),
            domainAggregator = DomainTrafficAggregator(),
            profileIdProvider = { "prof-fqdn" },
            epochProvider = { 1L },
            upstreamDnsV4Provider = { "127.0.0.1" },
            upstreamDnsPortProvider = { dnsServer.localPort }
        )

        try {
            engine.start()
            val clientIp = byteArrayOf(10, 215.toByte(), 0, 1)
            val virtualDns = byteArrayOf(10, 215.toByte(), 0, 53)

            // Temporarily allow adservice.google.com DNS lookup so both subdomains cache into ipToDomainCache
            compiledRef.set(CompiledFirewallIndex.compile(emptyList(), emptyMap()))

            engine.enqueueTunPacket(PacketCodec.buildIpv4UdpPacket(clientIp, 51101, virtualDns, 53, buildDnsQuery("adservice.google.com", txId = 0x3001)))
            val deadlineFirst = System.currentTimeMillis() + 2_000L
            while (engine.cachedDomainEntryCount() == 0 && System.currentTimeMillis() < deadlineFirst) {
                Thread.sleep(15L)
            }
            assertFalse(engine.isCachedDomainAmbiguous(sharedIp))
            assertEquals("adservice.google.com", engine.lookupNonAmbiguousCachedDomain(sharedIp))

            // Second distinct FQDN under the SAME apex google.com resolves to the SAME IP
            engine.enqueueTunPacket(PacketCodec.buildIpv4UdpPacket(clientIp, 51102, virtualDns, 53, buildDnsQuery("www.google.com", txId = 0x3002)))
            val deadlineAmb = System.currentTimeMillis() + 2_000L
            while (!engine.isCachedDomainAmbiguous(sharedIp) && System.currentTimeMillis() < deadlineAmb) {
                Thread.sleep(15L)
            }
            assertTrue("Same-apex distinct subdomains on same IP must mark ipToDomainCache ambiguous", engine.isCachedDomainAmbiguous(sharedIp))
            assertEquals("Ambiguous shared IP must return empty string from lookupNonAmbiguousCachedDomain", "", engine.lookupNonAmbiguousCachedDomain(sharedIp))

            // Enable block rule for adservice.google.com: TCP SYN to 127.0.0.1 for www.google.com MUST NOT be RSTed!
            compiledRef.set(CompiledFirewallIndex.compile(initialRules, emptyMap()))
            val syn = PacketCodec.buildIpv4TcpPacket(clientIp, 55100, sharedIpBytes, tcpServer.localPort, 1000L, 0L, PacketCodec.TCP_SYN)
            engine.enqueueTunPacket(syn)
            val deadlineSyn = System.currentTimeMillis() + 3_000L
            while (!synAcks.containsKey(55100) && System.currentTimeMillis() < deadlineSyn) {
                Thread.sleep(15L)
            }
            assertTrue("Ambiguous same-apex IP must NOT trigger collateral SYN RST", synAcks.containsKey(55100))

            val serverIsn = synAcks[55100]!!
            val wwwTls = buildTlsRecord(buildTlsClientHello("www.google.com", "h2"))
            engine.enqueueTunPacket(
                PacketCodec.buildIpv4TcpPacket(
                    clientIp, 55100, sharedIpBytes, tcpServer.localPort, 1001L, serverIsn + 1L,
                    PacketCodec.TCP_PSH or PacketCodec.TCP_ACK, payload = wwwTls
                )
            )
            assertTrue("Benign sibling subdomain www.google.com must pass through TLS L7", tcpAcceptedData.await(3, TimeUnit.SECONDS))
        } finally {
            running.set(false)
            runCatching { dnsServer.close() }
            runCatching { tcpServer.close() }
            engine.stop()
            dnsThread.join(1_000)
            tcpThread.join(1_000)
        }
    }

    // ==================== WIRE PACKET BUILDERS ====================

    private fun buildDnsQuery(domain: String, txId: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        writeDnsName(out, domain)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        return out.toByteArray()
    }

    private fun buildDnsAResponse(domain: String, txId: Int, ip: ByteArray, ttlSec: Long = 60L): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(0x81); out.write(0x80)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        writeDnsName(out, domain)
        out.write(0x00); out.write(0x01); out.write(0x00); out.write(0x01)
        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(0x01); out.write(0x00); out.write(0x01)
        writeU32(out, ttlSec)
        out.write(0x00); out.write(0x04); out.write(ip)
        return out.toByteArray()
    }

    private fun buildDnsCnameAndAResponse(domain: String, txId: Int, cname: String, ip: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(0x81); out.write(0x80)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x02)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        writeDnsName(out, domain)
        out.write(0x00); out.write(0x01); out.write(0x00); out.write(0x01)
        // CNAME RR
        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(0x05); out.write(0x00); out.write(0x01)
        writeU32(out, 60L)
        val cnameWire = ByteArrayOutputStream().also { writeDnsName(it, cname) }.toByteArray()
        out.write((cnameWire.size ushr 8) and 0xFF); out.write(cnameWire.size and 0xFF)
        val cnameOff = out.size()
        out.write(cnameWire)
        // A RR
        out.write(0xC0 or ((cnameOff ushr 8) and 0x3F)); out.write(cnameOff and 0xFF)
        out.write(0x00); out.write(0x01); out.write(0x00); out.write(0x01)
        writeU32(out, 60L)
        out.write(0x00); out.write(0x04); out.write(ip)
        return out.toByteArray()
    }

    private fun buildDnsHttpsResponse(
        qName: String,
        txId: Int,
        isTruncated: Boolean,
        ttl: Long,
        ipv4Hint: ByteArray,
        ipv6Hint: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        val flags = 0x8180 or (if (isTruncated) 0x0200 else 0)
        out.write((flags ushr 8) and 0xFF); out.write(flags and 0xFF)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        writeDnsName(out, qName)
        out.write(0x00); out.write(65) // HTTPS
        out.write(0x00); out.write(0x01)

        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(65); out.write(0x00); out.write(0x01)
        writeU32(out, ttl)

        val rdata = ByteArrayOutputStream().apply {
            write(0x00); write(0x01) // SvcPriority = 1
            write(0x00) // TargetName = .
            // SvcParam key=4 (ipv4hint)
            write(0x00); write(4); write(0x00); write(ipv4Hint.size); write(ipv4Hint)
            // SvcParam key=6 (ipv6hint)
            write(0x00); write(6); write(0x00); write(ipv6Hint.size); write(ipv6Hint)
        }.toByteArray()
        out.write((rdata.size ushr 8) and 0xFF); out.write(rdata.size and 0xFF)
        out.write(rdata)
        return out.toByteArray()
    }

    private fun writeDnsName(out: ByteArrayOutputStream, name: String) {
        for (lbl in name.split('.')) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            out.write(b.size); out.write(b)
        }
        out.write(0x00)
    }

    private fun writeU32(out: ByteArrayOutputStream, v: Long) {
        out.write(((v ushr 24) and 0xFF).toInt())
        out.write(((v ushr 16) and 0xFF).toInt())
        out.write(((v ushr 8) and 0xFF).toInt())
        out.write((v and 0xFF).toInt())
    }

    private fun isNxDomainUdpReply(raw: ByteArray, expectedTxId: Int): Boolean {
        val ip = PacketCodec.parseIpv4(raw) ?: return false
        if (ip.protocol != PacketCodec.PROTO_UDP) return false
        val udp = PacketCodec.parseUdp(raw, ip) ?: return false
        if (udp.srcPort != 53 || udp.payloadLength < 12) return false
        val dns = DpiInspector.parseDnsPacket(raw.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)) ?: return false
        return dns.isResponse && dns.transactionId == expectedTxId && dns.rCode == 3
    }

    private fun buildTlsClientHello(
        sni: String?,
        alpn: String,
        extraExtTypes: List<Int> = emptyList(),
        padKeyShareBytes: Int = 0,
        supportedVersions: List<Int> = listOf(0x0304)
    ): ByteArray {
        val extOut = ByteArrayOutputStream()
        if (padKeyShareBytes > 0) {
            extOut.write(0x00); extOut.write(0x33)
            extOut.write((padKeyShareBytes ushr 8) and 0xFF); extOut.write(padKeyShareBytes and 0xFF)
            extOut.write(ByteArray(padKeyShareBytes) { 0x42 })
        }
        if (sni != null) {
            val hb = sni.toByteArray(Charsets.US_ASCII)
            val entryLen = 3 + hb.size
            val extLen = 2 + entryLen
            extOut.write(0x00); extOut.write(0x00)
            extOut.write((extLen ushr 8) and 0xFF); extOut.write(extLen and 0xFF)
            extOut.write((entryLen ushr 8) and 0xFF); extOut.write(entryLen and 0xFF)
            extOut.write(0x00)
            extOut.write((hb.size ushr 8) and 0xFF); extOut.write(hb.size and 0xFF)
            extOut.write(hb)
        }
        if (alpn.isNotEmpty()) {
            val ab = alpn.toByteArray(Charsets.ISO_8859_1)
            val listLen = 1 + ab.size
            val extLen = 2 + listLen
            extOut.write(0x00); extOut.write(0x10)
            extOut.write((extLen ushr 8) and 0xFF); extOut.write(extLen and 0xFF)
            extOut.write((listLen ushr 8) and 0xFF); extOut.write(listLen and 0xFF)
            extOut.write(ab.size and 0xFF)
            extOut.write(ab)
        }
        if (supportedVersions.isNotEmpty()) {
            val listLen = supportedVersions.size * 2
            val extLen = 1 + listLen
            extOut.write(0x00); extOut.write(0x2B)
            extOut.write((extLen ushr 8) and 0xFF); extOut.write(extLen and 0xFF)
            extOut.write(listLen and 0xFF)
            for (v in supportedVersions) {
                extOut.write((v ushr 8) and 0xFF); extOut.write(v and 0xFF)
            }
        }
        for (ext in extraExtTypes) {
            extOut.write((ext ushr 8) and 0xFF); extOut.write(ext and 0xFF)
            extOut.write(0x00); extOut.write(0x02)
            extOut.write(0x00); extOut.write(0x00)
        }
        val extensions = extOut.toByteArray()
        val body = ByteArrayOutputStream().apply {
            write(0x03); write(0x03)
            write(ByteArray(32) { 0x44 })
            write(0x00)
            write(0x00); write(0x04); write(0x13); write(0x01); write(0x13); write(0x02)
            write(0x01); write(0x00)
            write((extensions.size ushr 8) and 0xFF); write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(0x01)
            write((body.size ushr 16) and 0xFF)
            write((body.size ushr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()
    }

    private fun buildTlsRecord(handshakeBytes: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        write(0x16); write(0x03); write(0x01)
        write((handshakeBytes.size ushr 8) and 0xFF)
        write(handshakeBytes.size and 0xFF)
        write(handshakeBytes)
    }.toByteArray()

    private fun buildEncryptedQuicInitialWithOffset(
        version: Long,
        dcid: ByteArray,
        scid: ByteArray,
        packetNumber: Long,
        cryptoOffset: Int,
        cryptoFragment: ByteArray
    ): ByteArray {
        val salt = byteArrayOf(
            0x38, 0x76, 0x2c, 0xf7.toByte(), 0xf5.toByte(), 0x59, 0x34, 0xb3.toByte(),
            0x4d, 0x17, 0x9a.toByte(), 0xe6.toByte(), 0xa4.toByte(), 0xc8.toByte(), 0x0c, 0xad.toByte(),
            0xcc.toByte(), 0xbb.toByte(), 0x7f, 0x0a
        )
        val initialSecret = hkdfExtract(salt, dcid)
        val clientInitialSecret = hkdfExpandLabel(initialSecret, "client in", 32)
        val key = hkdfExpandLabel(clientInitialSecret, "quic key", 16)
        val iv = hkdfExpandLabel(clientInitialSecret, "quic iv", 12)
        val hpKey = hkdfExpandLabel(clientInitialSecret, "quic hp", 16)

        val frameOut = ByteArrayOutputStream().apply {
            write(0x06)
            writeQuicVarInt(this, cryptoOffset)
            writeQuicVarInt(this, cryptoFragment.size)
            write(cryptoFragment)
            while (size() < 32) write(0x00)
        }.toByteArray()

        val pnLen = 2
        val pnBytes = byteArrayOf(((packetNumber ushr 8) and 0xFF).toByte(), (packetNumber and 0xFF).toByte())
        val payloadAndPnLen = pnLen + frameOut.size + 16
        val hdr = ByteArrayOutputStream().apply {
            write(0xC0 or (pnLen - 1))
            write(((version ushr 24) and 0xFF).toInt())
            write(((version ushr 16) and 0xFF).toInt())
            write(((version ushr 8) and 0xFF).toInt())
            write((version and 0xFF).toInt())
            write(dcid.size); write(dcid)
            write(scid.size); write(scid)
            write(0x00)
            writeQuicVarInt(this, payloadAndPnLen)
        }
        val pnOffset = hdr.size()
        hdr.write(pnBytes)
        val aad = hdr.toByteArray()

        val nonce = iv.copyOf()
        for (i in 0 until 8) {
            nonce[4 + i] = (nonce[4 + i].toInt() xor ((packetNumber ushr (56 - i * 8)) and 0xFF).toInt()).toByte()
        }
        val gcm = Cipher.getInstance("AES/GCM/NoPadding")
        gcm.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        gcm.updateAAD(aad)
        val packet = aad + gcm.doFinal(frameOut)

        val sample = packet.copyOfRange(pnOffset + 4, pnOffset + 20)
        val ecb = Cipher.getInstance("AES/ECB/NoPadding")
        ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(hpKey, "AES"))
        val mask = ecb.doFinal(sample)
        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x0F)).toByte()
        for (i in 0 until pnLen) {
            packet[pnOffset + i] = (packet[pnOffset + i].toInt() xor (mask[1 + i].toInt() and 0xFF)).toByte()
        }
        return packet
    }

    private fun writeQuicVarInt(out: ByteArrayOutputStream, v: Int) {
        if (v < 64) out.write(v)
        else {
            out.write(0x40 or ((v ushr 8) and 0x3F))
            out.write(v and 0xFF)
        }
    }

    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        return mac.doFinal(ikm)
    }

    private fun hkdfExpandLabel(secret: ByteArray, label: String, len: Int): ByteArray {
        val fullLabel = ("tls13 $label").toByteArray(Charsets.US_ASCII)
        val info = ByteArrayOutputStream().apply {
            write((len ushr 8) and 0xFF); write(len and 0xFF)
            write(fullLabel.size); write(fullLabel)
            write(0x00)
        }.toByteArray()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < len) {
            mac.reset()
            mac.update(prev); mac.update(info); mac.update(counter.toByte())
            prev = mac.doFinal()
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOf(len)
    }
}
