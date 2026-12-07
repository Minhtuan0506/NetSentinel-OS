package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.engine.dpi.DpiInspector
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.math.abs
import kotlin.random.Random

/**
 * Under-the-Surface Deep Network Forensics & Hardware Fingerprinting Engine (v2.1).
 *
 * Goes FAR beyond surface ping/port scans to collect real wire-level evidence for:
 *  1) Physical Modem/Router Hardware Signature (HTTP Title/Server, TLS X.509 SHA-256 Thumbprint,
 *     SSH Banner, SNMP sysDescr, TR-069 port 7547, Telnet 23, UPnP exposure) -> enables accurate
 *     Auto-Profile memory even when Android hides SSID/BSSID/ARP MAC and even if dynamic WAN IP changes!
 *  2) 5-Burst Multi-Layer Latency, Jitter & Packet Loss Matrix (Gateway vs ISP DNS vs 1.1.1.1 vs 8.8.8.8)
 *     + deterministic Root-Cause Bottleneck Attribution (Wi-Fi/LAN vs ISP WAN vs DNS vs Offline).
 *  3) Fast 4-Hop Traceroute Double NAT & RFC 6598 CGNAT (100.64.0.0/10) Forensics.
 *  4) Live DNS Resolution Latency Benchmark (Local DNS vs 1.1.1.1) + NXDOMAIN Hijack/Sinkhole Trap.
 *  5) Captive Portal / Transparent HTTP Interception & HTTPS Handshake Probe.
 *  6) Wi-Fi RF Co-Channel & Adjacent-Channel Contention Scoring (0..100).
 *  7) Automatic Targeted Deep Vulnerability Scan on Gateway + top risky/camera/unknown LAN hosts.
 */
object DeepNetworkForensicsEngine {

    private val gatewayAuditPorts = listOf(21, 22, 23, 53, 80, 443, 1900, 5000, 7547, 8080, 8291, 8443, 8728, 8729)

    /**
     * Explicit single-host gateway / router security & TLS auditor for IT Pro Toolbox.
     * Accepts any valid IPv4 host (private LAN or explicit target IP) and probes ports, HTTP/TLS SHA-256,
     * SSH banner, SNMPv2c 'public', TR-069 and UPnP exposure.
     */
    suspend fun auditHostGateway(targetIp: String): GatewayHardwareSignature = withContext(Dispatchers.IO) {
        val cleanIp = targetIp.trim()
        if (!NetworkContextManager.isValidIpv4(cleanIp)) return@withContext GatewayHardwareSignature()
        probeGatewayHardwareSignatureInternal(cleanIp)
    }

    /**
     * Fast (~350-600ms) hardware & exposure probe against the active LAN gateway/modem.
     * Safe to run automatically on every Wi-Fi/Ethernet connect so Auto-Profile identifies the
     * EXACT physical router/modem (e.g. VNPT iGate GW040 vs MikroTik RB4011 vs TP-Link Archer)
     * without requiring GPS/Location or root!
     */
    suspend fun probeGatewayHardwareSignature(gatewayIp: String): GatewayHardwareSignature = withContext(Dispatchers.IO) {
        val cleanIp = gatewayIp.trim()
        if (!NetworkContextManager.isValidIpv4(cleanIp) || !PacketCodec.isPrivateOrLanIp(cleanIp)) {
            return@withContext GatewayHardwareSignature()
        }
        probeGatewayHardwareSignatureInternal(cleanIp)
    }

    private suspend fun probeGatewayHardwareSignatureInternal(cleanIp: String): GatewayHardwareSignature = withContext(Dispatchers.IO) {

        coroutineScope {
            // 1. Concurrent fast TCP check on key management ports
            val openPorts = gatewayAuditPorts.map { port ->
                async {
                    val open = runCatching {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(cleanIp, port), 240)
                            true
                        }
                    }.getOrDefault(false)
                    if (open) port else null
                }
            }.awaitAll().filterNotNull().sorted()

            val httpPort = listOf(80, 8080, 5000).firstOrNull { it in openPorts }
            val tlsPort = listOf(443, 8443).firstOrNull { it in openPorts }

            val httpJob = async {
                if (httpPort != null) DeviceFingerprintEngine.probeHttpIdentity(cleanIp, httpPort) else null
            }
            val tlsJob = async {
                if (tlsPort != null) probeGatewayTlsThumbprint(cleanIp, tlsPort) else null
            }
            val sshJob = async {
                if (22 in openPorts) DeviceFingerprintEngine.probeTextServiceBanner(cleanIp, 22) else ""
            }
            val snmpJob = async {
                DeviceFingerprintEngine.probeSnmpQuickIdentity(cleanIp)
            }
            val upnpUdpJob = async {
                probeUnicastUpnp1900(cleanIp)
            }

            val httpId = httpJob.await()
            val tlsInfo = tlsJob.await()
            val sshBanner = sshJob.await()
            val snmpId = snmpJob.await()
            val upnpOpen = upnpUdpJob.await() || (1900 in openPorts)

            val (vendor, modelHint) = inferRouterBrandAndModel(
                httpTitle = httpId?.title.orEmpty(),
                httpServer = httpId?.serverHeader.orEmpty(),
                authRealm = httpId?.authRealm.orEmpty(),
                tlsCn = tlsInfo?.first.orEmpty(),
                tlsOrg = tlsInfo?.second.orEmpty(),
                sshBanner = sshBanner,
                snmpDescr = snmpId?.sysDescr.orEmpty(),
                openPorts = openPorts
            )

            GatewayHardwareSignature(
                gatewayIp = cleanIp,
                vendor = vendor,
                modelHint = modelHint,
                httpTitle = httpId?.title.orEmpty(),
                httpServer = httpId?.serverHeader.orEmpty(),
                tlsCertThumbprint = tlsInfo?.third.orEmpty(),
                tlsSubjectCn = tlsInfo?.first.orEmpty(),
                tlsSelfSigned = tlsInfo?.fourth ?: false,
                sshBanner = sshBanner,
                snmpSysDescr = snmpId?.sysDescr.orEmpty(),
                openMgmtPorts = openPorts,
                tr069Exposed = 7547 in openPorts,
                httpCleartextBasicAuth = httpId?.usesCleartextBasicAuth ?: false,
                upnpExposed = upnpOpen,
                probedAtMs = System.currentTimeMillis()
            )
        }
    }

    /**
     * Full 10-sensor under-the-surface forensic investigation used by Deep AI Autopilot, 360° Sweep & IT Forensics Pro.
     */
    suspend fun runDeepForensics(
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        wifiScan: WifiScanSnapshot,
        devices: List<NetworkDevice>,
        existingGatewaySig: GatewayHardwareSignature? = null,
        vpnRunning: Boolean = false,
        onStatus: (String) -> Unit = {}
    ): Pair<DeepForensicsReport, List<NetworkDevice>> = withContext(Dispatchers.IO) {
        if (!localNet.isConnected) {
            return@withContext DeepForensicsReport(
                bottleneckOrigin = BottleneckOrigin.WAN_OFFLINE,
                bottleneckExplanationVi = "Điện thoại chưa kết nối Wi-Fi hoặc mạng di động."
            ) to emptyList()
        }

        val isCellular = localNet.transportType.equals("CELLULAR", ignoreCase = true)
        val gwIp = if (!isCellular) localNet.gatewayIp.trim() else ""
        val localDns = localNet.dnsServers.firstOrNull { NetworkContextManager.isValidIpv4(it) }.orEmpty()

        onStatus("Đang dò phần cứng cục phát & đo độ trễ đa tầng (5 nhịp)...")

        val (gwSig, gwLat, ispDnsLat, cfLat, ggLat, dnsBench, natTrace, captiveHttps) = coroutineScope {
            val sigJob = async {
                if (existingGatewaySig != null && existingGatewaySig.gatewayIp == gwIp && existingGatewaySig.probedAtMs > 0L) {
                    existingGatewaySig
                } else if (gwIp.isNotBlank()) {
                    probeGatewayHardwareSignature(gwIp)
                } else GatewayHardwareSignature()
            }
            val gwPingJob = async {
                if (gwIp.isNotBlank()) burstPingMetric("Cục phát Wi-Fi", gwIp, bursts = 5)
                else LayerLatencyMetric("Cục phát Wi-Fi", "")
            }
            val dnsPingJob = async {
                val target = localDns.takeIf { it.isNotBlank() && it != gwIp } ?: ""
                if (target.isNotBlank()) burstPingMetric("DNS Nhà mạng", target, bursts = 5)
                else LayerLatencyMetric("DNS Nhà mạng", "")
            }
            val cfPingJob = async { burstPingMetric("Internet 1.1.1.1", "1.1.1.1", bursts = 5) }
            val ggPingJob = async { burstPingMetric("Internet 8.8.8.8", "8.8.8.8", bursts = 4) }
            val dnsBenchJob = async { benchmarkAndAuditDns(localDns.ifBlank { gwIp }) }
            val natJob = async {
                if (!isCellular) probeNatPathHops() else emptyList()
            }
            val captiveJob = async { probeCaptivePortalAndHttps() }

            Octet(
                sigJob.await(),
                gwPingJob.await(),
                dnsPingJob.await(),
                cfPingJob.await(),
                ggPingJob.await(),
                dnsBenchJob.await(),
                natJob.await(),
                captiveJob.await()
            )
        }

        // Targeted deep port vulnerability scan on Gateway + up to 4 highest-risk/camera/unknown devices
        val updatedDevices = mutableListOf<NetworkDevice>()
        if (!isCellular && devices.isNotEmpty()) {
            onStatus("Đang kiểm tra lỗ hổng chuyên sâu trên Router & thiết bị nghi vấn...")
            val auditTargets = selectHighValueAuditTargets(devices, gwIp, localNet.localIp)
            val audited = coroutineScope {
                auditTargets.map { dev ->
                    async {
                        val findings = PortVulnerabilityScanner.scanHost(
                            ip = dev.ip,
                            ports = PortVulnerabilityScanner.ScanProfile.ENTERPRISE_TOP.ports,
                            timeoutMs = 260,
                            grabBanner = true
                        )
                        if (findings.isEmpty()) return@async null
                        val mergedPorts = (findings + dev.openPorts)
                            .groupBy { it.port }
                            .values
                            .map { list ->
                                list.maxWith(compareBy<PortFinding> { it.banner.isNotBlank() }.thenBy { it.risk.weight })
                            }
                            .sortedBy { it.port }
                        val (portRisk, portReasons) = PortVulnerabilityScanner.evaluateDeviceRisk(mergedPorts)
                        val maxRisk = if (portRisk.weight >= dev.riskLevel.weight) portRisk else dev.riskLevel
                        val mergedFaults = (dev.detectedFaults + portReasons).distinct()
                        dev.copy(
                            openPorts = mergedPorts,
                            riskLevel = maxRisk,
                            riskReasons = (dev.riskReasons + portReasons).distinct(),
                            detectedFaults = mergedFaults
                        )
                    }
                }.awaitAll().filterNotNull()
            }
            updatedDevices += audited
        }

        // Stage B: Under-the-surface Bufferbloat (loaded RTT), Path-MTU & IPv6 Dual-Stack Leak checks
        onStatus("Đang đo Bufferbloat khi có tải, kiểm tra Path-MTU & rò rỉ IPv6 Dual-Stack...")
        val (bloatLoadedMs, mtuResult, ipv6Result) = coroutineScope {
            val bloatJob = async {
                if (cfLat.avgMs > 0.0 && cfLat.lossPercent < 99.0) probeBufferbloatLoadedRtt() else -1.0
            }
            val mtuJob = async {
                if (cfLat.avgMs > 0.0 && cfLat.lossPercent < 99.0) probePathMtu() else (true to "")
            }
            val ipv6Job = async { probeIpv6DualStack(vpnRunning, localNet.interfaceName) }
            Triple(bloatJob.await(), mtuJob.await(), ipv6Job.await())
        }
        val (bloatDeltaMs, bloatGrade, bloatExplain) = classifyBufferbloat(cfLat.avgMs, bloatLoadedMs)

        val (origin, originExplain) = classifyBottleneck(
            isCellular = isCellular,
            gatewayLatency = gwLat,
            cloudflareLatency = cfLat,
            googleLatency = ggLat,
            localDnsLookupMs = dnsBench.localDnsMs,
            cloudflareDnsLookupMs = dnsBench.cloudflareDnsMs,
            dnsHijack = dnsBench.hijackSuspected
        )

        val (doubleNat, cgnat, natSummary) = classifyNatPath(natTrace, wan.publicIp)
        val (wifiScore, wifiSummary) = computeWifiContentionScore(localNet, wifiScan)

        val hiddenFaults = mutableListOf<String>()
        if (origin != BottleneckOrigin.HEALTHY) {
            hiddenFaults += "${origin.labelVi}: $originExplain"
        }
        if (bloatDeltaMs >= 50.0 && bloatGrade.isNotBlank()) {
            hiddenFaults += "Bufferbloat mức $bloatGrade (idle ${fmtMs(cfLat.avgMs)} -> có tải ${fmtMs(bloatLoadedMs)}, +${bloatDeltaMs.toInt()}ms): $bloatExplain"
        }
        if (!mtuResult.first && mtuResult.second.isNotBlank()) {
            hiddenFaults += mtuResult.second
        }
        if (ipv6Result.second.isNotBlank()) {
            hiddenFaults += ipv6Result.second
        }
        if (dnsBench.hijackSuspected) {
            hiddenFaults += "Nghi vấn can thiệp / chuyển hướng DNS (NXDOMAIN Sinkhole): ${dnsBench.hijackDetail}"
        }
        if (dnsBench.localDnsMs > 180 && dnsBench.cloudflareDnsMs in 1..90) {
            hiddenFaults += "DNS nội bộ/nhà mạng phản hồi chậm (${dnsBench.localDnsMs}ms) trong khi Cloudflare 1.1.1.1 chỉ mất ${dnsBench.cloudflareDnsMs}ms"
        }
        if (doubleNat) {
            hiddenFaults += "Phát hiện 2 lớp NAT (Double NAT): $natSummary — dễ gây lag game, gọi video chập chờn và khó mở cổng Camera"
        }
        if (cgnat) {
            hiddenFaults += "Nhà mạng đang cấp IP CGNAT dùng chung (100.64.x.x): $natSummary — không thể mở Port Forward trực tiếp từ Internet"
        }
        if (captiveHttps.first) {
            hiddenFaults += "Phát hiện cổng đăng nhập chặn HTTP (Captive Portal / Proxy trung gian)"
        }
        if (23 in gwSig.openMgmtPorts) {
            hiddenFaults += "Cục phát/Router (${gwSig.friendlyRouterLabel.ifBlank { gwIp }}) đang mở cổng Telnet 23 không mã hóa"
        }
        if (21 in gwSig.openMgmtPorts) {
            hiddenFaults += "Cục phát/Router đang mở cổng FTP 21 không mã hóa"
        }
        if (gwSig.tr069Exposed) {
            hiddenFaults += "Cục phát/Modem đang mở cổng quản trị từ xa nhà mạng TR-069 (7547)"
        }
        if (gwSig.httpCleartextBasicAuth) {
            hiddenFaults += "Trang quản trị Modem/Router dùng HTTP Basic Auth không mã hóa"
        }
        if (gwSig.snmpSysDescr.isNotBlank()) {
            hiddenFaults += "Router/Modem đang mở SNMPv2c với chuỗi mặc định 'public' (${gwSig.snmpSysDescr.take(50)})"
        }
        if (wifiScore >= 60) {
            hiddenFaults += "Sóng Wi-Fi nhiễu/chồng kênh cao ($wifiScore/100): $wifiSummary"
        }

        val summaryLines = buildList {
            if (gwSig.friendlyRouterLabel.isNotBlank()) {
                add("Phần cứng Gateway: ${gwSig.friendlyRouterLabel} @ ${gwSig.gatewayIp} (cổng mở: ${gwSig.openMgmtPorts.joinToString().ifBlank { "kín" }})")
            }
            if (gwLat.sent > 0) {
                add("Độ trễ Cục phát Wi-Fi (5 nhịp): avg=${fmtMs(gwLat.avgMs)}, jitter=${fmtMs(gwLat.jitterMs)}, mất gói=${fmtPct(gwLat.lossPercent)}")
            }
            if (cfLat.sent > 0) {
                add("Độ trễ Internet 1.1.1.1 (5 nhịp): avg=${fmtMs(cfLat.avgMs)}, jitter=${fmtMs(cfLat.jitterMs)}, mất gói=${fmtPct(cfLat.lossPercent)}")
            }
            if (dnsBench.localDnsMs > 0 || dnsBench.cloudflareDnsMs > 0) {
                val localLabel = when {
                    dnsBench.localDnsMs > 0 -> "${dnsBench.localDnsMs}ms"
                    dnsBench.localDnsMs == -2L -> "N/A"
                    else -> "lỗi"
                }
                add("Tốc độ tra DNS: DNS hiện tại=$localLabel vs 1.1.1.1=${if (dnsBench.cloudflareDnsMs > 0) "${dnsBench.cloudflareDnsMs}ms" else "lỗi"} | NXDOMAIN Hijack=${dnsBench.hijackSuspected}")
            }
            if (natSummary.isNotBlank()) {
                add("Định tuyến NAT/WAN: $natSummary")
            }
            if (captiveHttps.second > 0) {
                add("HTTPS Handshake Internet: ${captiveHttps.second}ms | CaptivePortal=${captiveHttps.first}")
            }
            if (bloatGrade.isNotBlank()) {
                add("Bufferbloat (độ trễ khi tải): hạng $bloatGrade (idle=${fmtMs(cfLat.avgMs)}, loaded=${fmtMs(bloatLoadedMs)}, delta=+${bloatDeltaMs.toInt()}ms) — $bloatExplain")
            }
            if (mtuResult.second.isNotBlank()) {
                add("Path-MTU 1500B: ${if (mtuResult.first) "OK" else "PHÂN MẢNH"} — ${mtuResult.second}")
            }
            add("IPv6 Dual-Stack: ${if (ipv6Result.first) "Có IPv6 toàn cục" else "Chỉ IPv4"}${if (ipv6Result.second.isNotBlank()) " | CẢNH BÁO: ${ipv6Result.second}" else ""}")
            if (wifiSummary.isNotBlank()) {
                add("Phân tích nhiễu sóng Wi-Fi ($wifiScore/100): $wifiSummary")
            }
            add("Kết luận khoanh vùng nút cổ chai: ${origin.labelVi} — $originExplain")
        }

        val report = DeepForensicsReport(
            capturedAtMs = System.currentTimeMillis(),
            gatewaySig = gwSig,
            gatewayLatency = gwLat,
            ispDnsLatency = ispDnsLat,
            cloudflareLatency = cfLat,
            googleLatency = ggLat,
            bottleneckOrigin = origin,
            bottleneckExplanationVi = originExplain,
            localDnsLookupMs = dnsBench.localDnsMs,
            cloudflareDnsLookupMs = dnsBench.cloudflareDnsMs,
            dnsHijackSuspected = dnsBench.hijackSuspected,
            dnsHijackDetail = dnsBench.hijackDetail,
            doubleNatDetected = doubleNat,
            cgnatDetected = cgnat,
            natPathSummary = natSummary,
            captivePortalDetected = captiveHttps.first,
            httpsHandshakeMs = captiveHttps.second,
            wifiCongestionScore = wifiScore,
            wifiInterferenceSummary = wifiSummary,
            deepAuditedHostsCount = updatedDevices.size,
            bufferbloatIdleMs = cfLat.avgMs,
            bufferbloatLoadedMs = bloatLoadedMs,
            bufferbloatDeltaMs = bloatDeltaMs,
            bufferbloatGrade = bloatGrade,
            mtuProbeOk = mtuResult.first,
            mtuNote = mtuResult.second,
            ipv6Active = ipv6Result.first,
            ipv6LeakWarning = ipv6Result.second,
            hiddenFaults = hiddenFaults,
            forensicSummaryLines = summaryLines
        )
        report to updatedDevices
    }

    // ==================== PURE TESTABLE FORENSIC LOGIC ====================

    /**
     * Classifies Bufferbloat severity from idle vs loaded RTT (in ms).
     * Returns (deltaMs, grade, Vietnamese explanation).
     */
    fun classifyBufferbloat(idleMs: Double, loadedMs: Double): Triple<Double, String, String> {
        if (!idleMs.isFinite() || !loadedMs.isFinite() || idleMs <= 0.0 || loadedMs <= 0.0) {
            return Triple(0.0, "", "")
        }
        val delta = (loadedMs - idleMs).coerceAtLeast(0.0)
        return when {
            delta < 10.0 -> Triple(delta, "A+", "Xuất sắc — giữ độ trễ cực êm ngay cả khi đang tải nặng")
            delta < 25.0 -> Triple(delta, "A", "Tốt — ổn định cho gọi video & chơi game khi có tải")
            delta < 50.0 -> Triple(delta, "B", "Khá — hơi tăng độ trễ nhẹ (+${delta.toInt()}ms) khi tải nặng")
            delta < 100.0 -> Triple(delta, "C", "Bufferbloat vừa (+${delta.toInt()}ms khi tải) — nên bật QoS/SQM/Cake trên Router")
            else -> Triple(delta, "D/Nghẽn", "Bufferbloat NẶNG (+${delta.toInt()}ms khi có máy tải) — nguyên nhân chính gây giật lag game/họp online!")
        }
    }

    /**
     * Classifies Path-MTU / PPPoE fragmentation health from DF-bit 1472B (MTU 1500),
     * 1464B (standard Vietnamese FTTH PPPoE MTU 1492), and 1300B probe results.
     */
    fun classifyPathMtu(
        mtu1472Ok: Boolean,
        mtu1300Ok: Boolean,
        mtu1464Ok: Boolean? = null
    ): Pair<Boolean, String> = when {
        mtu1472Ok -> true to "Chuẩn Ethernet 1500B thông suốt (không phân mảnh)"
        mtu1464Ok == true -> true to "PPPoE MTU 1492 chuẩn (1464B DF thông suốt — chuẩn cáp quang FTTH)"
        !mtu1472Ok && mtu1300Ok -> false to "Phát hiện nghẽn/phân mảnh gói tin Path-MTU (< 1500B, có thể do PPPoE/VPN thiếu MSS Clamping — dễ đứng trang web hoặc lỗi TLS)"
        else -> true to "Không thể kiểm tra DF-MTU (ICMP bị chặn dọc đường)"
    }

    /**
     * Filters interface-tagged IPv6 addresses to the active transport interface when known,
     * excluding background cellular VoLTE interfaces (rmnet/ccmni/v4-/pdp/wwan) to prevent false IPv6 leak alerts.
     */
    fun filterIpv6Interfaces(
        entries: List<Pair<String, String>>,
        activeInterfaceName: String
    ): List<String> {
        val cleanActive = activeInterfaceName.trim()
        return if (cleanActive.isNotBlank()) {
            entries.filter { (iface, _) -> iface.equals(cleanActive, ignoreCase = true) }.map { it.second }
        } else {
            entries.filter { (iface, _) -> !LocalNetworkInfoProvider.isExcludedLanInterfaceName(iface) }.map { it.second }
        }
    }

    /**
     * Classifies IPv6 Dual-Stack presence and detects potential IPv6 bypass leak when IPv4-only DPI Shield is ON.
     */
    fun classifyIpv6DualStack(globalIpv6Addrs: List<String>, vpnRunning: Boolean): Pair<Boolean, String> {
        val validGlobal = globalIpv6Addrs
            .map { it.trim().substringBefore("%").lowercase() }
            .filter { addr ->
                addr.contains(":") &&
                    !addr.startsWith("fe80:") &&
                    !addr.startsWith("::1") &&
                    !addr.startsWith("fc") &&
                    !addr.startsWith("fd") &&
                    addr != "::"
            }
        val active = validGlobal.isNotEmpty()
        val warning = if (active && vpnRunning) {
            "Phát hiện địa chỉ IPv6 toàn cục (${validGlobal.first()}) song song khi DPI Shield đang lọc IPv4 — lưu lượng IPv6 có thể đi thẳng không qua bộ lọc IPv4!"
        } else ""
        return active to warning
    }

    /**
     * Mathematically isolates whether slowness/drops originate in Local Wi-Fi/Router, ISP WAN, DNS, or Offline.
     */
    fun classifyBottleneck(
        isCellular: Boolean,
        gatewayLatency: LayerLatencyMetric,
        cloudflareLatency: LayerLatencyMetric,
        googleLatency: LayerLatencyMetric,
        localDnsLookupMs: Long,
        cloudflareDnsLookupMs: Long,
        dnsHijack: Boolean
    ): Pair<BottleneckOrigin, String> {
        val wanBothDead = cloudflareLatency.sent > 0 && cloudflareLatency.lossPercent >= 99.0 &&
            (googleLatency.sent == 0 || googleLatency.lossPercent >= 99.0)
        if (wanBothDead) {
            return if (!isCellular && gatewayLatency.sent > 0 && gatewayLatency.lossPercent < 50.0) {
                BottleneckOrigin.WAN_OFFLINE to "Cục phát Wi-Fi vẫn phản hồi (${fmtMs(gatewayLatency.avgMs)}) nhưng đường truyền ra Internet đã mất tín hiệu hoàn toàn."
            } else {
                BottleneckOrigin.WAN_OFFLINE to "Không thể kết nối ra Internet (1.1.1.1 và 8.8.8.8 đều không phản hồi)."
            }
        }

        if (!isCellular && gatewayLatency.sent > 0) {
            if (gatewayLatency.lossPercent >= 15.0 || gatewayLatency.avgMs >= 35.0 || gatewayLatency.jitterMs >= 20.0) {
                return BottleneckOrigin.WIFI_LOCAL_BOTTLENECK to
                    "Kết nối tới cục phát Wi-Fi trong nhà đã bị nghẽn/nhiễu (trễ ${fmtMs(gatewayLatency.avgMs)}, dao động ${fmtMs(gatewayLatency.jitterMs)}, mất gói ${fmtPct(gatewayLatency.lossPercent)})."
            }
        }

        if (dnsHijack) {
            return BottleneckOrigin.DNS_BOTTLENECK to
                "Hệ thống tên miền (DNS) đang bị chuyển hướng bất thường khi tra tên miền không tồn tại."
        }

        val localDnsWasQueried = localDnsLookupMs != -2L
        val wanHealthy = cloudflareLatency.sent > 0 && cloudflareLatency.avgMs in 0.1..65.0 && cloudflareLatency.lossPercent < 5.0
        if (wanHealthy && localDnsWasQueried && (localDnsLookupMs < 0 || localDnsLookupMs >= 220L) && cloudflareDnsLookupMs in 1L..120L) {
            return BottleneckOrigin.DNS_BOTTLENECK to
                "Đường truyền nhà mạng vẫn nhanh (${fmtMs(cloudflareLatency.avgMs)}), nhưng DNS đang phân giải quá chậm (${if (localDnsLookupMs < 0) "timeout" else "${localDnsLookupMs}ms"} so với 1.1.1.1 chỉ ${cloudflareDnsLookupMs}ms)."
        }

        if (cloudflareLatency.sent > 0 && (cloudflareLatency.lossPercent >= 10.0 || cloudflareLatency.avgMs >= 95.0 || cloudflareLatency.jitterMs >= 35.0)) {
            val gwNote = if (!isCellular && gatewayLatency.sent > 0 && gatewayLatency.avgMs > 0) {
                "Sóng Wi-Fi nội bộ rất tốt (${fmtMs(gatewayLatency.avgMs)}), nhưng "
            } else ""
            return BottleneckOrigin.ISP_WAN_BOTTLENECK to
                "${gwNote}đường truyền ra ngoài của nhà mạng đang trễ cao hoặc mất gói (1.1.1.1: avg ${fmtMs(cloudflareLatency.avgMs)}, jitter ${fmtMs(cloudflareLatency.jitterMs)}, loss ${fmtPct(cloudflareLatency.lossPercent)})."
        }

        val detail = buildString {
            if (!isCellular && gatewayLatency.avgMs > 0) append("Wi-Fi nội bộ ${fmtMs(gatewayLatency.avgMs)}")
            if (cloudflareLatency.avgMs > 0) {
                if (isNotEmpty()) append(" • ")
                append("Internet ${fmtMs(cloudflareLatency.avgMs)}")
            }
            if (localDnsLookupMs > 0) {
                if (isNotEmpty()) append(" • ")
                append("DNS ${localDnsLookupMs}ms")
            }
        }.ifBlank { "Các lớp kết nối phản hồi tốt" }
        return BottleneckOrigin.HEALTHY to detail
    }

    /**
     * Classifies Double NAT and RFC 6598 CGNAT (100.64.0.0/10) from the first 1..4 traceroute hops.
     */
    fun classifyNatPath(
        hops: List<WanMonitorEngine.TracerouteHop>,
        publicWanIp: String = ""
    ): Triple<Boolean, Boolean, String> {
        val validHops = hops.filter { it.hopIp != "*" && NetworkContextManager.isValidIpv4(it.hopIp) }
        if (validHops.isEmpty()) return Triple(false, false, "")

        val privateHops = validHops.filter { PacketCodec.isPrivateOrLanIp(it.hopIp) }
        val cgnatHops = validHops.filter { isCgnatIp(it.hopIp) }

        val doubleNat = privateHops.size >= 2
        val cgnat = cgnatHops.isNotEmpty() || isCgnatIp(publicWanIp)
        val pathStr = validHops.joinToString(" -> ") { "H${it.ttl}:${it.hopIp}" }
        val note = when {
            doubleNat && cgnat -> "Double NAT (${privateHops.joinToString(" -> ") { it.hopIp }}) + CGNAT ISP ($pathStr)"
            doubleNat -> "Double NAT qua ${privateHops.size} lớp router nội bộ ($pathStr)"
            cgnat -> "Nhà mạng dùng CGNAT 100.64.x.x ($pathStr)"
            else -> "1 lớp NAT chuẩn ($pathStr)"
        }
        return Triple(doubleNat, cgnat, note)
    }

    fun isCgnatIp(ip: String): Boolean {
        val parts = ip.trim().split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        return a == 100 && b in 64..127
    }

    fun inferRouterBrandAndModel(
        httpTitle: String,
        httpServer: String,
        authRealm: String,
        tlsCn: String,
        tlsOrg: String,
        sshBanner: String,
        snmpDescr: String,
        openPorts: List<Int>
    ): Pair<String, String> {
        val all = listOf(httpTitle, httpServer, authRealm, tlsCn, tlsOrg, sshBanner, snmpDescr).joinToString(" ")
        val lower = all.lowercase()

        // Extract specific modem/router model tokens seen in Vietnam & enterprise networks (preserving - and + suffixes!)
        val modelRegexes = listOf(
            Regex("""\b(iGate\s*GW[\w-]+|GW040[\w-]*|GW020[\w-]*|EW12[\w-]*)""", RegexOption.IGNORE_CASE),
            Regex("""\b(RB\d{3,4}[\w+-]*|CCR\d{4}[\w+-]*|CRS\d{3}[\w+-]*|hAP\s*[\w+-]+|hEX\s*[\w+-]*)""", RegexOption.IGNORE_CASE),
            Regex("""\b(F670[\w-]*|F660[\w-]*|F609[\w-]*|H646[\w-]*|ZXHN\s*[\w-]+)""", RegexOption.IGNORE_CASE),
            Regex("""\b(G-97RG[\w-]*|AX3000[\w-]*|AC1000[\w-]*|Archer\s*[\w-]+|Deco\s*[\w-]+|TL-[\w-]+|EAP\d+[\w-]*|ER\d+[\w-]*)""", RegexOption.IGNORE_CASE),
            Regex("""\b(Vigor\s*\d+[\w-]*|HG\d{3,4}[\w-]*|EG\d{3,4}[\w-]*|RT-[\w-]+|UniFi\s*[\w-]+|RG-[\w-]+)""", RegexOption.IGNORE_CASE)
        )
        val extractedModel = modelRegexes.firstNotNullOfOrNull { it.find(all)?.value?.trim() }.orEmpty()

        val vendor = when {
            lower.contains("mikrotik") || lower.contains("routeros") || lower.contains("rosssh") || 8291 in openPorts -> "MikroTik"
            lower.contains("igate") || lower.contains("vnpt") -> "VNPT Technology"
            lower.contains("zte") || lower.contains("zxhn") || lower.contains("f670") || lower.contains("f660") -> "ZTE (Viettel/ISP)"
            lower.contains("huawei") || lower.contains("hg8") || lower.contains("eg8") -> "Huawei"
            lower.contains("tp-link") || lower.contains("tplink") || lower.contains("archer") || lower.contains("omada") || lower.contains("tl-") -> "TP-Link"
            lower.contains("unifi") || lower.contains("ubiquiti") || lower.contains("ubnt") -> "Ubiquiti UniFi"
            lower.contains("draytek") || lower.contains("vigor") -> "DrayTek"
            lower.contains("openwrt") || lower.contains("luci") -> "OpenWrt"
            lower.contains("asus") -> "ASUS"
            lower.contains("ruijie") || lower.contains("reyee") -> "Ruijie Reyee"
            lower.contains("aruba") -> "Aruba"
            lower.contains("cisco") -> "Cisco"
            lower.contains("tenda") -> "Tenda"
            lower.contains("totolink") -> "TOTOLINK"
            lower.contains("xiaomi") || lower.contains("miwifi") -> "Xiaomi Router"
            lower.contains("pfsense") || lower.contains("opnsense") -> "pfSense / OPNsense"
            lower.contains("fpt") || lower.contains("g-97rg") -> "FPT Modem"
            else -> ""
        }

        val finalModel = when {
            extractedModel.isNotBlank() && vendor.isNotBlank() && !extractedModel.contains(vendor, ignoreCase = true) ->
                "$vendor $extractedModel"
            extractedModel.isNotBlank() -> extractedModel
            vendor.isNotBlank() -> vendor
            else -> ""
        }
        return vendor to finalModel
    }

    fun computeWifiContentionScore(
        localNet: LocalNetworkSnapshot,
        wifiScan: WifiScanSnapshot
    ): Pair<Int, String> {
        if (!localNet.transportType.equals("WI-FI", ignoreCase = true)) return 0 to ""
        val aps = wifiScan.accessPoints
        if (aps.isEmpty()) {
            val weakPenalty = if (localNet.rssiDbm in -120..-76) 55 else 0
            val note = if (weakPenalty > 0) "Tín hiệu Wi-Fi yếu (${localNet.rssiDbm} dBm)" else ""
            return weakPenalty to note
        }
        val currentAp = aps.firstOrNull { it.isCurrentAp }
            ?: aps.firstOrNull { localNet.wifiBssid.isNotBlank() && it.bssid.equals(localNet.wifiBssid, ignoreCase = true) }
            ?: aps.firstOrNull { localNet.wifiSsid.isNotBlank() && it.ssid.equals(localNet.wifiSsid, ignoreCase = true) }

        val (derivedBand, derivedCh) = WifiSpectrumAnalyzer.frequencyToBandAndChannel(localNet.frequencyMhz)
        val curBand = currentAp?.band ?: derivedBand.takeIf { it != "Khác" } ?: "2.4 GHz"
        val curCh = currentAp?.channel ?: derivedCh
        val rssi = currentAp?.rssiDbm ?: localNet.rssiDbm

        val sameBandAps = aps.filter { it.band == curBand && it.bssid != currentAp?.bssid }
        val overlapping = sameBandAps.count { other ->
            if (currentAp != null && currentAp.frequencyMhz > 0 && other.frequencyMhz > 0) {
                WifiSpectrumAnalyzer.intervalsOverlap(
                    WifiSpectrumAnalyzer.rfSpectrumIntervals(currentAp),
                    WifiSpectrumAnalyzer.rfSpectrumIntervals(other)
                )
            } else if (curBand == "2.4 GHz") {
                abs(other.channel - curCh) <= 3
            } else {
                other.channel == curCh
            }
        }

        var score = 0
        score += (overlapping * 14).coerceAtMost(60)
        if (rssi in -120..-78) score += 30
        else if (rssi in -77..-70) score += 15
        if (currentAp?.isInsecure == true) score += 15
        score = score.coerceIn(0, 100)

        val recCh = if (curBand == "2.4 GHz") wifiScan.recommended24Channel else wifiScan.recommended5Channel
        val note = buildString {
            append("Băng tần $curBand kênh $curCh")
            if (rssi < 0) append(" (${rssi}dBm)")
            append(" • $overlapping Wi-Fi xung quanh trùng/kề kênh")
            if (overlapping >= 3 && recCh != curCh) append(" → nên chuyển sang kênh $recCh")
        }
        return score to note
    }

    // ==================== LOW-LEVEL WIRE PROBES ====================

    private suspend fun burstPingMetric(label: String, host: String, bursts: Int): LayerLatencyMetric {
        val samples = mutableListOf<Long>()
        var lost = 0
        repeat(bursts) {
            val rtt = WanMonitorEngine.pingOnce(host, timeoutSec = 1)
            if (rtt >= 0) samples += rtt else lost++
        }
        val avg = if (samples.isEmpty()) -1.0 else samples.average()
        val jitter = if (samples.size >= 2) {
            samples.zipWithNext { a, b -> abs(a - b) }.average()
        } else 0.0
        return LayerLatencyMetric(
            label = label,
            host = host,
            sent = bursts,
            lost = lost,
            avgMs = avg,
            minMs = samples.minOrNull() ?: -1L,
            maxMs = samples.maxOrNull() ?: -1L,
            jitterMs = jitter
        )
    }

    private data class DnsAuditOutcome(
        val localDnsMs: Long,
        val cloudflareDnsMs: Long,
        val hijackSuspected: Boolean,
        val hijackDetail: String
    )

    private fun benchmarkAndAuditDns(localDnsIp: String): DnsAuditOutcome {
        val localMs = if (NetworkContextManager.isValidIpv4(localDnsIp)) {
            measureRawDnsAQuery(localDnsIp, "cloudflare.com")
        } else -2L // -2L = localDns not applicable / not queried (distinct from -1L timeout)
        val cfMs = measureRawDnsAQuery("1.1.1.1", "cloudflare.com")

        // NXDOMAIN Sinkhole / Hijack trap against local DNS
        var hijack = false
        var hijackDetail = ""
        if (NetworkContextManager.isValidIpv4(localDnsIp)) {
            val probeDomain = "ns-nx-${(System.nanoTime() and 0xFFFFFFL).toString(16)}.invalid"
            val ansIps = queryRawDnsAnswers(localDnsIp, probeDomain)
            if (ansIps.isNotEmpty()) {
                hijack = true
                hijackDetail = "DNS $localDnsIp trả về IP giả ${ansIps.joinToString()} cho tên miền không tồn tại '$probeDomain'"
            }
        }
        return DnsAuditOutcome(localMs, cfMs, hijack, hijackDetail)
    }

    private fun measureRawDnsAQuery(serverIp: String, domain: String): Long {
        return runCatching {
            val txId = Random.nextInt(1, 65535)
            val query = DnsWhoisSubnetTools.buildDnsQueryPacket(domain, 1, txId)
            val serverAddr = InetAddress.getByName(serverIp)
            val t0 = System.nanoTime()
            DatagramSocket().use { sock ->
                sock.send(DatagramPacket(query, query.size, serverAddr, 53))
                val buf = ByteArray(512)
                val deadlineNs = System.nanoTime() + 1_500_000_000L
                while (System.nanoTime() < deadlineNs) {
                    val remMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt().coerceAtLeast(1)
                    sock.soTimeout = remMs
                    val dp = DatagramPacket(buf, buf.size)
                    sock.receive(dp)
                    if (dp.address != serverAddr || dp.length < 12) continue
                    val parsed = DpiInspector.parseDnsPacket(dp.data.copyOf(dp.length)) ?: continue
                    if (parsed.isResponse && parsed.transactionId == txId) {
                        return@use ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    }
                }
                -1L
            }
        }.getOrDefault(-1L)
    }

    private fun queryRawDnsAnswers(serverIp: String, domain: String): List<String> {
        return runCatching {
            val txId = Random.nextInt(1, 65535)
            val query = DnsWhoisSubnetTools.buildDnsQueryPacket(domain, 1, txId)
            val serverAddr = InetAddress.getByName(serverIp)
            DatagramSocket().use { sock ->
                sock.send(DatagramPacket(query, query.size, serverAddr, 53))
                val buf = ByteArray(512)
                val deadlineNs = System.nanoTime() + 1_500_000_000L
                while (System.nanoTime() < deadlineNs) {
                    val remMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt().coerceAtLeast(1)
                    sock.soTimeout = remMs
                    val dp = DatagramPacket(buf, buf.size)
                    sock.receive(dp)
                    if (dp.address != serverAddr || dp.length < 12) continue
                    val parsed = DpiInspector.parseDnsPacket(dp.data.copyOf(dp.length)) ?: continue
                    if (parsed.isResponse && parsed.transactionId == txId) {
                        return@use parsed.answerIps
                    }
                }
                emptyList()
            }
        }.getOrDefault(emptyList())
    }

    private fun probeUnicastUpnp1900(ip: String): Boolean = runCatching {
        DatagramSocket().use { sock ->
            sock.soTimeout = 320
            val payload = (
                "M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\n" +
                    "MX: 1\r\n" +
                    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
                ).toByteArray(Charsets.US_ASCII)
            sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(ip), 1900))
            val buf = ByteArray(512)
            val dp = DatagramPacket(buf, buf.size)
            sock.receive(dp)
            dp.length > 0 && String(dp.data, 0, dp.length, Charsets.ISO_8859_1).contains("HTTP/", ignoreCase = true)
        }
    }.getOrDefault(false)

    private suspend fun probeBufferbloatLoadedRtt(): Double = withContext(Dispatchers.IO) {
        val samples = CopyOnWriteArrayList<Long>()
        val connRef = java.util.concurrent.atomic.AtomicReference<HttpURLConnection?>(null)
        withTimeoutOrNull(5500L) {
            coroutineScope {
                val loadJob = async {
                    runCatching {
                        val conn = (URL("https://speed.cloudflare.com/__down?bytes=10000000").openConnection() as HttpURLConnection).apply {
                            connectTimeout = 2000
                            readTimeout = 3000
                            requestMethod = "GET"
                            setRequestProperty("User-Agent", "NetSentinelOS/2.5")
                        }
                        connRef.set(conn)
                        try {
                            val buf = ByteArray(16 * 1024)
                            var total = 0
                            conn.inputStream.use { inp ->
                                while (kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]?.isActive == true && total < 10_000_000) {
                                    val n = inp.read(buf)
                                    if (n <= 0) break
                                    total += n
                                }
                            }
                        } finally {
                            connRef.compareAndSet(conn, null)
                            conn.disconnect()
                        }
                    }
                }
                // Brief ramp-up so TCP congestion window fills link before sampling loaded RTT
                kotlinx.coroutines.delay(250L)
                repeat(3) {
                    val rtt = WanMonitorEngine.pingOnce("1.1.1.1", timeoutSec = 1)
                    if (rtt >= 0) samples += rtt
                }
                // Disconnect active stream BEFORE cancel so slow links don't block coroutineScope!
                runCatching { connRef.getAndSet(null)?.disconnect() }
                loadJob.cancel()
            }
        }
        runCatching { connRef.getAndSet(null)?.disconnect() }
        if (samples.isEmpty()) -1.0 else samples.average()
    }

    private fun probePathMtu(): Pair<Boolean, String> {
        fun pingDf(payloadSize: Int): Boolean = runCatching {
            val proc = ProcessBuilder("/system/bin/ping", "-n", "-c", "1", "-M", "do", "-s", payloadSize.toString(), "-W", "1", "1.1.1.1")
                .redirectErrorStream(true)
                .start()
            runCatching { proc.outputStream.close() }
            try {
                val finished = proc.waitFor(1500, TimeUnit.MILLISECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                    false
                } else {
                    runCatching { proc.inputStream.readBytes() }
                    proc.exitValue() == 0
                }
            } finally {
                runCatching { proc.inputStream.close() }
                runCatching { proc.outputStream.close() }
                runCatching { proc.errorStream.close() }
                proc.destroy()
            }
        }.getOrDefault(false)

        if (pingDf(1472)) return classifyPathMtu(mtu1472Ok = true, mtu1300Ok = true, mtu1464Ok = true)
        if (pingDf(1464)) return classifyPathMtu(mtu1472Ok = false, mtu1300Ok = true, mtu1464Ok = true)
        val ok1300 = pingDf(1300)
        return classifyPathMtu(mtu1472Ok = false, mtu1300Ok = ok1300, mtu1464Ok = false)
    }

    private fun probeIpv6DualStack(vpnRunning: Boolean, activeInterfaceName: String = ""): Pair<Boolean, String> {
        val entries = runCatching {
            val out = mutableListOf<Pair<String, String>>()
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching out
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val inetAddrs = iface.inetAddresses
                while (inetAddrs.hasMoreElements()) {
                    val addr = inetAddrs.nextElement()
                    if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress && !addr.isSiteLocalAddress) {
                        addr.hostAddress?.let { out += iface.name to it }
                    }
                }
            }
            out
        }.getOrDefault(emptyList())
        val filteredAddrs = filterIpv6Interfaces(entries, activeInterfaceName)
        return classifyIpv6DualStack(filteredAddrs, vpnRunning)
    }

    private suspend fun probeNatPathHops(): List<WanMonitorEngine.TracerouteHop> {
        return runCatching {
            WanMonitorEngine.runTraceroute("1.1.1.1", maxHops = 4) {}
        }.getOrDefault(emptyList())
    }

    private fun probeCaptivePortalAndHttps(): Pair<Boolean, Long> {
        val captive = runCatching {
            val conn = (URL("http://connectivitycheck.gstatic.com/generate_204").openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 2000
                readTimeout = 2000
                requestMethod = "GET"
            }
            try {
                val code = conn.responseCode
                code in setOf(200, 301, 302, 303, 307, 308)
            } finally {
                conn.disconnect()
            }
        }.getOrDefault(false)

        val tlsMs = runCatching {
            val t0 = System.nanoTime()
            val ctx = SSLContext.getInstance("TLS").apply { init(null, null, SecureRandom()) }
            val sock = ctx.socketFactory.createSocket() as SSLSocket
            sock.use { s ->
                runCatching {
                    val params = s.sslParameters
                    params.serverNames = listOf(SNIHostName("cloudflare.com"))
                    s.sslParameters = params
                }
                s.connect(InetSocketAddress("1.1.1.1", 443), 2500)
                s.soTimeout = 2500
                s.startHandshake()
                ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            }
        }.getOrDefault(-1L)

        return captive to tlsMs
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
    private data class Octet<A, B, C, D, E, F, G, H>(
        val a: A, val b: B, val c: C, val d: D, val e: E, val f: F, val g: G, val h: H
    )

    private fun probeGatewayTlsThumbprint(ip: String, port: Int): Quad<String, String, String, Boolean>? {
        return runCatching {
            val tm = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
            val sock = ctx.socketFactory.createSocket() as SSLSocket
            sock.use { s ->
                s.connect(InetSocketAddress(ip, port), 450)
                s.soTimeout = 600
                s.startHandshake()
                val cert = s.session.peerCertificates.firstOrNull() as? X509Certificate ?: return@use null
                val cn = DeviceFingerprintEngine.extractDistinguishedField(cert.subjectX500Principal.name, "CN")
                val org = DeviceFingerprintEngine.extractDistinguishedField(cert.subjectX500Principal.name, "O")
                val sha = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                    .joinToString("") { "%02x".format(it) }.take(32)
                val selfSigned = cert.subjectX500Principal == cert.issuerX500Principal
                Quad(cn, org, sha, selfSigned)
            }
        }.getOrNull()
    }

    private fun selectHighValueAuditTargets(
        devices: List<NetworkDevice>,
        gatewayIp: String,
        localIp: String
    ): List<NetworkDevice> {
        val onlineOthers = devices.filter { it.isOnline && it.ip != localIp }
        val ranked = onlineOthers.sortedWith(
            compareByDescending<NetworkDevice> { it.ip == gatewayIp || it.isGateway }
                .thenByDescending { it.riskLevel.weight }
                .thenByDescending { !it.isTrusted }
                .thenByDescending {
                    it.category in setOf(
                        DeviceCategory.CAMERA_NVR,
                        DeviceCategory.SERVER_NAS,
                        DeviceCategory.SMART_TV_MEDIA,
                        DeviceCategory.MESH_NODE,
                        DeviceCategory.ROUTER,
                        DeviceCategory.MODEM
                    )
                }
        )
        return ranked.take(12)
    }

    private fun fmtMs(v: Double): String = if (v < 0) "timeout" else String.format(Locale.US, "%.0fms", v)
    private fun fmtPct(v: Double): String = String.format(Locale.US, "%.0f%%", v)
}
