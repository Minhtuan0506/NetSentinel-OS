package com.lanwan.sentinel.engine.lan

import android.content.Context
import android.net.wifi.WifiManager
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

/**
 * Deep Multi-Protocol Enterprise LAN Asset Discovery & Fingerprinting Engine (v1.6):
 * 1) Active IPv4 Subnet Sweep (ICMP + multi-port TCP probe covering Routers/Cameras/PCs/Printers/NAS/DBs)
 * 2) mDNS / Bonjour (224.0.0.251:5353) — Apple, Linux/Avahi, Printers, NAS, UniFi, Smart TVs
 * 3) SSDP / UPnP (239.255.255.250:1900) + UPnP XML Description Fetch (exact friendlyName/manufacturer/modelName!)
 * 4) WS-Discovery (239.255.255.250:3702) + ONVIF Scopes Parser (exact IP Camera name & hardware model!)
 * 5) ARP/Neighbor table + NetBIOS NBNS (UDP 137) + Reverse DNS
 * 6) Active Identity Probing per discovered host: HTTP <title>/Server/Auth, TLS Cert CN/Org, SSH/RTSP Banner, Fast SNMP sysName/sysDescr
 */
object LanDiscoveryEngine {

    @OptIn(ExperimentalCoroutinesApi::class)
    private val scanDispatcher = Dispatchers.IO.limitedParallelism(32)

    private val coreFastDiscoveryPorts = listOf(80, 443, 22, 445, 554, 3389, 8080, 8008, 7000, 9100)

    private val quickDiscoveryPorts = listOf(
        80, 443, 22, 554, 445, 3389, 8080, 8291, 8728, 8729, 8000, 8443, 5000, 5001, 8006, 9100,
        23, 21, 37777, 34567,
        // Smart TV, Cast/AirPlay, Streaming Boxes, Mesh & IoT ports (zero blind spots!)
        8001, 8008, 8009, 3000, 7000, 8060, 5555, 6466, 1883, 1400, 9197, 49152
    )

    private data class SsdpDiscoveryRecord(
        val summaries: MutableList<String> = mutableListOf(),
        var locationUrl: String = ""
    )

    private data class OnvifDiscoveryRecord(
        val xAddr: String,
        val name: String = "",
        val hardware: String = ""
    )

    suspend fun discoverSubnet(
        context: Context,
        snapshot: LocalNetworkSnapshot,
        onProgress: (Float, String) -> Unit
    ): List<NetworkDevice> = withContext(scanDispatcher) {
        if (!snapshot.isConnected || snapshot.localIp.isBlank()) {
            return@withContext emptyList()
        }

        val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val multicastLock = runCatching {
            wifiManager?.createMulticastLock("netsentinel_lan_scan")?.apply {
                setReferenceCounted(true)
                acquire()
            }
        }.getOrNull()

        try {
            onProgress(0.05f, "Khởi chạy multicast mDNS / SSDP / ONVIF WS-Discovery...")

            val mdnsNames = ConcurrentHashMap<String, MutableList<String>>()
            val ssdpRecords = ConcurrentHashMap<String, SsdpDiscoveryRecord>()
            val onvifRecords = ConcurrentHashMap<String, OnvifDiscoveryRecord>()
            val discoveredHosts = ConcurrentHashMap<String, HostProbeResult>()

            // Phase 1: Parallel multicast discovery (mDNS + SSDP + ONVIF) + Router SNMP ARP Harvest + Active IPv4 sweep (up to /22 -> 512 hosts!)
            val snmpArpMacs = ConcurrentHashMap<String, String>()
            coroutineScope {
                val mdnsJob = async { DeviceFingerprintEngine.probeMdns(mdnsNames) }
                val ssdpJob = async { probeSsdp(ssdpRecords) }
                val onvifJob = async { probeWsDiscoveryOnvif(onvifRecords) }
                val snmpArpJob = async {
                    if (snapshot.gatewayIp.isNotBlank()) {
                        val harvest = ActiveServiceExploitAuditor.harvestSnmpRouterTables(snapshot.gatewayIp, walkFullTables = true)
                        harvest.arpMacs.forEach { (ip, mac) -> snmpArpMacs[ip] = mac }
                    }
                }

                val targets = computeScanHosts(snapshot.localIp, snapshot.prefixLength, maxHosts = 512, gatewayIp = snapshot.gatewayIp)
                val semaphore = Semaphore(32)
                val total = targets.size.coerceAtLeast(1)
                val completed = AtomicInteger(0)

                val jobs = targets.map { ip ->
                    async {
                        semaphore.withPermit {
                            val probe = probeSingleHost(ip, ip == snapshot.localIp, ip == snapshot.gatewayIp)
                            if (probe != null) {
                                discoveredHosts[ip] = probe
                            }
                            val done = completed.incrementAndGet()
                            if (done % 12 == 0 || done == total) {
                                val pct = 0.08f + (done.toFloat() / total.toFloat()) * 0.54f
                                onProgress(pct, "Quét sâu LAN: $done/$total IP (${discoveredHosts.size} thiết bị)")
                            }
                        }
                    }
                }
                jobs.awaitAll()
                mdnsJob.await()
                ssdpJob.await()
                onvifJob.await()
                snmpArpJob.await()
            }

            onProgress(0.66f, "Đọc ARP/Kernel/SNMP Router & nhận diện sâu Model/OS/Lỗi từng thiết bị...")
            val arpTable = LinkedHashMap<String, String>().apply {
                putAll(LocalNetworkInfoProvider.readArpTable(allowRootProbe = false))
                // Fuse real MACs harvested straight from Router's SNMP ipNetToMedia table (bypasses Android 11+ ARP block!)
                snmpArpMacs.forEach { (ip, mac) -> if (mac.isNotBlank()) putIfAbsent(ip, mac) }
            }
            val effectivePrefix = snapshot.prefixLength.coerceIn(8, 30)

            // Merge ONLY IPs belonging to the CURRENT LAN subnet (prevents stale kernel ARP entries from previous Wi-Fi bleeding in!)
            (arpTable.keys + mdnsNames.keys + ssdpRecords.keys + onvifRecords.keys + listOfNotNull(
                snapshot.gatewayIp.takeIf { it.isNotBlank() },
                snapshot.localIp.takeIf { it.isNotBlank() }
            )).distinct().forEach { ip ->
                val belongsToCurrentLan = ip == snapshot.gatewayIp || ip == snapshot.localIp ||
                    NetworkContextManager.isSameSubnet(ip, snapshot.localIp, effectivePrefix)
                if (!discoveredHosts.containsKey(ip) && belongsToCurrentLan && NetworkContextManager.isValidIpv4(ip)) {
                    discoveredHosts[ip] = HostProbeResult(
                        ip = ip,
                        rttMs = if (ip == snapshot.localIp) 0L else -1L,
                        openPorts = emptyList(),
                        hostname = "",
                        netbiosMac = ""
                    )
                }
            }

            // Phase 2: Deep Multi-Protocol Fingerprinting on every discovered device concurrently
            val totalHosts = discoveredHosts.size.coerceAtLeast(1)
            val fingerprinted = AtomicInteger(0)

            val devices = coroutineScope {
                val sem = Semaphore(16)
                discoveredHosts.values.map { host ->
                    async {
                        sem.withPermit {
                            val isGw = host.ip == snapshot.gatewayIp
                            val isSelf = host.ip == snapshot.localIp
                            val openPortNumbers = host.openPorts.map { it.port }.toSet()

                            // NetBIOS + bounded UDP PTR rDNS (never blocks Dispatchers.IO on slow getnameinfo!)
                            val nb = if (!isSelf) queryNetBios(host.ip) else null
                            val mac = arpTable[host.ip].orEmpty().ifBlank { nb?.second.orEmpty() }
                            val dnsForPtr = snapshot.dnsServers.firstOrNull { NetworkContextManager.isValidIpv4(it) }
                                ?: snapshot.gatewayIp.takeIf { NetworkContextManager.isValidIpv4(it) }.orEmpty()
                            val rdns = if (!isSelf && dnsForPtr.isNotBlank()) {
                                withTimeoutOrNull(350L) {
                                    queryReverseDnsPtr(host.ip, dnsForPtr, timeoutMs = 300)
                                }.orEmpty()
                            } else ""

                            // UPnP XML description fetch (if SSDP LOCATION present)
                            val ssdpRec = ssdpRecords[host.ip]
                            val upnpMeta = ssdpRec?.locationUrl?.takeIf { it.isNotBlank() }?.let {
                                DeviceFingerprintEngine.fetchUpnpDeviceXml(it)
                            }

                            // Active Banner & TLS Certificate Fingerprinting (strictly for open ports)
                            val httpPort = listOf(80, 8080, 8000, 5000).firstOrNull { it in openPortNumbers }
                            val httpId = if (!isSelf && httpPort != null) {
                                DeviceFingerprintEngine.probeHttpIdentity(host.ip, httpPort)
                            } else null

                            val tlsPort = listOf(443, 8443, 8006, 5001).firstOrNull { it in openPortNumbers }
                            val tlsId = if (!isSelf && tlsPort != null) {
                                DeviceFingerprintEngine.probeTlsCertificateIdentity(host.ip, tlsPort)
                            } else null

                            val sshBanner = if (!isSelf && 22 in openPortNumbers) {
                                DeviceFingerprintEngine.probeTextServiceBanner(host.ip, 22)
                            } else ""

                            val rtspBanner = if (!isSelf && 554 in openPortNumbers) {
                                DeviceFingerprintEngine.probeTextServiceBanner(host.ip, 554)
                            } else ""

                            // Active Smart TV / Streaming Box / Cast / AirPlay identity probe (Samsung, LG, Android TV, Roku, Apple TV)
                            val preTvHintText = listOfNotNull(
                                nb?.first,
                                rdns,
                                sshBanner,
                                httpId?.serverHeader,
                                httpId?.title,
                                mdnsNames[host.ip]?.joinToString(" ")
                            ).joinToString(" ")
                            val isLikelyWorkstation = 22 in openPortNumbers || 445 in openPortNumbers || 3389 in openPortNumbers ||
                                sshBanner.isNotBlank() ||
                                DeviceFingerprintEngine.looksLikeWorkstationHint(preTvHintText)
                            val smartTvId = if (!isSelf && openPortNumbers.any { it in setOf(8001, 8008, 8060, 7000, 3000, 3001, 6466, 6467) }) {
                                DeviceFingerprintEngine.probeSmartTvIdentity(
                                    host.ip,
                                    openPortNumbers,
                                    isLikelyWorkstation = isLikelyWorkstation
                                )
                            } else null

                            // Fast SNMPv2c identity probe (for gateways, infra, printers, or devices without clear identity)
                            val snmpId = if (!isSelf && (isGw || 9100 in openPortNumbers || 22 in openPortNumbers || 8291 in openPortNumbers || openPortNumbers.isEmpty())) {
                                DeviceFingerprintEngine.probeSnmpQuickIdentity(host.ip)
                            } else null

                            val onvifRec = onvifRecords[host.ip]
                            val baseServices = mutableListOf<String>()
                            ssdpRec?.summaries?.let { baseServices += it }
                            if (onvifRec != null) baseServices += "ONVIF Camera (${onvifRec.xAddr})"
                            if (nb != null && nb.first.isNotBlank()) baseServices += "NetBIOS: ${nb.first}"

                            // Attach observed banners directly to the open PortFindings!
                            val enrichedPorts = host.openPorts.map { pf ->
                                when {
                                    pf.port == httpPort && httpId != null -> {
                                        val b = listOfNotNull(
                                            httpId.serverHeader.takeIf { it.isNotBlank() },
                                            httpId.title.takeIf { it.isNotBlank() }?.let { "Title: $it" }
                                        ).joinToString(" | ")
                                        val extraRisk = if (httpId.usesCleartextBasicAuth) RiskLevel.HIGH else pf.risk
                                        pf.copy(banner = b.ifBlank { pf.banner }, risk = extraRisk)
                                    }
                                    pf.port == tlsPort && tlsId != null -> {
                                        val b = listOf(tlsId.commonName, tlsId.organization).filter { it.isNotBlank() }.joinToString(" / ")
                                        pf.copy(banner = if (b.isNotBlank()) "Cert: $b" else pf.banner)
                                    }
                                    pf.port == 22 && sshBanner.isNotBlank() -> pf.copy(banner = sshBanner)
                                    pf.port == 554 && rtspBanner.isNotBlank() -> {
                                        val unauth = DeviceFingerprintEngine.isConfirmedUnauthRtspBanner(rtspBanner)
                                        pf.copy(banner = rtspBanner, risk = if (unauth) RiskLevel.CRITICAL else pf.risk)
                                    }
                                    else -> pf
                                }
                            }

                            val synthesized = DeviceFingerprintEngine.synthesizeIdentity(
                                ip = host.ip,
                                mac = mac,
                                isGateway = isGw,
                                isLocalDevice = isSelf,
                                netbiosName = nb?.first.orEmpty().ifBlank { host.hostname },
                                rdnsName = rdns,
                                mdnsTokens = mdnsNames[host.ip].orEmpty().distinct(),
                                upnpMeta = upnpMeta,
                                onvifName = onvifRec?.name.orEmpty(),
                                onvifHardware = onvifRec?.hardware.orEmpty(),
                                httpIdentity = httpId,
                                tlsIdentity = tlsId,
                                sshBanner = sshBanner,
                                rtspBanner = rtspBanner,
                                snmpIdentity = snmpId,
                                openPorts = enrichedPorts,
                                baseServices = baseServices,
                                smartTvIdentity = smartTvId
                            )

                            val webPort = when {
                                443 in openPortNumbers -> 443
                                80 in openPortNumbers -> 80
                                8080 in openPortNumbers -> 8080
                                8443 in openPortNumbers -> 8443
                                8000 in openPortNumbers -> 8000
                                8006 in openPortNumbers -> 8006
                                5001 in openPortNumbers -> 5001
                                5000 in openPortNumbers -> 5000
                                isGw -> 80
                                else -> null
                            }

                            val rtsp = if (554 in openPortNumbers || synthesized.category == DeviceCategory.CAMERA_NVR) {
                                "rtsp://${host.ip}:554/stream1"
                            } else ""

                            val (portRisk, portReasons) = PortVulnerabilityScanner.evaluateDeviceRisk(enrichedPorts)
                            val finalReasons = (synthesized.detectedFaults + portReasons).distinct()
                            val finalRisk = when {
                                synthesized.detectedFaults.any { it.contains("NGUY HIỂM") || it.contains("không yêu cầu xác thực") } -> RiskLevel.CRITICAL
                                synthesized.detectedFaults.isNotEmpty() && portRisk.weight < RiskLevel.MEDIUM.weight -> RiskLevel.MEDIUM
                                else -> portRisk
                            }

                            val fpDone = fingerprinted.incrementAndGet()
                            val pct = 0.68f + (fpDone.toFloat() / totalHosts.toFloat()) * 0.30f
                            onProgress(pct, "Nhận diện sâu $fpDone/$totalHosts: ${synthesized.hostname.ifBlank { synthesized.modelName.ifBlank { host.ip } }}")

                            NetworkDevice(
                                ip = host.ip,
                                mac = mac,
                                hostname = synthesized.hostname,
                                vendor = synthesized.vendor,
                                category = synthesized.category,
                                isOnline = true,
                                isGateway = isGw,
                                isLocalDevice = isSelf,
                                rttMs = host.rttMs,
                                openPorts = enrichedPorts,
                                discoveredServices = (baseServices + synthesized.extraServices).distinct(),
                                modelName = synthesized.modelName,
                                osHint = synthesized.osHint,
                                fingerprintSource = synthesized.fingerprintSource,
                                detectedFaults = synthesized.detectedFaults,
                                riskLevel = finalRisk,
                                riskReasons = finalReasons,
                                webAdminPort = webPort,
                                rtspUrl = rtsp,
                                onvifEndpoint = onvifRec?.xAddr.orEmpty()
                            )
                        }
                    }
                }.awaitAll()
            }

            onProgress(1.0f, "Hoàn tất: nhận diện ${devices.size} thiết bị trên ${snapshot.subnetCidr}")
            devices
        } finally {
            runCatching { multicastLock?.release() }
        }
    }

    private data class HostProbeResult(
        val ip: String,
        val rttMs: Long,
        val openPorts: List<PortFinding>,
        val hostname: String,
        val netbiosMac: String
    )

    private fun probeSingleHost(ip: String, isSelf: Boolean, isGateway: Boolean): HostProbeResult? {
        if (isSelf) {
            return HostProbeResult(ip, 0L, emptyList(), "This Device (IT Console)", "")
        }

        val start = System.nanoTime()
        var reachable = false
        var bestRtt = -1L

        val reachableOk = runCatching {
            InetAddress.getByName(ip).isReachable(260)
        }.getOrDefault(false)
        if (reachableOk) {
            reachable = true
            bestRtt = ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1L)
        }

        // Fast TCP connect probe: if host failed ICMP isReachable, test core fast ports first so dead IPs fail fast;
        // once a core port responds, sweep the remaining quickDiscoveryPorts so live ICMP-blocking hosts have zero blind spots.
        val openPorts = mutableListOf<PortFinding>()
        val openPortSet = HashSet<Int>()
        if (isGateway || reachable) {
            for (port in quickDiscoveryPorts) {
                val t0 = System.nanoTime()
                if (tryTcpConnect(ip, port, 150)) {
                    val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    if (bestRtt < 0 || rtt < bestRtt) bestRtt = rtt
                    reachable = true
                    if (openPortSet.add(port)) {
                        openPorts += PortVulnerabilityScanner.classifyOpenPort(port, "")
                    }
                }
            }
        } else {
            for (port in coreFastDiscoveryPorts) {
                val t0 = System.nanoTime()
                if (tryTcpConnect(ip, port, 75)) {
                    val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    if (bestRtt < 0 || rtt < bestRtt) bestRtt = rtt
                    reachable = true
                    if (openPortSet.add(port)) {
                        openPorts += PortVulnerabilityScanner.classifyOpenPort(port, "")
                    }
                }
            }
            if (reachable) {
                for (port in quickDiscoveryPorts) {
                    if (port in openPortSet) continue
                    val t0 = System.nanoTime()
                    if (tryTcpConnect(ip, port, 120)) {
                        val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                        if (bestRtt < 0 || rtt < bestRtt) bestRtt = rtt
                        if (openPortSet.add(port)) {
                            openPorts += PortVulnerabilityScanner.classifyOpenPort(port, "")
                        }
                    }
                }
            }
        }

        if (!reachable) {
            // Send 1 lightweight UDP wake-up pulse to trigger kernel ARP/NDP neighbor entry for sleeping phones/TVs!
            runCatching {
                DatagramSocket().use { ds ->
                    val b = byteArrayOf(0)
                    ds.send(DatagramPacket(b, 1, InetAddress.getByName(ip), 5353))
                }
            }
            return null
        }
        return HostProbeResult(ip, bestRtt, openPorts, "", "")
    }

    private fun tryTcpConnect(ip: String, port: Int, timeoutMs: Int): Boolean {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Queries NetBIOS Name Service (UDP 137) NBSTAT request to get Windows/Samba hostname & MAC.
     */
    fun queryNetBios(ip: String): Pair<String, String>? {
        return try {
            val req = byteArrayOf(
                0xA2.toByte(), 0x48, 0x00, 0x00,
                0x00, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x20,
                0x43, 0x4B,
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x00,
                0x00, 0x21,
                0x00, 0x01
            )
            DatagramSocket().use { sock ->
                sock.soTimeout = 280
                val addr = InetAddress.getByName(ip)
                sock.send(DatagramPacket(req, req.size, addr, 137))
                val resp = ByteArray(1024)
                val dp = DatagramPacket(resp, resp.size)
                sock.receive(dp)
                if (dp.length < 57) return null

                val numNames = resp[56].toInt() and 0xFF
                var hostname = ""
                var offset = 57
                for (i in 0 until numNames) {
                    if (offset + 18 > dp.length) break
                    val name = String(resp, offset, 15, Charsets.US_ASCII).trim()
                    val suffix = resp[offset + 15].toInt() and 0xFF
                    val flags = ((resp[offset + 16].toInt() and 0xFF) shl 8) or (resp[offset + 17].toInt() and 0xFF)
                    val isGroup = (flags and 0x8000) != 0
                    if (!isGroup && suffix == 0x00 && name.isNotBlank() && hostname.isBlank()) {
                        hostname = name
                    }
                    offset += 18
                }
                var mac = ""
                if (offset + 6 <= dp.length) {
                    val m = (0..5).joinToString(":") { idx ->
                        String.format("%02X", resp[offset + idx].toInt() and 0xFF)
                    }
                    if (m != "00:00:00:00:00:00") mac = m
                }
                if (hostname.isNotBlank() || mac.isNotBlank()) hostname to mac else null
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Multi-target SSDP / UPnP / DIAL multicast discovery on 239.255.255.250:1900 —
     * explicitly queries ssdp:all, Smart TV DIAL (YouTube/Netflix/Tizen/webOS/Bravia/Android TV),
     * DLNA MediaRenderer, and InternetGatewayDevice/Mesh routers.
     */
    private fun probeSsdp(out: ConcurrentHashMap<String, SsdpDiscoveryRecord>) {
        runCatching {
            val searchTargets = listOf(
                "ssdp:all",
                "urn:dial-multiscreen-org:service:dial:1",
                "urn:schemas-upnp-org:device:MediaRenderer:1",
                "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
            )

            DatagramSocket().use { sock ->
                sock.soTimeout = 1100
                val group = InetAddress.getByName("239.255.255.250")
                for (st in searchTargets) {
                    val payload = (
                        "M-SEARCH * HTTP/1.1\r\n" +
                            "HOST: 239.255.255.250:1900\r\n" +
                            "MAN: \"ssdp:discover\"\r\n" +
                            "MX: 1\r\n" +
                            "ST: $st\r\n\r\n"
                        ).toByteArray(Charsets.US_ASCII)
                    sock.send(DatagramPacket(payload, payload.size, group, 1900))
                }
                val deadline = System.currentTimeMillis() + 1500L
                val buf = ByteArray(2048)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        sock.receive(dp)
                        val ip = dp.address.hostAddress.orEmpty()
                        val text = String(dp.data, 0, dp.length, Charsets.ISO_8859_1)
                        val server = Regex("(?i)^SERVER:\\s*(.+)$", RegexOption.MULTILINE)
                            .find(text)?.groupValues?.get(1)?.trim().orEmpty()
                        val loc = Regex("(?i)^LOCATION:\\s*(.+)$", RegexOption.MULTILINE)
                            .find(text)?.groupValues?.get(1)?.trim().orEmpty()
                        val summary = listOfNotNull(
                            server.takeIf { it.isNotBlank() }?.let { "UPnP: $it" },
                            loc.takeIf { it.isNotBlank() }?.let { "URL: $it" }
                        ).joinToString(" | ")
                        if (ip.isNotBlank()) {
                            val rec = out.computeIfAbsent(ip) { SsdpDiscoveryRecord() }
                            if (summary.isNotBlank() && rec.summaries.size < 4) rec.summaries.add(summary)
                            if (loc.isNotBlank() && rec.locationUrl.isBlank()) rec.locationUrl = loc
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
    }

    /**
     * WS-Discovery multicast SOAP probe on 239.255.255.250:3702 — extracts XAddr + exact ONVIF name/hardware scopes!
     */
    private fun probeWsDiscoveryOnvif(out: ConcurrentHashMap<String, OnvifDiscoveryRecord>) {
        runCatching {
            val uuid = UUID.randomUUID().toString()
            val probeXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
                            xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                            xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
                  <e:Header>
                    <w:MessageID>uuid:$uuid</w:MessageID>
                    <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
                    <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
                  </e:Header>
                  <e:Body>
                    <d:Probe>
                      <d:Types>dn:NetworkVideoTransmitter</d:Types>
                    </d:Probe>
                  </e:Body>
                </e:Envelope>
            """.trimIndent().toByteArray(Charsets.UTF_8)

            DatagramSocket().use { sock ->
                sock.soTimeout = 1200
                val group = InetAddress.getByName("239.255.255.250")
                sock.send(DatagramPacket(probeXml, probeXml.size, group, 3702))
                val deadline = System.currentTimeMillis() + 1500L
                val buf = ByteArray(8192)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        sock.receive(dp)
                        val ip = dp.address.hostAddress.orEmpty()
                        val xml = String(dp.data, 0, dp.length, Charsets.UTF_8)
                        val xAddr = extractOnvifXAddr(xml) ?: "http://$ip/onvif/device_service"
                        val (camName, camHw) = DeviceFingerprintEngine.extractOnvifScopeMetadata(xml)
                        if (ip.isNotBlank()) {
                            out[ip] = OnvifDiscoveryRecord(xAddr, camName, camHw)
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
    }

    fun extractOnvifXAddr(xml: String): String? {
        val m = Regex("<[^>]*XAddrs[^>]*>([^<]+)</[^>]*XAddrs>", RegexOption.IGNORE_CASE).find(xml)
        return m?.groupValues?.get(1)?.trim()?.split(Regex("\\s+"))?.firstOrNull { it.startsWith("http") }
    }

    private fun queryReverseDnsPtr(ip: String, dnsServer: String, timeoutMs: Int = 300): String {
        val bytes = PacketCodec.parseIpv4Bytes(ip) ?: return ""
        val arpaName = "${bytes[3].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[0].toInt() and 0xFF}.in-addr.arpa"
        return runCatching {
            val txId = Random.nextInt(1, 65535)
            val query = DnsWhoisSubnetTools.buildDnsQueryPacket(arpaName, 12, txId)
            val serverAddr = InetAddress.getByName(dnsServer)
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                sock.send(DatagramPacket(query, query.size, serverAddr, 53))
                val buf = ByteArray(512)
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                if (dp.address != serverAddr || dp.length < 12) return ""
                if (PacketCodec.readU16(buf, 0) != txId) return ""
                val res = DnsWhoisSubnetTools.parseDnsDigResponse(arpaName, "PTR", dnsServer, 1L, buf.copyOf(dp.length))
                res.answers.firstOrNull { it.type == "PTR" }?.value?.trim()?.takeIf { it != ip }.orEmpty()
            }
        }.getOrDefault("")
    }

    fun computeScanHosts(
        localIp: String,
        prefixLength: Int,
        maxHosts: Int = 512,
        gatewayIp: String = ""
    ): List<String> {
        val bytes = PacketCodec.parseIpv4Bytes(localIp) ?: return emptyList()
        val ipLong = ((bytes[0].toLong() and 0xFFL) shl 24) or
            ((bytes[1].toLong() and 0xFFL) shl 16) or
            ((bytes[2].toLong() and 0xFFL) shl 8) or
            (bytes[3].toLong() and 0xFFL)
        val realPrefix = prefixLength.coerceIn(8, 30)
        val realMask = (0xFFFFFFFFL shl (32 - realPrefix)) and 0xFFFFFFFFL
        val realNetwork = ipLong and realMask
        val realBroadcast = realNetwork or (realMask.inv() and 0xFFFFFFFFL)

        val effectivePrefix = prefixLength.coerceIn(22, 30)
        val mask = (0xFFFFFFFFL shl (32 - effectivePrefix)) and 0xFFFFFFFFL
        val network = ipLong and mask
        val broadcast = network or (mask.inv() and 0xFFFFFFFFL)
        val totalHosts = (broadcast - network - 1L).coerceAtLeast(0L)
        val result = LinkedHashSet<String>()

        // Always prioritize the active gateway first even on wide /8../22 subnets!
        val cleanGw = gatewayIp.trim()
        val gwBytes = if (cleanGw.isNotEmpty()) PacketCodec.parseIpv4Bytes(cleanGw) else null
        if (gwBytes != null && result.size < maxHosts) {
            result += cleanGw
        }

        if (totalHosts <= maxHosts.toLong() && realPrefix >= 22) {
            var curr = network + 1L
            while (curr < broadcast && result.size < maxHosts) {
                result += "${(curr ushr 24) and 0xFF}.${(curr ushr 16) and 0xFF}.${(curr ushr 8) and 0xFF}.${curr and 0xFF}"
                curr++
            }
        } else {
            // For large /8../22 enterprise subnets, cover gateway /24 block + local /24 block up to maxHosts!
            val localBlockStart = (ipLong and 0xFFFFFF00L) + 1L
            for (i in 0L until 254L) {
                if (result.size >= maxHosts) break
                val cur = localBlockStart + i
                if (cur in (realNetwork + 1L) until realBroadcast) {
                    result += "${(cur ushr 24) and 0xFF}.${(cur ushr 16) and 0xFF}.${(cur ushr 8) and 0xFF}.${cur and 0xFF}"
                }
            }
            if (gwBytes != null && result.size < maxHosts) {
                val gwLong = ((gwBytes[0].toLong() and 0xFFL) shl 24) or
                    ((gwBytes[1].toLong() and 0xFFL) shl 16) or
                    ((gwBytes[2].toLong() and 0xFFL) shl 8) or
                    (gwBytes[3].toLong() and 0xFFL)
                val gwBlockStart = (gwLong and 0xFFFFFF00L) + 1L
                for (i in 0L until 254L) {
                    if (result.size >= maxHosts) break
                    val cur = gwBlockStart + i
                    if (cur in (realNetwork + 1L) until realBroadcast) {
                        result += "${(cur ushr 24) and 0xFF}.${(cur ushr 16) and 0xFF}.${(cur ushr 8) and 0xFF}.${cur and 0xFF}"
                    }
                }
            }
            var curr = network + 1L
            while (curr < broadcast && result.size < maxHosts) {
                result += "${(curr ushr 24) and 0xFF}.${(curr ushr 16) and 0xFF}.${(curr ushr 8) and 0xFF}.${curr and 0xFF}"
                curr++
            }
        }
        return result.toList()
    }
}
