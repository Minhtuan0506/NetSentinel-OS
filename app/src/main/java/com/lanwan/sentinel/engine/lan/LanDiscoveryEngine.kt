package com.lanwan.sentinel.engine.lan

import android.content.Context
import android.net.wifi.WifiManager
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.mgmt.SshClientManager
import com.lanwan.sentinel.engine.wan.DnsWhoisSubnetTools
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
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
        80, 443, 22, 554, 445, 3389, 8080, 8291, 8728, 8729, 8000, 8443, 5000, 5001, 8006, 8899, 9100,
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
            val lanIf = findActiveLanMulticastInterface(snapshot.interfaceName)

            val gwRttMs = if (snapshot.gatewayIp.isNotBlank()) measureGatewayRttMs(snapshot.gatewayIp) else -1L
            val adaptiveTimeoutMs = computeAdaptiveConnectTimeoutMs(gwRttMs)

            // Phase 1: Parallel multicast discovery (mDNS + SSDP + ONVIF) + Router SNMP ARP + IPv6 NDP + Single-Selector NIO TCP sweep
            val snmpArpMacs = ConcurrentHashMap<String, String>()
            val ipv6NeighborsByMac = ConcurrentHashMap<String, List<String>>()
            coroutineScope {
                val mdnsJob = async { DeviceFingerprintEngine.probeMdns(mdnsNames, snapshot.interfaceName) }
                val ssdpJob = async { probeSsdp(ssdpRecords, lanIf) }
                val onvifJob = async { probeWsDiscoveryOnvif(onvifRecords, lanIf) }
                val ipv6NeighJob = async {
                    PrivilegedKernelBridge.readKernelIpv6Neighbors(allowRootProbe = false)
                        .forEach { (mac, ips) -> ipv6NeighborsByMac[mac] = ips }
                }
                val snmpArpJob = async {
                    if (snapshot.gatewayIp.isNotBlank()) {
                        val harvest = ActiveServiceExploitAuditor.harvestSnmpRouterTables(snapshot.gatewayIp, walkFullTables = true)
                        harvest.arpMacs.forEach { (ip, mac) -> snmpArpMacs[ip] = mac }
                    }
                }

                val targetLimit = if (snapshot.prefixLength <= 22) 1024 else 512
                val targets = computeScanHosts(snapshot.localIp, snapshot.prefixLength, maxHosts = targetLimit, gatewayIp = snapshot.gatewayIp)
                val total = targets.size.coerceAtLeast(1)

                val aliveRtt = ConcurrentHashMap<String, Long>()
                if (snapshot.localIp.isNotBlank()) {
                    aliveRtt[snapshot.localIp] = 0L
                }

                // Quick non-blocking Wave 1 across up to 192 concurrent sockets on a single Selector
                val wave1Targets = ArrayList<Pair<String, Int>>(targets.size * coreFastDiscoveryPorts.size)
                val fullScannedWave1 = HashSet<String>()
                for (ip in targets) {
                    if (ip == snapshot.localIp) continue
                    if (ip == snapshot.gatewayIp) {
                        fullScannedWave1 += ip
                        for (port in quickDiscoveryPorts) wave1Targets += ip to port
                    } else {
                        for (port in coreFastDiscoveryPorts) wave1Targets += ip to port
                    }
                }
                onProgress(0.12f, "Quét NIO Selector (192 sockets, ${adaptiveTimeoutMs}ms) ${targets.size} IP...")
                val wave1Open = probePortsNioSelector(
                    targets = wave1Targets,
                    maxConcurrent = MAX_NIO_CONCURRENT_SOCKETS,
                    connectTimeoutMs = adaptiveTimeoutMs
                ) { aliveIp, rttMs ->
                    aliveRtt.merge(aliveIp, rttMs) { a, b -> minOf(a, b) }
                }

                // Also probe ICMP reachability lightly for hosts that drop TCP RST (e.g. silent firewalls)
                val silentCandidates = targets.filter { it != snapshot.localIp && !aliveRtt.containsKey(it) && !wave1Open.containsKey(it) }
                val icmpSem = Semaphore(32)
                val doneCount = AtomicInteger(targets.size - silentCandidates.size)
                silentCandidates.map { ip ->
                    async {
                        icmpSem.withPermit {
                            val t0 = System.nanoTime()
                            val ok = runCatching { InetAddress.getByName(ip).isReachable(adaptiveTimeoutMs) }.getOrDefault(false)
                            if (ok) {
                                val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                                aliveRtt.merge(ip, rtt) { a, b -> minOf(a, b) }
                            }
                            val done = doneCount.incrementAndGet()
                            if (done % 24 == 0 || done == total) {
                                val pct = 0.16f + (done.toFloat() / total.toFloat()) * 0.28f
                                onProgress(pct, "Quét NIO LAN: $done/$total IP (${aliveRtt.size} phản hồi)")
                            }
                        }
                    }
                }.awaitAll()

                // Wave 2: sweep remaining quickDiscoveryPorts ONLY on live hosts discovered in Wave 1 / ICMP
                val wave2Targets = ArrayList<Pair<String, Int>>()
                val coreSet = coreFastDiscoveryPorts.toHashSet()
                for (ip in aliveRtt.keys) {
                    if (ip == snapshot.localIp || ip in fullScannedWave1) continue
                    for (port in quickDiscoveryPorts) {
                        if (port !in coreSet) wave2Targets += ip to port
                    }
                }
                onProgress(0.48f, "Quét sâu cổng dịch vụ trên ${aliveRtt.size} thiết bị sống...")
                val wave2Open = if (wave2Targets.isNotEmpty()) {
                    probePortsNioSelector(
                        targets = wave2Targets,
                        maxConcurrent = MAX_NIO_CONCURRENT_SOCKETS,
                        connectTimeoutMs = adaptiveTimeoutMs
                    )
                } else emptyMap()

                for (ip in targets) {
                    if (ip == snapshot.localIp) {
                        discoveredHosts[ip] = HostProbeResult(ip, 0L, emptyList(), "This Device (IT Console)", "")
                        continue
                    }
                    val hits = (wave1Open[ip].orEmpty() + wave2Open[ip].orEmpty())
                        .groupBy { it.first }
                        .map { (port, list) -> port to list.minOf { it.second } }
                    val rtt = listOfNotNull(
                        aliveRtt[ip],
                        hits.minOfOrNull { it.second }
                    ).minOrNull() ?: -1L
                    if (rtt >= 0L || hits.isNotEmpty()) {
                        val findings = hits.sortedBy { it.first }
                            .map { (p, _) -> PortVulnerabilityScanner.classifyOpenPort(p, "") }
                        discoveredHosts[ip] = HostProbeResult(ip, rtt, findings, "", "")
                    }
                }

                // Wake sleeping phones/TVs into kernel ARP/NDP neighbor cache using a single LAN-bound UDP socket
                val deadTargets = targets.filter { it != snapshot.localIp && !discoveredHosts.containsKey(it) }
                if (deadTargets.isNotEmpty()) {
                    runCatching {
                        openLanBoundMulticastSocket(lanIf).use { wakeSock ->
                            val pulse = byteArrayOf(0)
                            for (deadIp in deadTargets) {
                                runCatching {
                                    wakeSock.send(DatagramPacket(pulse, 1, InetAddress.getByName(deadIp), 5353))
                                }
                            }
                        }
                    }
                    // Allow kernel ARP/NDP neighbor resolution to settle cleanly before reading neighbor table
                    delay(150L)
                }

                mdnsJob.await()
                ssdpJob.await()
                onvifJob.await()
                ipv6NeighJob.await()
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
            val postNioDiscoveredIps = mutableListOf<String>()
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
                    if (ip != snapshot.localIp) {
                        postNioDiscoveredIps += ip
                    }
                }
            }

            // Probe open HTTP/TLS/ONVIF/management ports on post-NIO discovered hosts (ARP/mDNS/SSDP/ONVIF)
            // so hosts revealed late by neighbor wake or multicast still receive full port & service fingerprinting!
            if (postNioDiscoveredIps.isNotEmpty()) {
                val postTargets = ArrayList<Pair<String, Int>>(postNioDiscoveredIps.size * quickDiscoveryPorts.size)
                for (ip in postNioDiscoveredIps) {
                    val extraPorts = LinkedHashSet<Int>(quickDiscoveryPorts)
                    onvifRecords[ip]?.xAddr?.let { xAddr ->
                        runCatching { java.net.URL(xAddr).port }.getOrNull()?.takeIf { it in 1..65535 }?.let {
                            extraPorts += it
                        }
                    }
                    ssdpRecords[ip]?.locationUrl?.takeIf { it.isNotBlank() }?.let { loc ->
                        runCatching { java.net.URL(loc).port }.getOrNull()?.takeIf { it in 1..65535 }?.let {
                            extraPorts += it
                        }
                    }
                    for (p in extraPorts) postTargets += ip to p
                }
                val postRttMap = ConcurrentHashMap<String, Long>()
                val postOpen = probePortsNioSelector(
                    targets = postTargets,
                    maxConcurrent = MAX_NIO_CONCURRENT_SOCKETS,
                    connectTimeoutMs = adaptiveTimeoutMs
                ) { aliveIp, rttMs ->
                    postRttMap.merge(aliveIp, rttMs) { a, b -> minOf(a, b) }
                }
                for (ip in postNioDiscoveredIps) {
                    val hits = postOpen[ip].orEmpty()
                        .groupBy { it.first }
                        .map { (port, list) -> port to list.minOf { it.second } }
                    val rtt = listOfNotNull(postRttMap[ip], hits.minOfOrNull { it.second }).minOrNull() ?: -1L
                    if (hits.isNotEmpty() || rtt >= 0L) {
                        val findings = hits.sortedBy { it.first }
                            .map { (p, _) -> PortVulnerabilityScanner.classifyOpenPort(p, "") }
                        discoveredHosts[ip] = HostProbeResult(ip, rtt, findings, "", "")
                    }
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
                            val effectiveMac = mac.ifBlank { upnpMeta?.extractedMac.orEmpty() }

                            // Active Banner & TLS Certificate Fingerprinting (strictly for open ports)
                            val httpPort = listOf(80, 8080, 8000, 5000, 8899, 9090).firstOrNull { it in openPortNumbers }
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
                            val sshHostKeySha256 = if (!isSelf && 22 in openPortNumbers &&
                                effectiveMac.isBlank() &&
                                upnpMeta?.udnUuid.isNullOrBlank() &&
                                tlsId?.certSha256.isNullOrBlank()
                            ) {
                                SshClientManager.probeHostKeySha256(host.ip, 22, timeoutMs = 450)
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
                            val harvestedIpv6s = (
                                mdnsNames[host.ip].orEmpty()
                                    .filter { it.startsWith("IPV6:") }
                                    .map { it.removePrefix("IPV6:") } +
                                    effectiveMac.takeIf { it.isNotBlank() }?.let { ipv6NeighborsByMac[it.uppercase()].orEmpty() }.orEmpty()
                                ).distinct().take(3)
                            harvestedIpv6s.forEach { ip6 -> baseServices += "IPv6: $ip6" }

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

                            val mdnsTokens = mdnsNames[host.ip].orEmpty().distinct()
                            val synthesized = DeviceFingerprintEngine.synthesizeIdentity(
                                ip = host.ip,
                                mac = effectiveMac,
                                isGateway = isGw,
                                isLocalDevice = isSelf,
                                netbiosName = nb?.first.orEmpty().ifBlank { host.hostname },
                                rdnsName = rdns,
                                mdnsTokens = mdnsTokens,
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
                            val stableKey = DeviceFingerprintEngine.computeStableFingerprintKey(
                                mac = effectiveMac,
                                upnpUdnUuid = upnpMeta?.udnUuid.orEmpty(),
                                tlsCertSha256 = tlsId?.certSha256.orEmpty(),
                                sshHostKeySha256 = sshHostKeySha256,
                                mdnsTokens = mdnsTokens,
                                mdnsModelFallback = synthesized.modelName
                            )

                            val webPort = when {
                                443 in openPortNumbers -> 443
                                80 in openPortNumbers -> 80
                                8080 in openPortNumbers -> 8080
                                8443 in openPortNumbers -> 8443
                                8000 in openPortNumbers -> 8000
                                8006 in openPortNumbers -> 8006
                                8899 in openPortNumbers -> 8899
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
                                mac = effectiveMac,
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
                                onvifEndpoint = onvifRec?.xAddr.orEmpty(),
                                categoryConfidence = synthesized.categoryConfidence,
                                identityEvidence = synthesized.identityEvidence,
                                stableFingerprintKey = stableKey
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

    private const val MAX_NIO_CONCURRENT_SOCKETS = 192

    /**
     * Scales NIO TCP connect timeout cleanly within `120..350ms` from observed gateway RTT.
     */
    fun computeAdaptiveConnectTimeoutMs(gatewayRttMs: Long): Int {
        if (gatewayRttMs < 0L) return 200
        return (120L + gatewayRttMs * 8L).toInt().coerceIn(120, 350)
    }

    private fun measureGatewayRttMs(gatewayIp: String): Long {
        if (gatewayIp.isBlank()) return -1L
        val t0 = System.nanoTime()
        val reachable = runCatching { InetAddress.getByName(gatewayIp).isReachable(180) }.getOrDefault(false)
        if (reachable) {
            return ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
        }
        val probe = probePortsNioSelector(
            targets = listOf(gatewayIp to 80, gatewayIp to 443, gatewayIp to 53, gatewayIp to 22),
            maxConcurrent = 4,
            connectTimeoutMs = 180
        )
        return probe[gatewayIp]?.minOfOrNull { it.second } ?: -1L
    }

    private data class InFlightProbe(
        val ip: String,
        val port: Int,
        val startedNs: Long,
        val deadlineNs: Long
    )

    /**
     * Single-Selector non-blocking TCP prober supporting up to [maxConcurrent] (default 192)
     * simultaneous in-flight sockets without thread-pool starvation.
     */
    fun probePortsNioSelector(
        targets: List<Pair<String, Int>>,
        maxConcurrent: Int = MAX_NIO_CONCURRENT_SOCKETS,
        connectTimeoutMs: Int = 200,
        onHostAliveByRst: ((String, Long) -> Unit)? = null
    ): Map<String, List<Pair<Int, Long>>> {
        if (targets.isEmpty()) return emptyMap()
        val concurrencyCap = maxConcurrent.coerceIn(1, MAX_NIO_CONCURRENT_SOCKETS)
        val timeoutMs = connectTimeoutMs.coerceIn(40, 2000)
        val timeoutNs = timeoutMs.toLong() * 1_000_000L
        val queue = ArrayDeque(targets)
        val results = LinkedHashMap<String, MutableList<Pair<Int, Long>>>()

        Selector.open().use { selector ->
            try {
                while (queue.isNotEmpty() || selector.keys().isNotEmpty()) {
                    while (queue.isNotEmpty() && selector.keys().size < concurrencyCap) {
                        val (ip, port) = queue.removeFirst()
                        if (port !in 1..65535) continue
                        var ch: SocketChannel? = null
                        try {
                            ch = SocketChannel.open()
                            ch.configureBlocking(false)
                            val startNs = System.nanoTime()
                            val connectedNow = ch.connect(InetSocketAddress(ip, port))
                            if (connectedNow) {
                                val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                                results.getOrPut(ip) { mutableListOf() }.add(port to rttMs)
                                onHostAliveByRst?.invoke(ip, rttMs)
                                runCatching { ch.close() }
                            } else {
                                ch.register(
                                    selector,
                                    SelectionKey.OP_CONNECT,
                                    InFlightProbe(ip, port, startNs, startNs + timeoutNs)
                                )
                            }
                        } catch (e: IOException) {
                            runCatching { ch?.close() }
                            if (e is ConnectException) {
                                onHostAliveByRst?.invoke(ip, 1L)
                            }
                        } catch (_: Exception) {
                            runCatching { ch?.close() }
                        }
                    }

                    if (selector.keys().isEmpty()) continue
                    val nowNs = System.nanoTime()
                    var minWaitMs = 25L
                    for (k in selector.keys()) {
                        if (!k.isValid) continue
                        val st = k.attachment() as? InFlightProbe ?: continue
                        val remMs = ((st.deadlineNs - nowNs) / 1_000_000L).coerceAtLeast(1L)
                        if (remMs < minWaitMs) minWaitMs = remMs
                    }
                    selector.select(minWaitMs)

                    var cancelledAny = false
                    val iter = selector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val key = iter.next()
                        iter.remove()
                        val st = key.attachment() as? InFlightProbe
                        val ch = key.channel() as? SocketChannel
                        try {
                            if (key.isValid && key.isConnectable && ch != null && st != null) {
                                if (ch.finishConnect()) {
                                    val rttMs = ((System.nanoTime() - st.startedNs) / 1_000_000L).coerceAtLeast(1L)
                                    results.getOrPut(st.ip) { mutableListOf() }.add(st.port to rttMs)
                                    onHostAliveByRst?.invoke(st.ip, rttMs)
                                }
                            }
                        } catch (e: IOException) {
                            if (e is ConnectException && st != null) {
                                val rttMs = ((System.nanoTime() - st.startedNs) / 1_000_000L).coerceAtLeast(1L)
                                onHostAliveByRst?.invoke(st.ip, rttMs)
                            }
                        } catch (_: Exception) {
                        } finally {
                            runCatching { key.cancel() }
                            runCatching { ch?.close() }
                            cancelledAny = true
                        }
                    }

                    val postNs = System.nanoTime()
                    for (key in selector.keys().toList()) {
                        val st = key.attachment() as? InFlightProbe ?: continue
                        if (postNs >= st.deadlineNs) {
                            runCatching { key.cancel() }
                            runCatching { key.channel().close() }
                            cancelledAny = true
                        }
                    }
                    if (cancelledAny) {
                        runCatching { selector.selectNow() }
                    }
                }
            } finally {
                for (key in selector.keys().toList()) {
                    runCatching { key.cancel() }
                    runCatching { key.channel().close() }
                }
            }
        }
        return results
    }

    /**
     * Resolves the active non-VPN, non-cellular LAN [NetworkInterface] (preferring [preferredIfaceName],
     * `wlan*`, then `eth*`) for explicit multicast socket binding (M17).
     */
    fun findActiveLanMulticastInterface(preferredIfaceName: String = ""): NetworkInterface? {
        return runCatching {
            val cleanPref = preferredIfaceName.trim()
            val candidates = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter {
                    it.isUp &&
                        !it.isLoopback &&
                        it.supportsMulticast() &&
                        !LocalNetworkInfoProvider.isExcludedLanInterfaceName(it.name)
                }
            if (cleanPref.isNotBlank()) {
                candidates.firstOrNull { it.name.equals(cleanPref, ignoreCase = true) }?.let { return it }
            }
            candidates.sortedByDescending {
                when {
                    it.name.startsWith("wlan") -> 2
                    it.name.startsWith("eth") -> 1
                    else -> 0
                }
            }.firstOrNull()
        }.getOrNull()
    }

    /** Opens a UDP multicast-capable socket explicitly bound to [lanIf] via `IP_MULTICAST_IF` (M17). */
    internal fun openLanBoundMulticastSocket(lanIf: NetworkInterface?): DatagramSocket {
        if (lanIf == null) return DatagramSocket()
        var mcast: MulticastSocket? = null
        return runCatching {
            MulticastSocket(null).also { ms ->
                mcast = ms
                ms.reuseAddress = true
                ms.bind(InetSocketAddress(0))
                ms.networkInterface = lanIf
            }
        }.getOrElse {
            runCatching { mcast?.close() }
            DatagramSocket()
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
    private fun probeSsdp(
        out: ConcurrentHashMap<String, SsdpDiscoveryRecord>,
        lanIf: NetworkInterface? = findActiveLanMulticastInterface()
    ) {
        runCatching {
            val searchTargets = listOf(
                "ssdp:all",
                "urn:dial-multiscreen-org:service:dial:1",
                "urn:schemas-upnp-org:device:MediaRenderer:1",
                "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
            )

            openLanBoundMulticastSocket(lanIf).use { sock ->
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
    private fun probeWsDiscoveryOnvif(
        out: ConcurrentHashMap<String, OnvifDiscoveryRecord>,
        lanIf: NetworkInterface? = findActiveLanMulticastInterface()
    ) {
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

            openLanBoundMulticastSocket(lanIf).use { sock ->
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
            // For large /8../22 subnets capped by maxHosts, interleave across all /24 blocks inside
            // the window (starting with local/gateway /24 blocks) so .0/.1/.2/.3 blocks are all covered!
            val blockStarts = LinkedHashSet<Long>()
            blockStarts += (ipLong and 0xFFFFFF00L) + 1L
            if (gwBytes != null) {
                val gwLong = ((gwBytes[0].toLong() and 0xFFL) shl 24) or
                    ((gwBytes[1].toLong() and 0xFFL) shl 16) or
                    ((gwBytes[2].toLong() and 0xFFL) shl 8) or
                    (gwBytes[3].toLong() and 0xFFL)
                blockStarts += (gwLong and 0xFFFFFF00L) + 1L
            }
            var blk = network + 1L
            while (blk < broadcast) {
                blockStarts += blk
                blk += 256L
            }
            val blockList = blockStarts.toList()
            for (offset in 0L..255L) {
                if (result.size >= maxHosts) break
                for (blockStart in blockList) {
                    if (result.size >= maxHosts) break
                    val cur = blockStart + offset
                    if (cur in (realNetwork + 1L) until realBroadcast) {
                        result += "${(cur ushr 24) and 0xFF}.${(cur ushr 16) and 0xFF}.${(cur ushr 8) and 0xFF}.${cur and 0xFF}"
                    }
                }
            }
        }
        return result.toList()
    }
}
