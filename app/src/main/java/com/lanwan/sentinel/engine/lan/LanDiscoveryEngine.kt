package com.lanwan.sentinel.engine.lan

import android.content.Context
import android.net.wifi.WifiManager
import com.lanwan.sentinel.data.OuiDatabase
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Multi-protocol Enterprise LAN Asset Discovery Engine:
 * 1) Active IPv4 Subnet Sweep (ICMP reachability + rapid multi-port TCP probe for Routers/Cameras/PCs/Printers)
 * 2) ARP / Neighbor cache harvest (/proc/net/arp + ip neigh)
 * 3) NetBIOS NBNS (UDP 137) hostname & MAC query (Windows PCs, Servers, NAS)
 * 4) SSDP / UPnP (239.255.255.250:1900) multicast discovery (Routers, Modems, Cameras, NAS)
 * 5) WS-Discovery (239.255.255.250:3702) multicast SOAP probe (ONVIF IP Cameras & NVRs!)
 * 6) Reverse DNS + MAC OUI vendor lookup + Category fingerprinting
 */
object LanDiscoveryEngine {

    private val quickDiscoveryPorts = listOf(80, 443, 22, 554, 445, 3389, 8080, 8291, 8728, 8000, 9100, 23, 37777)

    suspend fun discoverSubnet(
        context: Context,
        snapshot: LocalNetworkSnapshot,
        onProgress: (Float, String) -> Unit
    ): List<NetworkDevice> = withContext(Dispatchers.IO) {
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
            onProgress(0.05f, "Khởi chạy multicast SSDP / ONVIF WS-Discovery...")

            val ssdpServices = ConcurrentHashMap<String, MutableList<String>>()
            val onvifEndpoints = ConcurrentHashMap<String, String>()
            val discoveredHosts = ConcurrentHashMap<String, HostProbeResult>()

            // Run multicast discovery in parallel with active subnet sweep
            coroutineScope {
                val ssdpJob = async { probeSsdp(ssdpServices) }
                val onvifJob = async { probeWsDiscoveryOnvif(onvifEndpoints) }

                val targets = computeScanHosts(snapshot.localIp, snapshot.prefixLength, maxHosts = 254)
                val semaphore = Semaphore(48)
                val total = targets.size.coerceAtLeast(1)
                var completed = 0

                val jobs = targets.map { ip ->
                    async {
                        semaphore.withPermit {
                            val probe = probeSingleHost(ip, ip == snapshot.localIp, ip == snapshot.gatewayIp)
                            if (probe != null) {
                                discoveredHosts[ip] = probe
                            }
                            completed++
                            if (completed % 12 == 0 || completed == total) {
                                val pct = 0.1f + (completed.toFloat() / total.toFloat()) * 0.65f
                                onProgress(pct, "Quét LAN: $completed/$total IP (${discoveredHosts.size} thiết bị)")
                            }
                        }
                    }
                }
                jobs.awaitAll()
                ssdpJob.await()
                onvifJob.await()
            }

            onProgress(0.82f, "Đọc bảng ARP/Neighbor & truy vấn NetBIOS/OUI...")
            val arpTable = LocalNetworkInfoProvider.readArpTable()

            // Merge any IP found in ARP, SSDP, or ONVIF that didn't answer quick sweep
            (arpTable.keys + ssdpServices.keys + onvifEndpoints.keys + listOfNotNull(
                snapshot.gatewayIp.takeIf { it.isNotBlank() },
                snapshot.localIp.takeIf { it.isNotBlank() }
            )).distinct().forEach { ip ->
                if (!discoveredHosts.containsKey(ip) && ip.count { it == '.' } == 3) {
                    discoveredHosts[ip] = HostProbeResult(
                        ip = ip,
                        rttMs = if (ip == snapshot.localIp) 0L else -1L,
                        openPorts = emptyList(),
                        hostname = "",
                        netbiosMac = ""
                    )
                }
            }

            // Enrich all discovered hosts with NetBIOS (UDP 137) + Reverse DNS concurrently
            val devices = coroutineScope {
                val sem = Semaphore(24)
                discoveredHosts.values.map { host ->
                    async {
                        sem.withPermit {
                            val nb = queryNetBios(host.ip)
                            val mac = arpTable[host.ip].orEmpty().ifBlank { nb?.second.orEmpty() }
                            val rdns = runCatching {
                                val addr = InetAddress.getByName(host.ip)
                                val ch = addr.canonicalHostName
                                if (ch != host.ip) ch else ""
                            }.getOrDefault("")
                            val hostname = nb?.first.orEmpty().ifBlank { rdns }.ifBlank { host.hostname }

                            val (vendor, vendorCat) = OuiDatabase.lookup(mac)
                            val services = mutableListOf<String>()
                            ssdpServices[host.ip]?.let { services += it }
                            val onvifUrl = onvifEndpoints[host.ip].orEmpty()
                            if (onvifUrl.isNotBlank()) services += "ONVIF Camera ($onvifUrl)"
                            if (nb != null && nb.first.isNotBlank()) services += "NetBIOS: ${nb.first}"

                            val openPortNumbers = host.openPorts.map { it.port }.toSet()
                            val isGw = host.ip == snapshot.gatewayIp
                            val isSelf = host.ip == snapshot.localIp

                            val category = OuiDatabase.inferCategoryFromSignals(
                                vendorCategory = vendorCat,
                                openPorts = openPortNumbers,
                                services = services,
                                hostname = hostname,
                                isGateway = isGw
                            )

                            val webPort = when {
                                443 in openPortNumbers -> 443
                                80 in openPortNumbers -> 80
                                8080 in openPortNumbers -> 8080
                                8443 in openPortNumbers -> 8443
                                8000 in openPortNumbers -> 8000
                                8006 in openPortNumbers -> 8006
                                isGw -> 80
                                else -> null
                            }

                            val rtsp = if (554 in openPortNumbers || category == DeviceCategory.CAMERA_NVR) {
                                "rtsp://${host.ip}:554/stream1"
                            } else ""

                            val (risk, reasons) = PortVulnerabilityScanner.evaluateDeviceRisk(host.openPorts)

                            NetworkDevice(
                                ip = host.ip,
                                mac = mac,
                                hostname = hostname,
                                vendor = if (isSelf && vendor.startsWith("Không xác định")) "Thiết bị quản trị (Máy này)" else vendor,
                                category = if (isSelf && category == DeviceCategory.UNKNOWN) DeviceCategory.MOBILE else category,
                                isOnline = true,
                                isGateway = isGw,
                                isLocalDevice = isSelf,
                                rttMs = host.rttMs,
                                openPorts = host.openPorts,
                                discoveredServices = services.distinct(),
                                riskLevel = risk,
                                riskReasons = reasons,
                                webAdminPort = webPort,
                                rtspUrl = rtsp,
                                onvifEndpoint = onvifUrl
                            )
                        }
                    }
                }.awaitAll()
            }

            onProgress(1.0f, "Hoàn tất: phát hiện ${devices.size} thiết bị trên ${snapshot.subnetCidr}")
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

        // Fast TCP connect probe on key infrastructure ports (catches devices blocking ICMP ping!)
        val openPorts = mutableListOf<PortFinding>()
        val probeList = if (isGateway || reachable) quickDiscoveryPorts else listOf(80, 443, 22, 554, 445, 3389, 8080, 8291, 8000, 9100)
        for (port in probeList) {
            val t0 = System.nanoTime()
            val connected = tryTcpConnect(ip, port, if (reachable) 160 else 110)
            if (connected) {
                val rtt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                if (bestRtt < 0 || rtt < bestRtt) bestRtt = rtt
                reachable = true
                openPorts += PortVulnerabilityScanner.classifyOpenPort(port, "")
            }
        }

        if (!reachable) return null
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
                0xA2.toByte(), 0x48, 0x00, 0x00, // Transaction ID + flags
                0x00, 0x01, 0x00, 0x00,          // Questions=1, Answers=0
                0x00, 0x00, 0x00, 0x00,          // Authority=0, Additional=0
                0x20,                            // Name length 32
                0x43, 0x4B,                      // '*' encoded
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x00,                            // Terminator
                0x00, 0x21,                      // NBSTAT
                0x00, 0x01                       // IN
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
     * SSDP / UPnP multicast discovery on 239.255.255.250:1900.
     */
    private fun probeSsdp(out: ConcurrentHashMap<String, MutableList<String>>) {
        runCatching {
            val payload = (
                "M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\n" +
                    "MX: 1\r\n" +
                    "ST: ssdp:all\r\n\r\n"
                ).toByteArray(Charsets.US_ASCII)

            DatagramSocket().use { sock ->
                sock.soTimeout = 1200
                val group = InetAddress.getByName("239.255.255.250")
                sock.send(DatagramPacket(payload, payload.size, group, 1900))
                val deadline = System.currentTimeMillis() + 1400L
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
                        if (ip.isNotBlank() && summary.isNotBlank()) {
                            out.computeIfAbsent(ip) { mutableListOf() }.add(summary)
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
    }

    /**
     * WS-Discovery multicast SOAP probe on 239.255.255.250:3702 to find ONVIF IP Cameras & NVRs.
     */
    private fun probeWsDiscoveryOnvif(out: ConcurrentHashMap<String, String>) {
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
                sock.soTimeout = 1300
                val group = InetAddress.getByName("239.255.255.250")
                sock.send(DatagramPacket(probeXml, probeXml.size, group, 3702))
                val deadline = System.currentTimeMillis() + 1600L
                val buf = ByteArray(8192)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        sock.receive(dp)
                        val ip = dp.address.hostAddress.orEmpty()
                        val xml = String(dp.data, 0, dp.length, Charsets.UTF_8)
                        val xAddr = extractOnvifXAddr(xml) ?: "http://$ip/onvif/device_service"
                        if (ip.isNotBlank()) {
                            out[ip] = xAddr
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

    fun computeScanHosts(localIp: String, prefixLength: Int, maxHosts: Int = 254): List<String> {
        val parts = localIp.split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return emptyList()
        val ipInt = (parts[0] shl 24) or (parts[1] shl 16) or (parts[2] shl 8) or parts[3]
        // For huge enterprise subnets (/16, /20), scan the local /24 block around the admin's IP
        val effectivePrefix = prefixLength.coerceIn(24, 30)
        val mask = -1 shl (32 - effectivePrefix)
        val network = ipInt and mask
        val broadcast = network or mask.inv()
        val result = mutableListOf<String>()
        var curr = network + 1
        while (curr < broadcast && result.size < maxHosts) {
            result += "${(curr ushr 24) and 0xFF}.${(curr ushr 16) and 0xFF}.${(curr ushr 8) and 0xFF}.${curr and 0xFF}"
            curr++
        }
        return result
    }
}
