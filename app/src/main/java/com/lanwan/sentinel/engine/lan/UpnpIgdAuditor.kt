package com.lanwan.sentinel.engine.lan

import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.ExploitFinding
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.UpnpIgdAuditReport
import com.lanwan.sentinel.model.UpnpPortMapping
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/**
 * Active UPnP Internet Gateway Device (IGD) SOAP Auditor (v2.5).
 *
 * Goes beyond SSDP banner grabbing to actually introspect the router's UPnP IGD control endpoint:
 *  1) Discovers IGD XML LOCATION via SSDP (`InternetGatewayDevice:1/2`) or gateway fallback URLs.
 *  2) Resolves WANIPConnection / WANPPPConnection `<controlURL>`.
 *  3) Calls SOAP `GetExternalIPAddress`, `GetStatusInfo` (exact WAN uptime), `GetCommonLinkProperties`
 *     (exact ISP sync bitrate), and iterates `GetGenericPortMappingEntry` (0..63) to dump EVERY
 *     active WAN->LAN NAT port-forwarding hole exposed on the router!
 */
object UpnpIgdAuditor {

    private val dangerousExternalPorts = mapOf(
        21 to "FTP",
        22 to "SSH",
        23 to "Telnet",
        53 to "DNS",
        80 to "HTTP Admin",
        139 to "NetBIOS",
        445 to "SMB/Windows Share",
        554 to "RTSP Camera",
        1433 to "MSSQL",
        1883 to "MQTT",
        2375 to "Docker Unauth",
        3306 to "MySQL",
        3389 to "Windows RDP",
        5555 to "Android ADB",
        5900 to "VNC",
        6379 to "Redis",
        7547 to "TR-069",
        8000 to "Camera SDK",
        8080 to "HTTP Proxy/Admin",
        8291 to "MikroTik WinBox",
        8728 to "MikroTik API",
        27017 to "MongoDB",
        34567 to "XMeye DVR",
        37777 to "Dahua DVR"
    )

    suspend fun auditGatewayUpnpIgd(gatewayIp: String): UpnpIgdAuditReport = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        if (gatewayIp.isBlank() || !PacketCodec.isPrivateOrLanIp(gatewayIp)) {
            return@withContext UpnpIgdAuditReport(
                gatewayIp = gatewayIp,
                auditedAtMs = now,
                errorNote = "Gateway IP không hợp lệ cho kiểm toán UPnP IGD"
            )
        }

        // 1. Discover IGD XML LOCATION via SSDP (both IGDv1 & IGDv2)
        val locations = discoverIgdLocations(gatewayIp)
        if (locations.isEmpty()) {
            return@withContext UpnpIgdAuditReport(
                gatewayIp = gatewayIp,
                auditedAtMs = now,
                errorNote = "Router đã tắt UPnP IGD hoặc không phản hồi M-SEARCH (điểm cộng bảo mật!)"
            )
        }

        var chosenLocation = ""
        var controlUrl = ""
        var serviceType = ""
        var commonLinkUrl = ""
        var commonLinkType = ""

        for (loc in locations) {
            val xml = fetchLanXml(loc) ?: continue
            val wanSvc = extractIgdControlService(xml, loc)
            val wanHostOk = wanSvc != null && runCatching { URL(wanSvc.second).host == gatewayIp }.getOrDefault(false)
            if (wanSvc != null && wanHostOk) {
                chosenLocation = loc
                serviceType = wanSvc.first
                controlUrl = wanSvc.second
                val linkSvc = extractIgdCommonLinkService(xml, loc)
                val linkHostOk = linkSvc != null && runCatching { URL(linkSvc.second).host == gatewayIp }.getOrDefault(false)
                if (linkSvc != null && linkHostOk) {
                    commonLinkType = linkSvc.first
                    commonLinkUrl = linkSvc.second
                }
                break
            }
        }

        if (controlUrl.isBlank() || serviceType.isBlank()) {
            return@withContext UpnpIgdAuditReport(
                gatewayIp = gatewayIp,
                locationUrl = locations.first(),
                auditedAtMs = now,
                errorNote = "Phát hiện UPnP SSDP (${locations.first()}) nhưng không lộ dịch vụ WANIPConnection/WANPPPConnection"
            )
        }

        // 2. SOAP GetExternalIPAddress + GetStatusInfo
        val extIpXml = sendSoapAction(controlUrl, serviceType, "GetExternalIPAddress", "")
        val externalIp = extractXmlTag(extIpXml.orEmpty(), "NewExternalIPAddress")

        val statusXml = sendSoapAction(controlUrl, serviceType, "GetStatusInfo", "")
        val connStatus = extractXmlTag(statusXml.orEmpty(), "NewConnectionStatus")
        val uptimeSec = extractXmlTag(statusXml.orEmpty(), "NewUptime").toLongOrNull() ?: 0L

        // 3. SOAP GetCommonLinkProperties (ISP physical link sync speeds)
        var maxUp = 0L
        var maxDown = 0L
        if (commonLinkUrl.isNotBlank() && commonLinkType.isNotBlank()) {
            val linkXml = sendSoapAction(commonLinkUrl, commonLinkType, "GetCommonLinkProperties", "")
            maxUp = extractXmlTag(linkXml.orEmpty(), "NewLayer1UpstreamMaxBitRate").toLongOrNull() ?: 0L
            maxDown = extractXmlTag(linkXml.orEmpty(), "NewLayer1DownstreamMaxBitRate").toLongOrNull() ?: 0L
        }

        // 4. Loop GetGenericPortMappingEntry(0..63) to dump ALL exposed WAN->LAN port forwards!
        val mappings = mutableListOf<UpnpPortMapping>()
        for (idx in 0 until 64) {
            val body = "<NewPortMappingIndex>$idx</NewPortMappingIndex>"
            val resp = sendSoapAction(controlUrl, serviceType, "GetGenericPortMappingEntry", body) ?: break
            if (resp.contains("SpecifiedArrayIndexInvalid", ignoreCase = true) ||
                resp.contains("<errorCode>713</errorCode>", ignoreCase = true) ||
                resp.contains(":Fault>", ignoreCase = true)
            ) {
                break
            }
            val parsed = parsePortMappingSoapXml(resp) ?: break
            mappings += parsed
        }

        val riskyCount = mappings.count { it.enabled && isRiskyMapping(it) }
        UpnpIgdAuditReport(
            gatewayIp = gatewayIp,
            locationUrl = chosenLocation,
            controlUrl = controlUrl,
            serviceType = serviceType,
            externalIp = externalIp,
            connectionStatus = connStatus,
            uptimeSeconds = uptimeSec,
            maxUpstreamBps = maxUp,
            maxDownstreamBps = maxDown,
            portMappings = mappings,
            riskyMappingsCount = riskyCount,
            auditedAtMs = now
        )
    }

    fun evaluateRiskyPortMappings(report: UpnpIgdAuditReport): List<ExploitFinding> {
        val findings = mutableListOf<ExploitFinding>()
        if (report.controlUrl.isBlank()) return findings

        // Exposure of UPnP IGD control endpoint itself on LAN allows any infected IoT device to punch WAN holes!
        if (report.portMappings.isNotEmpty() || report.externalIp.isNotBlank()) {
            findings += ExploitFinding(
                id = "upnp-igd-${report.gatewayIp}",
                targetIp = report.gatewayIp,
                targetName = "Router Gateway (${report.gatewayIp})",
                port = runCatching {
                    val u = URL(report.controlUrl)
                    u.port.takeIf { it > 0 } ?: u.defaultPort.takeIf { it > 0 } ?: 80
                }.getOrDefault(80),
                protocol = "UPnP/SOAP",
                title = "UPnP IGD đang mở tự do trên Router (${report.portMappings.size} cổng NAT đang ánh xạ)",
                severity = if (report.riskyMappingsCount > 0) RiskLevel.HIGH else RiskLevel.MEDIUM,
                cvssScore = if (report.riskyMappingsCount > 0) 7.8 else 5.4,
                category = "UPnP / NAT Exposure",
                wireProof = "SOAP ${report.serviceType} tại ${report.controlUrl} phản hồi ExternalIP=${report.externalIp.ifBlank { "N/A" }}, Status=${report.connectionStatus.ifBlank { "OK" }}, Mappings=${report.portMappings.size}",
                remediation = "Tắt UPnP trên Router nếu không bắt buộc dùng game console/P2P, và rà soát xóa các rule mở cổng NAT lạ."
            )
        }

        report.portMappings.filter { it.enabled && isRiskyMapping(it) }.forEach { m ->
            val svcLabel = dangerousExternalPorts[m.externalPort]
                ?: dangerousExternalPorts[m.internalPort]
                ?: "Dịch vụ nhạy cảm"
            val isCrit = m.internalPort in setOf(23, 445, 2375, 3389, 5555, 6379, 554) ||
                m.externalPort in setOf(23, 445, 2375, 3389, 5555, 6379, 554)
            findings += ExploitFinding(
                id = "upnp-map-${m.protocol}-${m.externalPort}-${m.internalClient}",
                targetIp = m.internalClient.ifBlank { report.gatewayIp },
                targetName = "NAT Hole -> ${m.internalClient}:${m.internalPort}",
                port = m.externalPort,
                protocol = m.protocol,
                title = "Lỗ hổng mở cổng NAT qua UPnP: WAN:${m.externalPort} → ${m.internalClient}:${m.internalPort} ($svcLabel)",
                severity = if (isCrit) RiskLevel.CRITICAL else RiskLevel.HIGH,
                cvssScore = if (isCrit) 9.1 else 7.6,
                category = "Exposed WAN Port-Forward",
                wireProof = "UPnP GetGenericPortMappingEntry: ${m.protocol} ext:${m.externalPort} -> ${m.internalClient}:${m.internalPort} | desc='${m.description}' | lease=${m.leaseDurationSec}s",
                remediation = "Xóa ngay rule UPnP '${m.description.ifBlank { "port ${m.externalPort}" }}' và tắt tính năng UPnP trên Router để chặn truy cập từ Internet vào ${m.internalClient}."
            )
        }
        return findings
    }

    private val RISKY_DESC_REGEX = Regex(
        """(?i)(?:^|[^a-z0-9])(rdp|ssh|cam|camera|dvr|nvr|adb|telnet|vnc|smb)(?:$|[^a-z0-9])"""
    )

    fun isRiskyMapping(m: UpnpPortMapping): Boolean {
        return m.externalPort in dangerousExternalPorts ||
            m.internalPort in dangerousExternalPorts ||
            RISKY_DESC_REGEX.containsMatchIn(m.description)
    }

    /**
     * Strictly filters discovered SSDP IGD LOCATION URLs to those hosted on the actual gatewayIp
     * (preventing rogue LAN devices from spoofing Gateway UPnP IGD descriptions!).
     */
    fun filterGatewayIgdLocations(locations: List<String>, gatewayIp: String): List<String> {
        val cleanGw = gatewayIp.trim()
        if (!PacketCodec.isLanNonLoopbackIp(cleanGw)) return emptyList()
        return locations.distinct().filter { loc ->
            runCatching {
                val u = URL(loc.trim())
                u.protocol.equals("http", ignoreCase = true) && u.host == cleanGw
            }.getOrDefault(false)
        }
    }

    // ==================== PURE XML & SOAP PARSERS ====================

    private val SERVICE_BLOCK_REGEX = Regex(
        """<(?:[a-zA-Z0-9_-]+:)?service(?:\s[^>]*)?>(.*?)</(?:[a-zA-Z0-9_-]+:)?service\s*>""",
        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
    )
    private val SAFE_SERVICE_TYPE_REGEX = Regex("""^[a-zA-Z0-9:._-]{4,120}$""")

    fun extractIgdControlService(xml: String, baseLocationUrl: String): Pair<String, String>? {
        val urlBase = extractXmlTag(xml, "URLBase").takeIf { it.startsWith("http://", true) } ?: baseLocationUrl
        for (m in SERVICE_BLOCK_REGEX.findAll(xml)) {
            val block = m.groupValues[1]
            val st = extractXmlTag(block, "serviceType")
            val cu = extractXmlTag(block, "controlURL")
            if ((st.contains("WANIPConnection", true) || st.contains("WANPPPConnection", true)) &&
                cu.isNotBlank() && SAFE_SERVICE_TYPE_REGEX.matches(st)
            ) {
                val resolved = resolveUrlSafe(urlBase, cu) ?: continue
                return st to resolved
            }
        }
        return null
    }

    fun extractIgdCommonLinkService(xml: String, baseLocationUrl: String): Pair<String, String>? {
        val urlBase = extractXmlTag(xml, "URLBase").takeIf { it.startsWith("http://", true) } ?: baseLocationUrl
        for (m in SERVICE_BLOCK_REGEX.findAll(xml)) {
            val block = m.groupValues[1]
            val st = extractXmlTag(block, "serviceType")
            val cu = extractXmlTag(block, "controlURL")
            if (st.contains("WANCommonInterfaceConfig", true) && cu.isNotBlank() && SAFE_SERVICE_TYPE_REGEX.matches(st)) {
                val resolved = resolveUrlSafe(urlBase, cu) ?: continue
                return st to resolved
            }
        }
        return null
    }

    fun parsePortMappingSoapXml(xml: String): UpnpPortMapping? {
        val extPort = extractXmlTag(xml, "NewExternalPort").toIntOrNull() ?: return null
        val proto = extractXmlTag(xml, "NewProtocol").uppercase().ifBlank { "TCP" }
        val intClient = extractXmlTag(xml, "NewInternalClient")
        val intPort = extractXmlTag(xml, "NewInternalPort").toIntOrNull() ?: extPort
        val enabledRaw = extractXmlTag(xml, "NewEnabled")
        val enabled = enabledRaw.isBlank() || enabledRaw == "1" || enabledRaw.equals("true", true)
        val desc = extractXmlTag(xml, "NewPortMappingDescription")
        val lease = extractXmlTag(xml, "NewLeaseDuration").toLongOrNull() ?: 0L
        return UpnpPortMapping(
            externalPort = extPort,
            protocol = proto,
            internalClient = intClient,
            internalPort = intPort,
            enabled = enabled,
            description = desc,
            leaseDurationSec = lease
        )
    }

    fun extractXmlTag(xml: String, tagName: String): String {
        val escaped = Regex.escape(tagName)
        return Regex(
            "<(?:[a-zA-Z0-9_-]+:)?$escaped(?:\\s[^>]*)?>([^<]*)</(?:[a-zA-Z0-9_-]+:)?$escaped\\s*>",
            RegexOption.IGNORE_CASE
        ).find(xml)?.groupValues?.get(1)?.trim().orEmpty()
    }

    private fun resolveUrlSafe(baseUrl: String, relativeOrFull: String): String? {
        return runCatching {
                val resolved = URL(URL(baseUrl), relativeOrFull.trim())
                if (resolved.protocol.equals("http", true) && PacketCodec.isLanNonLoopbackIp(resolved.host)) {
                    resolved.toString()
                } else null
            }.getOrNull()
        }

    /**
     * Builds a sanitized UPnP IGD SOAP `DeletePortMapping` envelope (validating [serviceType],
     * [externalPort] in `1..65535`, and TCP/UDP [protocol]).
     */
    fun buildDeletePortMappingSoap(
        serviceType: String,
        externalPort: Int,
        protocol: String
    ): String {
        val cleanSvc = serviceType.trim()
        require(SAFE_SERVICE_TYPE_REGEX.matches(cleanSvc)) {
            "serviceType UPnP không hợp lệ: $serviceType"
        }
        require(externalPort in 1..65535) {
            "Cổng ngoài UPnP phải nằm trong 1..65535 (nhận: $externalPort)"
        }
        val cleanProto = protocol.trim().uppercase()
        require(cleanProto == "TCP" || cleanProto == "UDP") {
            "Giao thức UPnP phải là TCP hoặc UDP (nhận: $protocol)"
        }
        val inner = """
            <NewRemoteHost></NewRemoteHost>
            <NewExternalPort>$externalPort</NewExternalPort>
            <NewProtocol>$cleanProto</NewProtocol>
        """.trimIndent()
        return buildSoapEnvelope(cleanSvc, "DeletePortMapping", inner)
    }

    /**
     * Sends a confirmation-gated UPnP IGD `DeletePortMapping` SOAP request strictly to a LAN-only
     * [controlUrl] (`http://` + RFC1918/RFC3927) and validated port `1..65535`.
     */
    suspend fun deletePortMapping(
        controlUrl: String,
        serviceType: String,
        externalPort: Int,
        protocol: String
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            val cleanUrl = controlUrl.trim()
            val u = URL(cleanUrl)
            require(u.protocol.equals("http", ignoreCase = true) && PacketCodec.isLanNonLoopbackIp(u.host)) {
                "Từ chối UPnP DeletePortMapping: controlUrl phải là HTTP tới IP LAN nội bộ ($controlUrl)"
            }
            val cleanSvc = serviceType.trim()
            val cleanProto = protocol.trim().uppercase()
            val envelope = buildDeletePortMappingSoap(cleanSvc, externalPort, cleanProto)
            val resp = postSoapEnvelope(u, cleanSvc, "DeletePortMapping", envelope)
                ?: return@withContext Result.failure(IllegalStateException("Router không phản hồi UPnP DeletePortMapping"))
            val (code, body) = resp
            if (code !in 200..299 || body.contains(":Fault>", ignoreCase = true) || body.contains("<errorCode>", ignoreCase = true)) {
                val errDesc = extractXmlTag(body, "errorDescription").ifBlank {
                    extractXmlTag(body, "faultstring")
                }.ifBlank { "HTTP $code" }
                return@withContext Result.failure(IllegalStateException("Xóa cổng UPnP thất bại: $errDesc"))
            }
            Result.success("Đã xóa ánh xạ cổng UPnP $cleanProto:$externalPort trên Router IGD")
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun discoverIgdLocations(gatewayIp: String): List<String> {
        val out = LinkedHashSet<String>()
        val targets = listOf(
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            "urn:schemas-upnp-org:service:WANPPPConnection:1"
        )
        val lanIf = LanDiscoveryEngine.findActiveLanMulticastInterface()
        runCatching {
            LanDiscoveryEngine.openLanBoundMulticastSocket(lanIf).use { sock ->
                sock.soTimeout = 900
                val group = InetAddress.getByName("239.255.255.250")
                val gwAddr = InetAddress.getByName(gatewayIp)
                for (st in targets) {
                    val req = (
                        "M-SEARCH * HTTP/1.1\r\n" +
                            "HOST: 239.255.255.250:1900\r\n" +
                            "MAN: \"ssdp:discover\"\r\n" +
                            "MX: 1\r\n" +
                            "ST: $st\r\n\r\n"
                        ).toByteArray(Charsets.US_ASCII)
                    sock.send(DatagramPacket(req, req.size, group, 1900))
                    // Also unicast directly to gateway:1900 in case multicast isolation is active!
                    sock.send(DatagramPacket(req, req.size, gwAddr, 1900))
                }
                val deadline = System.currentTimeMillis() + 1400L
                val buf = ByteArray(2048)
                while (System.currentTimeMillis() < deadline) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        sock.receive(dp)
                        if (dp.address.hostAddress != gatewayIp) continue
                        val text = String(dp.data, 0, dp.length, Charsets.ISO_8859_1)
                        val loc = Regex("(?i)^LOCATION:\\s*(.+)$", RegexOption.MULTILINE)
                            .find(text)?.groupValues?.get(1)?.trim().orEmpty()
                        if (loc.startsWith("http://", true)) {
                            out += loc
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
        // Strictly filter to exact gatewayIp locations so rogue LAN hosts cannot spoof Gateway IGD!
        return filterGatewayIgdLocations(out.toList(), gatewayIp)
    }

    private fun fetchLanXml(urlStr: String): String? {
        return runCatching {
            val u = URL(urlStr)
            if (!PacketCodec.isLanNonLoopbackIp(u.host)) return null
            val conn = (u.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = 900
                readTimeout = 1100
                setRequestProperty("User-Agent", "NetSentinelOS/2.5")
            }
            try {
                if (conn.responseCode !in 200..299) return null
                readBounded(conn.inputStream, 64 * 1024)
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    private fun buildSoapEnvelope(serviceType: String, actionName: String, innerBody: String): String = """
        <?xml version="1.0" encoding="utf-8"?>
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
          <s:Body>
            <u:$actionName xmlns:u="$serviceType">$innerBody</u:$actionName>
          </s:Body>
        </s:Envelope>
    """.trimIndent()

    private fun sendSoapAction(controlUrl: String, serviceType: String, actionName: String, innerBody: String): String? {
        if (!SAFE_SERVICE_TYPE_REGEX.matches(serviceType)) return null
        return runCatching {
            val u = URL(controlUrl)
            if (!u.protocol.equals("http", ignoreCase = true) || !PacketCodec.isLanNonLoopbackIp(u.host)) return null
            val envelope = buildSoapEnvelope(serviceType, actionName, innerBody)
            postSoapEnvelope(u, serviceType, actionName, envelope)?.second
        }.getOrNull()
    }

    private fun postSoapEnvelope(u: URL, serviceType: String, actionName: String, envelopeXml: String): Pair<Int, String>? {
        val envelope = envelopeXml.toByteArray(Charsets.UTF_8)
        val conn = (u.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            instanceFollowRedirects = false
            connectTimeout = 900
            readTimeout = 1200
            setRequestProperty("Content-Type", "text/xml; charset=\"utf-8\"")
            setRequestProperty("SOAPACTION", "\"$serviceType#$actionName\"")
            setRequestProperty("User-Agent", "NetSentinelOS/2.5")
        }
        return try {
            conn.outputStream.use { it.write(envelope) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = if (stream != null) readBounded(stream, 32 * 1024) else ""
            code to body
        } finally {
            conn.disconnect()
        }
    }

    private fun readBounded(inp: java.io.InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var total = 0
        inp.use { s ->
            while (true) {
                val r = s.read(buf)
                if (r <= 0) break
                val take = minOf(r, maxBytes - total)
                if (take > 0) {
                    out.write(buf, 0, take)
                    total += take
                }
                if (total >= maxBytes) break
            }
        }
        return out.toString("UTF-8")
    }
}
