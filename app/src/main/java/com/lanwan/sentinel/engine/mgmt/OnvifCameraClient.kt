package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.DeviceFingerprintEngine
import com.lanwan.sentinel.model.OnvifProbeResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Calendar
import java.util.Date
import java.util.GregorianCalendar
import java.util.Locale
import java.util.TimeZone

/**
 * Pure-Kotlin ONVIF Camera / NVR SOAP Client (WS-Security PasswordDigest),
 * RTSP Stream Auditor (OPTIONS / DESCRIBE), and HTTP Snapshot Inspector.
 */
object OnvifCameraClient {

    private const val MAX_SOAP_BYTES = 64 * 1024
    private const val MAX_SNAPSHOT_BYTES = 5 * 1024 * 1024
    private const val MAX_RTSP_HEADER_BYTES = 4096
    private val RTSP_STATUS_REGEX = Regex("""^RTSP/\d\.\d\s+(\d{3})\b""")

    internal fun resolveSafeServiceUrl(cleanIp: String, port: Int, serviceUrl: String): String? {
        val trimmed = serviceUrl.trim()
        if (trimmed.isEmpty()) return "http://$cleanIp:$port/onvif/device_service"
        if (trimmed.any { it.isISOControl() }) return null
        val u = runCatching { URL(trimmed) }.getOrNull() ?: return null
        val scheme = u.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return null
        if (!u.userInfo.isNullOrBlank()) return null
        val urlHost = u.host.trim().trim('[', ']')
        if (urlHost != cleanIp) return null
        val urlPort = if (u.port != -1) u.port else u.defaultPort
        if (urlPort !in 1..65535) return null
        return trimmed
    }

    suspend fun probeCamera(
        ip: String,
        port: Int = 80,
        username: String = "admin",
        password: String = "",
        allowCleartextBasicFallback: Boolean = false,
        serviceUrl: String = ""
    ): OnvifProbeResult = withContext(Dispatchers.IO) {
        val cleanIp = ip.trim()
        if (PacketCodec.parseIpv4Bytes(cleanIp) == null) {
            return@withContext OnvifProbeResult(
                ip = ip,
                port = port,
                error = "Địa chỉ IPv4 Camera/ONVIF không hợp lệ: $ip"
            )
        }
        val xAddr = resolveSafeServiceUrl(cleanIp, port, serviceUrl)
            ?: return@withContext OnvifProbeResult(
                ip = cleanIp,
                port = port,
                error = "URL dịch vụ ONVIF (XAddr) không hợp lệ hoặc khác IP mục tiêu: $serviceUrl"
            )
        val effectiveHttpPort = runCatching {
            val u = URL(xAddr)
            if (u.port != -1) u.port else port
        }.getOrDefault(port)
        if (effectiveHttpPort !in 1..65535) {
            return@withContext OnvifProbeResult(
                ip = cleanIp,
                port = port,
                error = "Cổng ONVIF không hợp lệ (cần 1..65535): $effectiveHttpPort"
            )
        }

        val findings = mutableListOf<String>()
        var manufacturer = ""
        var model = ""
        var firmware = ""
        var serial = ""
        var errMsg: String? = null

        // 0. Pre-auth GetSystemDateAndTime to compute camera UTC clock offset for WS-Security <Created>
        val clockOffsetMs = fetchCameraClockOffsetMs(xAddr)

        // 1. ONVIF SOAP GetDeviceInformation (WS-Security SHA-1 PasswordDigest)
        try {
            val soap = buildGetDeviceInformationSoap(username, password, clockOffsetMs)
            val (code, body) = postSoapBounded(
                xAddr = xAddr,
                soapXml = soap,
                soapAction = "\"http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation\""
            )

            if (code in 200..299) {
                manufacturer = extractXmlTag(body, "Manufacturer")
                model = extractXmlTag(body, "Model")
                firmware = extractXmlTag(body, "FirmwareVersion")
                serial = extractXmlTag(body, "SerialNumber")
                if (password.isBlank()) {
                    findings += "CẢNH BÁO: ONVIF GetDeviceInformation trả thông tin mà không yêu cầu mật khẩu!"
                }
            } else if (code == 401) {
                findings += "ONVIF yêu cầu xác thực Digest/WS-Security (Tốt - HTTP 401)"
                errMsg = "ONVIF yêu cầu tài khoản/mật khẩu đúng (HTTP 401)"
            } else {
                errMsg = "ONVIF endpoint HTTP $code"
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            errMsg = "Không phản hồi ONVIF tại $xAddr (${e.message})"
        }

        // 2. RTSP Port 554 Security & Stream Probe (try all 4 common vendor paths)
        val rtspCandidates = listOf(
            "rtsp://$cleanIp:554/Streaming/Channels/101", // Hikvision
            "rtsp://$cleanIp:554/cam/realmonitor?channel=1&subtype=0", // Dahua
            "rtsp://$cleanIp:554/stream1",
            "rtsp://$cleanIp:554/h264/ch1/main/av_stream"
        )
        var rtspStatus = "Không mở RTSP trên cổng 554"
        for (candidate in rtspCandidates) {
            val res = probeRtspStream(cleanIp, 554, candidate, findings)
            if (res.startsWith("Không mở RTSP")) {
                rtspStatus = res
                break
            }
            rtspStatus = res
            if (res.startsWith("MỞ KHÔNG XÁC THỰC") || res.startsWith("Đã bật xác thực")) {
                break
            }
        }

        // 3. Try HTTP Snapshot grab (unauthenticated by default; cleartext HTTP Basic requires explicit opt-in)
        val snapshot = tryFetchSnapshot(cleanIp, effectiveHttpPort, username, password, allowCleartextBasicFallback, findings)

        OnvifProbeResult(
            ip = cleanIp,
            port = effectiveHttpPort,
            manufacturer = manufacturer,
            model = model,
            firmware = firmware,
            serialNumber = serial,
            xAddr = xAddr,
            rtspCandidates = rtspCandidates,
            rtspStatus = rtspStatus,
            snapshotBytes = snapshot,
            securityFindings = findings,
            error = if (manufacturer.isBlank() && rtspStatus.startsWith("Không")) errMsg else null
        )
    }

    private fun postSoapBounded(
        xAddr: String,
        soapXml: String,
        soapAction: String,
        connectTimeoutMs: Int = 3500,
        readTimeoutMs: Int = 4500
    ): Pair<Int, String> {
        val conn = (URL(xAddr).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            instanceFollowRedirects = false
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            doOutput = true
            setRequestProperty("Content-Type", "application/soap+xml; charset=utf-8")
            setRequestProperty("SOAPAction", soapAction)
        }
        return try {
            conn.outputStream.use { it.write(soapXml.toByteArray(Charsets.UTF_8)) }
            val c = conn.responseCode
            val b = runCatching {
                val stream = if (c in 200..299) conn.inputStream else conn.errorStream
                stream?.use { inp ->
                    val baos = ByteArrayOutputStream()
                    val buf = ByteArray(4096)
                    var total = 0
                    while (true) {
                        val r = inp.read(buf)
                        if (r <= 0) break
                        val take = minOf(r, MAX_SOAP_BYTES - total)
                        if (take > 0) {
                            baos.write(buf, 0, take)
                            total += take
                        }
                        if (total >= MAX_SOAP_BYTES) break
                    }
                    baos.toString("UTF-8")
                }.orEmpty()
            }.getOrDefault("")
            c to b
        } finally {
            conn.disconnect()
        }
    }

    private fun fetchCameraClockOffsetMs(xAddr: String): Long {
        val soap = """
            <?xml version="1.0" encoding="UTF-8"?>
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
              <s:Body>
                <GetSystemDateAndTime xmlns="http://www.onvif.org/ver10/device/wsdl"/>
              </s:Body>
            </s:Envelope>
        """.trimIndent()
        return try {
            val (code, body) = postSoapBounded(
                xAddr = xAddr,
                soapXml = soap,
                soapAction = "\"http://www.onvif.org/ver10/device/wsdl/GetSystemDateAndTime\"",
                connectTimeoutMs = 1500,
                readTimeoutMs = 1800
            )
            if (code in 200..299) parseSystemDateAndTimeOffsetMs(body) ?: 0L else 0L
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            0L
        }
    }

    internal fun parseSystemDateAndTimeOffsetMs(xml: String, localNowMs: Long = System.currentTimeMillis()): Long? {
        val utcBlock = Regex(
            """<(?:[A-Za-z_][\w.-]*:)?UTCDateTime\b[^>]*>(.*?)</(?:[A-Za-z_][\w.-]*:)?UTCDateTime>""",
            setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
        ).find(xml)?.groupValues?.get(1) ?: return null
        val year = extractXmlTag(utcBlock, "Year").toIntOrNull()?.takeIf { it in 1970..2100 } ?: return null
        val month = extractXmlTag(utcBlock, "Month").toIntOrNull()?.takeIf { it in 1..12 } ?: return null
        val day = extractXmlTag(utcBlock, "Day").toIntOrNull()?.takeIf { it in 1..31 } ?: return null
        val hour = extractXmlTag(utcBlock, "Hour").toIntOrNull()?.takeIf { it in 0..23 } ?: return null
        val minute = extractXmlTag(utcBlock, "Minute").toIntOrNull()?.takeIf { it in 0..59 } ?: return null
        val second = extractXmlTag(utcBlock, "Second").toIntOrNull()?.takeIf { it in 0..59 } ?: return null
        val cal = GregorianCalendar(TimeZone.getTimeZone("UTC")).apply {
            isLenient = false
            set(year, month - 1, day, hour, minute, second)
            set(Calendar.MILLISECOND, 0)
        }
        return runCatching { cal.timeInMillis - localNowMs }.getOrNull()
    }

    internal fun parseRtspStatusLine(rawHeader: String): Pair<Int?, String> {
        val statusLine = rawHeader
            .lineSequence()
            .firstOrNull { it.isNotBlank() }
            ?.trim()
            .orEmpty()
        val code = RTSP_STATUS_REGEX.find(statusLine)?.groupValues?.get(1)?.toIntOrNull()
        return code to statusLine
    }

    internal fun evaluateRtspDescribeResponse(
        url: String,
        rawResponse: String,
        findings: MutableList<String> = mutableListOf()
    ): String {
        val (statusCode, statusLine) = parseRtspStatusLine(rawResponse)
        return when {
            statusCode == 200 -> {
                if (DeviceFingerprintEngine.isConfirmedUnauthRtspBanner(rawResponse)) {
                    findings += "NGUY HIỂM: Luồng RTSP $url mở KHÔNG CẦN MẬT KHẨU (200 OK, SDP xác thực)!"
                    "MỞ KHÔNG XÁC THỰC: $statusLine"
                } else {
                    "Phản hồi 200 OK (chưa thấy SDP video v=0/m=video): $statusLine"
                }
            }
            statusCode == 401 -> {
                findings += "RTSP bật xác thực (401 Unauthorized - Đạt chuẩn)"
                "Đã bật xác thực: $statusLine"
            }
            statusLine.isNotBlank() -> statusLine.take(180)
            else -> "Cổng RTSP mở (không có dòng trạng thái)"
        }
    }

    private fun probeRtspStream(ip: String, port: Int, url: String, findings: MutableList<String>): String {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), 2000)
                sock.soTimeout = 2500
                val req = "DESCRIBE $url RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n"
                sock.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                sock.getOutputStream().flush()
                val rawResponse = DeviceFingerprintEngine.readBannerEarlyTerminate(
                    sock.getInputStream(),
                    maxBytes = MAX_RTSP_HEADER_BYTES
                )
                evaluateRtspDescribeResponse(url, rawResponse, findings)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            "Không mở RTSP trên cổng $port"
        }
    }

    private fun tryFetchSnapshot(
        ip: String,
        port: Int,
        user: String,
        pass: String,
        allowCleartextBasicFallback: Boolean,
        findings: MutableList<String>
    ): ByteArray? {
        val paths = listOf(
            "/ISAPI/Streaming/channels/101/picture",
            "/cgi-bin/snapshot.cgi",
            "/onvif-http/snapshot?Profile_1",
            "/snapshot.jpg"
        )
        // Do NOT send cleartext HTTP Basic password across HTTP snapshot paths unless explicitly opted in
        val authHeader = if (allowCleartextBasicFallback && user.isNotBlank()) {
            "Basic " + Base64.getEncoder().encodeToString("$user:$pass".toByteArray(Charsets.UTF_8))
        } else null

        for (p in paths) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL("http://$ip:$port$p").openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    connectTimeout = 1800
                    readTimeout = 2500
                    if (authHeader != null) setRequestProperty("Authorization", authHeader)
                }
                if (conn.responseCode == 200 && (conn.contentType?.contains("image") == true)) {
                    val baos = ByteArrayOutputStream()
                    conn.inputStream.use { inp ->
                        val buf = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            total += r
                            if (total > MAX_SNAPSHOT_BYTES) break
                            baos.write(buf, 0, r)
                        }
                    }
                    val bytes = baos.toByteArray()
                    if (bytes.size > 1000) {
                        if (authHeader == null || pass.isBlank()) {
                            findings += "NGUY HIỂM: Lấy được ảnh Snapshot tại $p không cần mật khẩu!"
                        }
                        return bytes
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
            } finally {
                conn?.disconnect()
            }
        }
        return null
    }

    private fun escapeXml(raw: String): String = raw
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&apos;")

    private fun unescapeXml(raw: String): String = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")

    fun buildGetDeviceInformationSoap(
        username: String,
        password: String,
        clockOffsetMs: Long = 0L
    ): String {
        val header = if (username.isNotBlank()) {
            val (nonceB64, created, digest) = createWsSecurityDigest(password, clockOffsetMs)
            val safeUser = escapeXml(username)
            """
            <s:Header>
              <Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
                <UsernameToken>
                  <Username>$safeUser</Username>
                  <Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">$digest</Password>
                  <Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">$nonceB64</Nonce>
                  <Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">$created</Created>
                </UsernameToken>
              </Security>
            </s:Header>
            """.trimIndent()
        } else ""

        return """
            <?xml version="1.0" encoding="UTF-8"?>
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
              $header
              <s:Body xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
                <GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>
              </s:Body>
            </s:Envelope>
        """.trimIndent()
    }

    /**
     * Computes WS-Security PasswordDigest = Base64(SHA-1(nonceBytes + createdUtf8 + passwordUtf8))
     * synchronized with optional camera UTC [clockOffsetMs].
     */
    fun createWsSecurityDigest(password: String, clockOffsetMs: Long = 0L): Triple<String, String, String> {
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val created = fmt.format(Date(System.currentTimeMillis() + clockOffsetMs))
        val md = MessageDigest.getInstance("SHA-1")
        md.update(nonce)
        md.update(created.toByteArray(Charsets.UTF_8))
        md.update(password.toByteArray(Charsets.UTF_8))
        val digest = Base64.getEncoder().encodeToString(md.digest())
        val nonceB64 = Base64.getEncoder().encodeToString(nonce)
        return Triple(nonceB64, created, digest)
    }

    fun extractXmlTag(xml: String, tagName: String): String {
        val escaped = Regex.escape(tagName)
        val regex = Regex(
            """<(?:[A-Za-z_][\w.-]*:)?$escaped(?:\s[^>]*)?>([^<]*)</(?:[A-Za-z_][\w.-]*:)?$escaped\s*>""",
            RegexOption.IGNORE_CASE
        )
        val m = regex.find(xml) ?: return ""
        return unescapeXml(m.groupValues[1].trim())
    }
}
