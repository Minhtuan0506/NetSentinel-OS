package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.engine.dpi.PacketCodec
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
import java.util.Date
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

    suspend fun probeCamera(
        ip: String,
        port: Int = 80,
        username: String = "admin",
        password: String = "",
        allowCleartextBasicFallback: Boolean = false
    ): OnvifProbeResult = withContext(Dispatchers.IO) {
        val cleanIp = ip.trim()
        if (PacketCodec.parseIpv4Bytes(cleanIp) == null) {
            return@withContext OnvifProbeResult(
                ip = ip,
                port = port,
                error = "Địa chỉ IPv4 Camera/ONVIF không hợp lệ: $ip"
            )
        }
        if (port !in 1..65535) {
            return@withContext OnvifProbeResult(
                ip = cleanIp,
                port = port,
                error = "Cổng ONVIF không hợp lệ (cần 1..65535): $port"
            )
        }

        val findings = mutableListOf<String>()
        val xAddr = "http://$cleanIp:$port/onvif/device_service"
        var manufacturer = ""
        var model = ""
        var firmware = ""
        var serial = ""
        var errMsg: String? = null

        // 1. ONVIF SOAP GetDeviceInformation (WS-Security SHA-1 PasswordDigest)
        try {
            val soap = buildGetDeviceInformationSoap(username, password)
            val conn = (URL(xAddr).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                instanceFollowRedirects = false
                connectTimeout = 3500
                readTimeout = 4500
                doOutput = true
                setRequestProperty("Content-Type", "application/soap+xml; charset=utf-8")
                setRequestProperty("SOAPAction", "\"http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation\"")
            }
            val (code, body) = try {
                conn.outputStream.use { it.write(soap.toByteArray(Charsets.UTF_8)) }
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
        val snapshot = tryFetchSnapshot(cleanIp, port, username, password, allowCleartextBasicFallback, findings)

        OnvifProbeResult(
            ip = cleanIp,
            port = port,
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

    internal fun parseRtspStatusLine(rawHeader: String): Pair<Int?, String> {
        val statusLine = rawHeader
            .lineSequence()
            .firstOrNull { it.isNotBlank() }
            ?.trim()
            .orEmpty()
        val code = RTSP_STATUS_REGEX.find(statusLine)?.groupValues?.get(1)?.toIntOrNull()
        return code to statusLine
    }

    private fun readBoundedRtspHeaders(input: java.io.InputStream): String {
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(512)
        var total = 0
        while (total < MAX_RTSP_HEADER_BYTES) {
            val r = input.read(buf, 0, minOf(buf.size, MAX_RTSP_HEADER_BYTES - total))
            if (r <= 0) break
            baos.write(buf, 0, r)
            total += r
            val textSoFar = baos.toString("ISO-8859-1")
            if (textSoFar.contains("\r\n\r\n") || textSoFar.contains("\n\n")) {
                break
            }
        }
        return baos.toString("ISO-8859-1")
    }

    private fun probeRtspStream(ip: String, port: Int, url: String, findings: MutableList<String>): String {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), 2000)
                sock.soTimeout = 2500
                val req = "DESCRIBE $url RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n"
                sock.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                sock.getOutputStream().flush()
                val rawHeader = readBoundedRtspHeaders(sock.getInputStream())
                val (statusCode, statusLine) = parseRtspStatusLine(rawHeader)
                when {
                    statusCode == 200 -> {
                        findings += "NGUY HIỂM: Luồng RTSP $url mở KHÔNG CẦN MẬT KHẨU (200 OK)!"
                        "MỞ KHÔNG XÁC THỰC: $statusLine"
                    }
                    statusCode == 401 -> {
                        findings += "RTSP bật xác thực (401 Unauthorized - Đạt chuẩn)"
                        "Đã bật xác thực: $statusLine"
                    }
                    statusLine.isNotBlank() -> statusLine.take(180)
                    else -> "Cổng RTSP $port mở (không có dòng trạng thái)"
                }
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

    fun buildGetDeviceInformationSoap(username: String, password: String): String {
        val header = if (username.isNotBlank()) {
            val (nonceB64, created, digest) = createWsSecurityDigest(password)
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
     * Computes WS-Security PasswordDigest = Base64(SHA-1(nonceBytes + createdUtf8 + passwordUtf8)).
     */
    fun createWsSecurityDigest(password: String): Triple<String, String, String> {
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val created = fmt.format(Date())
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
