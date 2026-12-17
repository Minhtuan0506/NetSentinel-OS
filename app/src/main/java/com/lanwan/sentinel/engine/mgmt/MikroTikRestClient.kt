package com.lanwan.sentinel.engine.mgmt

import android.annotation.SuppressLint
import com.lanwan.sentinel.data.InMemoryTofuPinStore
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.TofuPinStore
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.AiAppCommandTarget
import com.lanwan.sentinel.model.DhcpLeaseEntry
import com.lanwan.sentinel.model.LanTlsCertPin
import com.lanwan.sentinel.model.MikroTikRestSnapshot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.Inet6Address
import java.net.InetAddress
import java.net.ProtocolException
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Shared LAN TLS self-signed + TOFU leaf-certificate SHA-256 pinning helper
 * used by MikroTikRestClient, MikroTikApiClient, and EnterpriseConnectors.
 */
object LanTlsPinning {

    private const val DEFAULT_PROFILE_ID = "default"
    private val SHA256_HEX_REGEX = Regex("^[0-9a-f]{64}$")

    @Volatile
    private var defaultInMemoryStore = InMemoryTofuPinStore()

    @Volatile
    var defaultPinStore: TofuPinStore = defaultInMemoryStore
        private set

    fun configurePinStore(store: TofuPinStore) {
        defaultPinStore = store
    }

    fun normalizeSha256(raw: String): String =
        raw.trim().lowercase().replace(":", "").replace(" ", "")

    private fun normalizeProfileId(profileId: String): String =
        profileId.trim().ifBlank { DEFAULT_PROFILE_ID }

    private fun pinKey(host: String, port: Int): String {
        val cleanHost = host.trim().trim('[', ']').lowercase()
        val effectivePort = if (port > 0) port else 443
        return "$cleanHost:$effectivePort"
    }

    fun lastObservedCertSha256(
        host: String,
        port: Int,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        pinStore: TofuPinStore = defaultPinStore
    ): String? {
        val cleanProfile = normalizeProfileId(networkProfileId)
        val tk = pinKey(host, port)
        return pinStore.getLanTlsPin(cleanProfile, tk)?.sha256Fingerprint
    }

    fun lastObservedCertSha256(host: String): String? {
        val cleanHost = host.trim().trim('[', ']').lowercase()
        return lastObservedCertSha256(host, 443, DEFAULT_PROFILE_ID, defaultPinStore)
            ?: defaultPinStore.listPinsForProfile(DEFAULT_PROFILE_ID)
                .second
                .lastOrNull { it.targetKey.startsWith("$cleanHost:") }
                ?.sha256Fingerprint
    }

    fun clearObservedPins(
        networkProfileId: String? = null,
        pinStore: TofuPinStore = defaultPinStore
    ) {
        if (networkProfileId == null) {
            if (pinStore === defaultInMemoryStore) {
                defaultInMemoryStore = InMemoryTofuPinStore()
                defaultPinStore = defaultInMemoryStore
            } else {
                val (_, tlsPins) = pinStore.listPinsForProfile(DEFAULT_PROFILE_ID)
                tlsPins.forEach { pinStore.clearLanTlsPin(DEFAULT_PROFILE_ID, it.targetKey) }
            }
            return
        }
        val cleanProf = normalizeProfileId(networkProfileId)
        val (_, tlsPins) = pinStore.listPinsForProfile(cleanProf)
        tlsPins.forEach { pinStore.clearLanTlsPin(cleanProf, it.targetKey) }
    }

    fun computeLeafSha256(cert: X509Certificate): String =
        MessageDigest.getInstance("SHA-256")
            .digest(cert.encoded)
            .joinToString("") { "%02x".format(it) }

    private fun extractDistinguishedCn(dn: String): String =
        Regex("""(?:^|,)\s*CN=([^,]+)""", RegexOption.IGNORE_CASE)
            .find(dn)?.groupValues?.get(1)?.trim()?.trim('"').orEmpty()

    private fun sha256Equals(a: String, b: String): Boolean =
        MessageDigest.isEqual(
            a.toByteArray(Charsets.US_ASCII),
            b.toByteArray(Charsets.US_ASCII)
        )

    private fun savePin(
        pinStore: TofuPinStore,
        cleanProf: String,
        tk: String,
        sha256: String,
        subjectCn: String = "",
        issuerCn: String = ""
    ) {
        pinStore.saveLanTlsPin(
            LanTlsCertPin(
                networkProfileId = cleanProf,
                targetKey = tk,
                sha256Fingerprint = sha256,
                subjectCn = subjectCn,
                issuerCn = issuerCn,
                firstSeenMs = System.currentTimeMillis()
            )
        )
    }

    private fun savePinIfMissingOrChanged(
        pinStore: TofuPinStore,
        profileId: String,
        host: String,
        port: Int,
        sha256: String,
        subjectCn: String = "",
        issuerCn: String = ""
    ) {
        val cleanProf = normalizeProfileId(profileId)
        val tk = pinKey(host, port)
        synchronized(pinStore) {
            val existing = pinStore.getLanTlsPin(cleanProf, tk)
            if (existing != null && sha256Equals(sha256, normalizeSha256(existing.sha256Fingerprint))) {
                return
            }
            savePin(pinStore, cleanProf, tk, sha256, subjectCn, issuerCn)
        }
    }

    /**
     * Verifies and persists a LAN TLS leaf SHA-256 pin scoped by `"$networkProfileId::$host:$port"` (**C4**).
     * Preserves `firstSeenMs` without redundant store writes on matching pins and rejects mismatched pins
     * unless [allowChangedHostKey] is explicitly true.
     */
    fun verifyAndPinCertSha256(
        host: String,
        port: Int = 443,
        actualSha256: String,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        allowChangedHostKey: Boolean = false,
        pinStore: TofuPinStore = defaultPinStore,
        subjectCn: String = "",
        issuerCn: String = ""
    ): Boolean {
        val cleanProf = normalizeProfileId(networkProfileId)
        val tk = pinKey(host, port)
        val cleanActual = normalizeSha256(actualSha256)
        if (!SHA256_HEX_REGEX.matches(cleanActual)) return false
        synchronized(pinStore) {
            val existing = pinStore.getLanTlsPin(cleanProf, tk)
            if (existing != null) {
                val expected = normalizeSha256(existing.sha256Fingerprint)
                if (sha256Equals(cleanActual, expected)) {
                    return true
                }
                if (!allowChangedHostKey) {
                    return false
                }
            }
            savePin(pinStore, cleanProf, tk, cleanActual, subjectCn, issuerCn)
            return true
        }
    }

    fun createSslContextIfNeeded(
        host: String,
        allowSelfSignedLan: Boolean,
        pinnedCertSha256: String = "",
        port: Int = 443,
        allowChangedPin: Boolean = false,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        pinStore: TofuPinStore = defaultPinStore
    ): Pair<SSLContext, Boolean>? {
        val cleanHost = host.trim().trim('[', ']').lowercase()
        val effectivePort = if (port > 0) port else 443
        val cleanProf = normalizeProfileId(networkProfileId)
        val endpointKey = pinKey(cleanHost, effectivePort)
        val cleanPin = normalizeSha256(pinnedCertSha256)
        if (cleanPin.isNotEmpty() && !SHA256_HEX_REGEX.matches(cleanPin)) {
            throw SSLPeerUnverifiedException("Mã pin SHA-256 chứng chỉ TLS không hợp lệ (cần đúng 64 ký tự hex)")
        }

        val isSelfSignedLanAllowed = allowSelfSignedLan && PacketCodec.isPrivateOrLanIp(cleanHost)
        val defaultTm = TlsAuditProbeHelper.defaultX509TrustManager()
        if (isSelfSignedLanAllowed) {
            @SuppressLint("CustomX509TrustManager")
            val tm = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
                    val sysTm = defaultTm
                        ?: throw CertificateException("Hệ thống không có X509TrustManager mặc định cho xác thực client")
                    sysTm.checkClientTrusted(chain, authType)
                }

                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                    if (chain.isNullOrEmpty()) {
                        throw CertificateException("Máy chủ LAN không cung cấp chứng chỉ TLS")
                    }
                    val leaf = chain[0]
                    val actualSha = computeLeafSha256(leaf)
                    val subjectCn = extractDistinguishedCn(leaf.subjectX500Principal?.name.orEmpty())
                    val issuerCn = extractDistinguishedCn(leaf.issuerX500Principal?.name.orEmpty())
                    if (cleanPin.isNotEmpty()) {
                        if (!sha256Equals(actualSha, cleanPin)) {
                            throw CertificateException(
                                "CẢNH BÁO MITM TLS: Chứng chỉ của $endpointKey không khớp SHA-256 đã ghim! expected=$cleanPin actual=$actualSha"
                            )
                        }
                        savePinIfMissingOrChanged(pinStore, cleanProf, cleanHost, effectivePort, actualSha, subjectCn, issuerCn)
                    } else {
                        val accepted = verifyAndPinCertSha256(
                            host = cleanHost,
                            port = effectivePort,
                            actualSha256 = actualSha,
                            networkProfileId = cleanProf,
                            allowChangedHostKey = allowChangedPin,
                            pinStore = pinStore,
                            subjectCn = subjectCn,
                            issuerCn = issuerCn
                        )
                        if (!accepted) {
                            val expectedSha = pinStore.getLanTlsPin(cleanProf, endpointKey)?.sha256Fingerprint.orEmpty()
                            throw CertificateException(
                                "TLS MITM suspected: certificate SHA-256 changed for [$cleanProf] $endpointKey (expected=$expectedSha actual=$actualSha)"
                            )
                        }
                    }
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> =
                    defaultTm?.acceptedIssuers ?: emptyArray()
            }
            val ctx = SSLContext.getInstance("TLS").apply {
                init(null, arrayOf<TrustManager>(tm), SecureRandom())
            }
            return ctx to true
        }

        if (cleanPin.isNotEmpty()) {
            val sysDefaultTm = defaultTm
                ?: throw IllegalStateException("Không tìm thấy X509TrustManager mặc định của hệ thống")
            @SuppressLint("CustomX509TrustManager")
            val wrapped = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) =
                    sysDefaultTm.checkClientTrusted(chain, authType)

                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                    sysDefaultTm.checkServerTrusted(chain, authType)
                    if (chain.isNullOrEmpty()) throw CertificateException("Chuỗi chứng chỉ TLS rỗng")
                    val leaf = chain[0]
                    val actualSha = computeLeafSha256(leaf)
                    if (!sha256Equals(actualSha, cleanPin)) {
                        throw CertificateException(
                            "CẢNH BÁO MITM TLS: Chứng chỉ của $endpointKey không khớp SHA-256 đã ghim! expected=$cleanPin actual=$actualSha"
                        )
                    }
                    savePinIfMissingOrChanged(
                        pinStore,
                        cleanProf,
                        cleanHost,
                        effectivePort,
                        actualSha,
                        extractDistinguishedCn(leaf.subjectX500Principal?.name.orEmpty()),
                        extractDistinguishedCn(leaf.issuerX500Principal?.name.orEmpty())
                    )
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = sysDefaultTm.acceptedIssuers
            }
            val ctx = SSLContext.getInstance("TLS").apply {
                init(null, arrayOf<TrustManager>(wrapped), SecureRandom())
            }
            return ctx to false
        }

        return null
    }

    /**
     * Play-safe [HostnameVerifier] for pinned LAN HTTPS endpoints:
     * 1) Requires the requested hostname to match [expectedHost].
     * 2) First checks [HttpsURLConnection.getDefaultHostnameVerifier]. If it passes and an explicit
     *    [expectedPinSha256] is supplied, also verifies the leaf certificate's SHA-256 matches it.
     * 3) Otherwise, ONLY for private/RFC1918 LAN IPs with a valid non-blank SHA-256 pin (explicit
     *    [expectedPinSha256] or already-recorded TOFU pin in [pinStore]), verifies the session's leaf
     *    [X509Certificate] SHA-256 equals that pin. Fails closed (`false`) in all other cases.
     */
    fun createPinnedOrDefaultHostnameVerifier(
        expectedHost: String,
        expectedPinSha256: String,
        port: Int = 443,
        networkProfileId: String = DEFAULT_PROFILE_ID,
        pinStore: TofuPinStore? = null
    ): HostnameVerifier {
        val cleanExpectedHost = expectedHost.trim().trim('[', ']').lowercase()
        val explicitPin = normalizeSha256(expectedPinSha256)
        val cleanProf = normalizeProfileId(networkProfileId)
        val defaultVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        return HostnameVerifier { hostname, session ->
            val cleanHostname = hostname.orEmpty().trim().trim('[', ']').lowercase()
            if (cleanExpectedHost.isBlank() || cleanHostname != cleanExpectedHost) {
                return@HostnameVerifier false
            }
            val leaf = runCatching { session?.peerCertificates?.firstOrNull() as? X509Certificate }.getOrNull()
            if (defaultVerifier.verify(hostname, session)) {
                return@HostnameVerifier if (explicitPin.isNotEmpty()) {
                    SHA256_HEX_REGEX.matches(explicitPin) &&
                        leaf != null &&
                        sha256Equals(computeLeafSha256(leaf), explicitPin)
                } else {
                    true
                }
            }
            if (!PacketCodec.isPrivateOrLanIp(cleanExpectedHost)) {
                return@HostnameVerifier false
            }
            val effectivePin = explicitPin.ifBlank {
                pinStore?.let { normalizeSha256(lastObservedCertSha256(cleanExpectedHost, port, cleanProf, it).orEmpty()) }.orEmpty()
            }
            if (!SHA256_HEX_REGEX.matches(effectivePin)) {
                return@HostnameVerifier false
            }
            leaf != null && sha256Equals(computeLeafSha256(leaf), effectivePin)
        }
    }
}

/**
 * RouterOS v7+ HTTPS REST API Client (/rest/...).
 * Pure-Kotlin JSON serialization (works cleanly on Android & JVM tests).
 *
 * Security hardening:
 * - Strict HTTPS-only URL validation (no userinfo/query/fragment)
 * - Disables HTTP redirects to prevent Basic Auth credential leakage
 * - Optional TOFU leaf certificate SHA-256 pinning for LAN self-signed endpoints
 * - Strict timeouts & 128 KB response cap
 * - Hard-blocks destructive endpoints (/system/reset-configuration, /system/reboot, /system/shutdown, /user, /file)
 *   and excludes Wi-Fi security profiles from general REST writes
 * - Preserves CancellationException across all suspend paths
 */
object MikroTikRestClient {

    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000
    private const val MAX_RESPONSE_BYTES = 128 * 1024

    private val blockedWritePaths = listOf(
        "/rest/system/reset",
        "/rest/system/reboot",
        "/rest/system/shutdown",
        "/rest/user",
        "/rest/file"
    )

    private val SAFE_REST_PATH_REGEX = Regex("^/rest/[a-zA-Z0-9/_.*-]+$")
    private val COMMENT_TAG_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")
    private val LIST_NAME_REGEX = Regex("^[A-Za-z0-9_.-]{1,64}$")
    private val FILTER_ID_REGEX = Regex("^[A-Za-z0-9*._-]{1,64}$")
    private val MAC_COLON_REGEX = Regex("^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$")
    private val WIFI_FORBIDDEN_IFACE_NAMES = setOf("security", "security-profiles")

    internal fun isValidIpv4OrCidr(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.isISOControl() }) return false
        val slashIdx = trimmed.indexOf('/')
        return if (slashIdx < 0) {
            val bytes = PacketCodec.parseIpv4Bytes(trimmed) ?: return false
            bytes.any { it.toInt() != 0 }
        } else {
            val ipPart = trimmed.substring(0, slashIdx)
            val prefixPart = trimmed.substring(slashIdx + 1)
            val prefix = prefixPart.toIntOrNull() ?: return false
            if (prefix !in 1..32) return false
            val bytes = PacketCodec.parseIpv4Bytes(ipPart) ?: return false
            bytes.any { it.toInt() != 0 }
        }
    }

    internal fun isValidUnicastIpv4(raw: String): Boolean {
        val trimmed = raw.trim()
        val bytes = PacketCodec.parseIpv4Bytes(trimmed) ?: return false
        if (bytes.all { it.toInt() == 0 }) return false
        val b0 = bytes[0].toInt() and 0xFF
        return b0 < 224 && b0 != 0
    }

    internal fun isValidPortOrRange(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.isISOControl() }) return false
        val dashIdx = trimmed.indexOf('-')
        return if (dashIdx < 0) {
            trimmed.toIntOrNull()?.let { it in 1..65535 } == true
        } else {
            val start = trimmed.substring(0, dashIdx).toIntOrNull() ?: return false
            val end = trimmed.substring(dashIdx + 1).toIntOrNull() ?: return false
            start in 1..65535 && end in 1..65535 && start <= end
        }
    }

    internal fun normalizeValidMacOrNull(raw: String): String? {
        val trimmed = raw.trim()
        if (!MAC_COLON_REGEX.matches(trimmed)) return null
        val normalized = trimmed.replace('-', ':').uppercase()
        if (normalized == "00:00:00:00:00:00" || normalized == "FF:FF:FF:FF:FF:FF") return null
        val firstOctet = normalized.substring(0, 2).toIntOrNull(16) ?: return null
        if ((firstOctet and 0x01) != 0) return null
        return normalized
    }

    internal fun validateDnsServersCsv(serversCsv: String): Result<String> {
        val entries = serversCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        if (entries.isEmpty() || entries.size > 8) {
            return Result.failure(IllegalArgumentException("Danh sách DNS không hợp lệ: '$serversCsv'"))
        }
        for (ip in entries) {
            if (ip.any { it.isWhitespace() || it.isISOControl() || it == '/' || it == '?' || it == '#' }) {
                return Result.failure(IllegalArgumentException("Địa chỉ máy chủ DNS không hợp lệ: '$ip'"))
            }
            val validV4 = isValidUnicastIpv4(ip)
            val validV6 = if (!validV4 && ip.contains(':')) {
                runCatching { InetAddress.getByName(ip) is Inet6Address }.getOrDefault(false)
            } else false
            if (!validV4 && !validV6) {
                return Result.failure(IllegalArgumentException("Địa chỉ IP máy chủ DNS không hợp lệ: '$ip'"))
            }
        }
        return Result.success(entries.joinToString(","))
    }

    /**
     * Builds the nested RouterOS 7.13+ (`wifi-qcom`) PATCH JSON body required by `/rest/interface/wifi/<iface>`.
     */
    fun buildWifiQcomPatchJson(ssid: String, channelFreq: String): String = buildJsonObject {
        if (ssid.isNotBlank()) {
            putJsonObject("configuration") {
                put("ssid", ssid.trim())
            }
        }
        if (channelFreq.isNotBlank() && !channelFreq.equals("auto", true)) {
            putJsonObject("channel") {
                put("frequency", channelFreq.trim())
            }
        }
    }.toString()

    fun lastObservedCertSha256(host: String): String? = LanTlsPinning.lastObservedCertSha256(host)
    fun lastObservedCertSha256(
        host: String,
        port: Int,
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore
    ): String? = LanTlsPinning.lastObservedCertSha256(host, port, networkProfileId, pinStore)

    private inline fun <T> runCatchingNonCancel(block: () -> T): Result<T> = try {
        Result.success(block())
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        Result.failure(e)
    }

    suspend fun fetchRouterSnapshot(
        baseUrl: String,
        username: String,
        password: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): MikroTikRestSnapshot = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) {
            return@withContext MikroTikRestSnapshot(url = baseUrl, error = check.error)
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val authHeader = buildBasicAuth(username, password)

        try {
            val identityJson = runCatchingNonCancel { requestJson("GET", "$cleanBase/rest/system/identity", authHeader, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin) }.getOrNull()
            val resourceJson = requestJson("GET", "$cleanBase/rest/system/resource", authHeader, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            val ifacesJson = runCatchingNonCancel {
                requestWithProplistFallback("$cleanBase/rest/interface", "name,type,running,rx-byte,tx-byte", authHeader, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }.getOrNull()
            val leasesJson = runCatchingNonCancel {
                requestWithProplistFallback("$cleanBase/rest/ip/dhcp-server/lease", "address,mac-address,host-name,status", authHeader, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }.getOrNull()
            val wifiJson = runCatchingNonCancel {
                requestWithProplistFallback("$cleanBase/rest/interface/wifi/registration-table", "mac-address,interface,signal", authHeader, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }
                .fold(
                    onSuccess = { it },
                    onFailure = {
                        runCatchingNonCancel {
                            requestWithProplistFallback("$cleanBase/rest/interface/wireless/registration-table", "mac-address,interface,signal-strength", authHeader, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                        }.getOrNull()
                    }
                )
            val ipServicesJson = runCatchingNonCancel {
                requestWithProplistFallback("$cleanBase/rest/ip/service", "name,port,disabled,address", authHeader, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }.getOrNull()
            val fwFilterJson = runCatchingNonCancel {
                requestWithProplistFallback("$cleanBase/rest/ip/firewall/filter", ".id", authHeader, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }.getOrNull()
            val logsJson = runCatchingNonCancel {
                requestWithProplistFallback("$cleanBase/rest/log", "time,topics,message", authHeader, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }.getOrNull()

            val idObj = identityJson?.let { parseFirstObject(it) }
            val resObj = parseFirstObject(resourceJson)
            val ifaceArr = ifacesJson?.let { parseJsonArray(it) } ?: JsonArray(emptyList())
            val leaseArr = leasesJson?.let { parseJsonArray(it) } ?: JsonArray(emptyList())
            val wifiArr = wifiJson?.let { parseJsonArray(it) } ?: JsonArray(emptyList())
            val svcArr = ipServicesJson?.let { parseJsonArray(it) } ?: JsonArray(emptyList())
            val fwArr = fwFilterJson?.let { parseJsonArray(it) } ?: JsonArray(emptyList())
            val logArr = logsJson?.let { parseJsonArray(it) } ?: JsonArray(emptyList())

            val ifacesList = mutableListOf<String>()
            for (i in 0 until minOf(ifaceArr.size, 25)) {
                val o = ifaceArr[i] as? JsonObject ?: continue
                val running = if (o.optStr("running") == "true") "UP" else "DOWN"
                ifacesList += "[$running] ${o.optStr("name")} (${o.optStr("type")}) RX:${o.optStr("rx-byte", "0")} TX:${o.optStr("tx-byte", "0")}"
            }

            val leaseList = mutableListOf<String>()
            val leaseEntries = mutableListOf<DhcpLeaseEntry>()
            for (i in 0 until minOf(leaseArr.size, 100)) {
                val o = leaseArr[i] as? JsonObject ?: continue
                val addr = o.optStr("address")
                val mac = o.optStr("mac-address")
                val host = o.optStr("host-name")
                val st = o.optStr("status")
                if (addr.isNotBlank()) {
                    leaseEntries += DhcpLeaseEntry(addr, mac, host, st)
                }
                if (i < 45) {
                    leaseList += "$addr • $mac • ${host.ifBlank { "—" }} ($st)"
                }
            }

            val wifiList = mutableListOf<String>()
            for (i in 0 until minOf(wifiArr.size, 30)) {
                val o = wifiArr[i] as? JsonObject ?: continue
                val sig = o.optStr("signal").ifBlank { o.optStr("signal-strength") }
                wifiList += "${o.optStr("mac-address")} @ ${o.optStr("interface")} signal=${sig}dBm"
            }

            val servicesList = mutableListOf<String>()
            val insecureEnabled = mutableListOf<String>()
            val riskyNames = setOf("telnet", "ftp", "www", "api")
            for (i in 0 until minOf(svcArr.size, 20)) {
                val o = svcArr[i] as? JsonObject ?: continue
                val name = o.optStr("name")
                val port = o.optStr("port")
                val disabled = o.optStr("disabled") == "true"
                val addrLimit = o.optStr("address").ifBlank { "ANY" }
                servicesList += "$name:$port (${if (disabled) "DISABLED" else "ENABLED"}, allow=$addrLimit)"
                if (!disabled && name.lowercase() in riskyNames) {
                    insecureEnabled += "$name:$port"
                }
            }

            val logsList = mutableListOf<String>()
            val startLog = (logArr.size - 30).coerceAtLeast(0)
            for (i in logArr.size - 1 downTo startLog) {
                val o = logArr[i] as? JsonObject ?: continue
                logsList += "[${o.optStr("time")}] (${o.optStr("topics")}) ${o.optStr("message")}"
            }

            MikroTikRestSnapshot(
                url = cleanBase,
                identity = idObj?.optStr("name").orEmpty(),
                version = resObj.optStr("version"),
                boardName = resObj.optStr("board-name"),
                uptime = resObj.optStr("uptime"),
                cpuLoad = resObj.optStr("cpu-load", "0"),
                freeMemory = resObj.optStr("free-memory", "0"),
                totalMemory = resObj.optStr("total-memory", "0"),
                interfacesCount = ifaceArr.size,
                interfacesSummary = ifacesList,
                dhcpLeasesCount = leaseArr.size,
                dhcpLeasesSummary = leaseList,
                dhcpLeaseEntries = leaseEntries,
                wifiClientsSummary = wifiList,
                ipServicesSummary = servicesList,
                enabledInsecureServices = insecureEnabled,
                firewallFilterCount = fwArr.size,
                recentLogs = logsList
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            MikroTikRestSnapshot(url = cleanBase, error = e.message ?: "Lỗi kết nối MikroTik REST HTTPS")
        }
    }

    suspend fun blockIpAddressList(
        baseUrl: String,
        username: String,
        password: String,
        targetIp: String,
        listName: String = "NetSentinel_Block",
        comment: String = "AI-SOC Blocked",
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val cleanTarget = targetIp.trim()
        if (!isValidIpv4OrCidr(cleanTarget)) {
            return@withContext Result.failure(IllegalArgumentException("Địa chỉ IPv4/CIDR cần chặn không hợp lệ: '$targetIp'"))
        }
        val cleanList = listName.trim()
        if (!LIST_NAME_REGEX.matches(cleanList)) {
            return@withContext Result.failure(IllegalArgumentException("Tên address-list không hợp lệ: '$listName'"))
        }
        val safeComment = comment.trim().take(120)
        val body = buildJsonObject {
            put("list", cleanList)
            put("address", cleanTarget)
            put("comment", safeComment)
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/address-list", body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            .map { "Đã chặn $cleanTarget trong address-list '$cleanList' qua RouterOS REST HTTPS" }
    }

    suspend fun disableIpService(
        baseUrl: String,
        username: String,
        password: String,
        serviceName: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        val cleanSvc = serviceName.trim().lowercase()
        if (cleanSvc !in setOf("telnet", "ftp", "www", "api", "winbox", "ssh", "www-ssl", "api-ssl")) {
            return@withContext Result.failure(IllegalArgumentException("Tên dịch vụ RouterOS không hợp lệ: $serviceName"))
        }
        runCatchingNonCancel {
            val svcJson = requestJson("GET", "$cleanBase/rest/ip/service", auth, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            val arr = parseJsonArray(svcJson)
            var foundId: String? = null
            for (el in arr) {
                val o = el as? JsonObject ?: continue
                if (o.optStr("name").equals(cleanSvc, ignoreCase = true)) {
                    foundId = o.optStr(".id")
                    break
                }
            }
            val targetId = foundId?.takeIf { it.isNotBlank() }
                ?: throw IllegalStateException("Không tìm thấy dịch vụ '$cleanSvc' trên RouterOS")
            val setBody = buildJsonObject {
                put(".id", targetId)
                put("disabled", "true")
            }.toString()
            runCatchingNonCancel {
                requestJson("POST", "$cleanBase/rest/ip/service/set", auth, setBody, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }.fold(
                onSuccess = { it },
                onFailure = {
                    val patchBody = buildJsonObject { put("disabled", "true") }.toString()
                    requestJson("PATCH", "$cleanBase/rest/ip/service/$targetId", auth, patchBody, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                }
            )
            "Đã tắt dịch vụ '$cleanSvc' (.id=$targetId) thành công trên MikroTik REST!"
        }
    }

    suspend fun fetchDnsServers(
        baseUrl: String,
        username: String,
        password: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        runCatchingNonCancel {
            val dnsJson = requestJson("GET", "$cleanBase/rest/ip/dns", auth, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            val obj = parseFirstObject(dnsJson)
            obj.optStr("servers").trim()
        }
    }

    suspend fun configureSecureDns(
        baseUrl: String,
        username: String,
        password: String,
        serversCsv: String,
        allowSelfSignedLan: Boolean = false,
        allowRemoteRequests: Boolean? = null,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val validServers = validateDnsServersCsv(serversCsv)
            .getOrElse { return@withContext Result.failure(it) }
        // Important #4: Do NOT hardcode allow-remote-requests=yes (preserves prior setting unless explicitly provided)
        val body = buildJsonObject {
            put("servers", validServers)
            if (allowRemoteRequests != null) {
                put("allow-remote-requests", if (allowRemoteRequests) "yes" else "no")
            }
        }.toString()
        executeRestWrite(baseUrl, username, password, "POST", "/rest/ip/dns/set", body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            .map { "Đã cập nhật DNS an toàn ($validServers) trên MikroTik REST!" }
    }

    /**
     * Explicit alias used by reversible autonomous remediation & DNS rollback flows.
     */
    suspend fun setDnsServers(
        baseUrl: String,
        username: String,
        password: String,
        serversCsv: String,
        allowSelfSignedLan: Boolean = false,
        allowRemoteRequests: Boolean? = null,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = configureSecureDns(
        baseUrl = baseUrl,
        username = username,
        password = password,
        serversCsv = serversCsv,
        allowSelfSignedLan = allowSelfSignedLan,
        allowRemoteRequests = allowRemoteRequests,
        pinnedCertSha256 = pinnedCertSha256,
        networkProfileId = networkProfileId,
        pinStore = pinStore,
        allowChangedPin = allowChangedPin
    )

    suspend fun addFirewallDropPort(
        baseUrl: String,
        username: String,
        password: String,
        chain: String,
        protocol: String,
        dstPort: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val safeChain = chain.lowercase().takeIf { it in setOf("input", "forward", "output") } ?: "input"
        val safeProto = protocol.lowercase().takeIf { it in setOf("tcp", "udp") } ?: "tcp"
        val body = buildJsonObject {
            put("chain", safeChain)
            put("protocol", safeProto)
            put("dst-port", dstPort.trim())
            put("action", "drop")
            put("comment", comment.ifBlank { "NetSentinel-AI Drop $safeProto/$dstPort" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/filter", body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            .map { "Đã thêm rule DROP $safeProto/$dstPort (chain=$safeChain) trên MikroTik Firewall!" }
    }

    /**
     * Adds an exact single-port DROP rule with an exact reversible [commentTag] on `/rest/ip/firewall/filter`
     * and returns the RouterOS rule `.id` (or [commentTag] if omitted by the router).
     */
    suspend fun addFirewallDropPortTagged(
        baseUrl: String,
        username: String,
        password: String,
        port: Int,
        commentTag: String,
        protocol: String = "tcp",
        chain: String = "input",
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        if (port !in 1..65535) {
            return@withContext Result.failure(IllegalArgumentException("Cổng firewall phải nằm trong dải 1..65535 (nhận: $port)"))
        }
        val cleanTag = commentTag.trim()
        if (!COMMENT_TAG_REGEX.matches(cleanTag)) {
            return@withContext Result.failure(IllegalArgumentException("Nhãn comment firewall không hợp lệ (chỉ cho phép A-Z, a-z, 0-9, '-', '_', tối đa 64 ký tự)"))
        }
        val cleanProto = protocol.trim().lowercase()
        if (cleanProto !in setOf("tcp", "udp")) {
            return@withContext Result.failure(IllegalArgumentException("Giao thức firewall không hợp lệ: '$protocol' (chỉ chấp nhận tcp hoặc udp)"))
        }
        val cleanChain = chain.trim().lowercase()
        if (cleanChain !in setOf("input", "forward", "output")) {
            return@withContext Result.failure(IllegalArgumentException("Chain firewall không hợp lệ: '$chain'"))
        }
        val restPath = "/rest/ip/firewall/filter"
        if (!RouterAutomationEngine.isAllowlistedMikroTikRestWrite(restPath)) {
            return@withContext Result.failure(SecurityException("Chặn bảo vệ: đường dẫn '$restPath' không nằm trong danh sách cho phép"))
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        val body = buildJsonObject {
            put("chain", cleanChain)
            put("protocol", cleanProto)
            put("dst-port", port.toString())
            put("action", "drop")
            put("comment", cleanTag)
        }.toString()
        runCatchingNonCancel {
            val resp = requestJson("PUT", "$cleanBase$restPath", auth, body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            val obj = runCatching { parseFirstObject(resp) }.getOrNull()
            obj?.optStr(".id")?.trim()?.takeIf { it.isNotBlank() }
                ?: obj?.optStr("ret")?.trim()?.takeIf { it.isNotBlank() }
                ?: cleanTag
        }
    }

    /**
     * Lists `/rest/ip/firewall/filter` and deletes every rule whose `comment` matches [commentTag] exactly,
     * returning the number of deleted rules. Fails closed on blank/invalid IDs or non-HTTPS URLs.
     */
    suspend fun removeFirewallFilterByComment(
        baseUrl: String,
        username: String,
        password: String,
        commentTag: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<Int> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val cleanTag = commentTag.trim()
        if (!COMMENT_TAG_REGEX.matches(cleanTag)) {
            return@withContext Result.failure(IllegalArgumentException("Nhãn comment firewall không hợp lệ: '$commentTag'"))
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        runCatchingNonCancel {
            val rawList = requestJson("GET", "$cleanBase/rest/ip/firewall/filter", auth, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            val arr = parseJsonArray(rawList)
            var removed = 0
            for (el in arr) {
                val obj = el as? JsonObject ?: continue
                if (obj.optStr("comment") != cleanTag) continue
                val id = obj.optStr(".id").trim()
                if (!FILTER_ID_REGEX.matches(id) || id.contains("..")) {
                    throw SecurityException("ID rule firewall '$id' không hợp lệ để xóa")
                }
                val deletePath = "/rest/ip/firewall/filter/$id"
                if (!RouterAutomationEngine.isAllowlistedMikroTikRestWrite(deletePath)) {
                    throw SecurityException("Chặn bảo vệ: đường dẫn '$deletePath' không nằm trong danh sách cho phép")
                }
                requestJson("DELETE", "$cleanBase$deletePath", auth, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                removed++
            }
            removed
        }
    }

    suspend fun isolateHostFromWan(
        baseUrl: String,
        username: String,
        password: String,
        srcAddress: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val body = buildJsonObject {
            put("chain", "forward")
            put("src-address", srcAddress.trim())
            put("dst-address-type", "!local")
            put("action", "drop")
            put("comment", comment.ifBlank { "NetSentinel-AI Isolate WAN $srcAddress" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/filter", body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            .map { "Đã cô lập chiều ra Internet cho $srcAddress trên MikroTik (vẫn truy cập LAN bình thường)!" }
    }

    suspend fun setSimpleQueueLimit(
        baseUrl: String,
        username: String,
        password: String,
        targetIp: String,
        maxLimit: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val body = buildJsonObject {
            put("name", "NetSentinel_QoS_${targetIp.replace(".", "_").replace("/", "_")}")
            put("target", targetIp.trim())
            put("max-limit", maxLimit.trim())
            put("comment", comment.ifBlank { "NetSentinel-AI QoS Limit" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/queue/simple", body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            .map { "Đã giới hạn băng thông $targetIp ở mức $maxLimit trên MikroTik!" }
    }

    suspend fun addNatPortForward(
        baseUrl: String,
        username: String,
        password: String,
        protocol: String,
        wanPort: String,
        lanIp: String,
        lanPort: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val safeProto = protocol.trim().lowercase().takeIf { it in setOf("tcp", "udp") }
            ?: return@withContext Result.failure(IllegalArgumentException("Giao thức NAT không hợp lệ: '$protocol' (chỉ hỗ trợ tcp/udp)"))
        val cleanWanPort = wanPort.trim()
        val cleanLanPort = lanPort.trim()
        if (!isValidPortOrRange(cleanWanPort)) {
            return@withContext Result.failure(IllegalArgumentException("Cổng WAN NAT không hợp lệ: '$wanPort'"))
        }
        if (!isValidPortOrRange(cleanLanPort)) {
            return@withContext Result.failure(IllegalArgumentException("Cổng LAN NAT không hợp lệ: '$lanPort'"))
        }
        val cleanLanIp = lanIp.trim()
        if (!isValidUnicastIpv4(cleanLanIp)) {
            return@withContext Result.failure(IllegalArgumentException("Địa chỉ IP LAN đích không hợp lệ: '$lanIp'"))
        }
        val body = buildJsonObject {
            put("chain", "dstnat")
            put("protocol", safeProto)
            put("dst-port", cleanWanPort)
            put("action", "dst-nat")
            put("to-addresses", cleanLanIp)
            put("to-ports", cleanLanPort)
            put("comment", comment.ifBlank { "NetSentinel-AI PortForward $safeProto/$cleanWanPort -> $cleanLanIp:$cleanLanPort" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/firewall/nat", body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            .map { "Đã mở NAT Port Forward $safeProto:$cleanWanPort -> $cleanLanIp:$cleanLanPort trên MikroTik!" }
    }

    suspend fun addStaticDhcpLease(
        baseUrl: String,
        username: String,
        password: String,
        ip: String,
        mac: String,
        comment: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val cleanIp = ip.trim()
        if (!isValidUnicastIpv4(cleanIp)) {
            return@withContext Result.failure(IllegalArgumentException("Địa chỉ IPv4 DHCP lease không hợp lệ: '$ip'"))
        }
        val normalizedMac = normalizeValidMacOrNull(mac)
            ?: return@withContext Result.failure(IllegalArgumentException("Địa chỉ MAC DHCP lease không hợp lệ: '$mac'"))
        val body = buildJsonObject {
            put("address", cleanIp)
            put("mac-address", normalizedMac)
            put("comment", comment.ifBlank { "NetSentinel-AI Static Lease" })
        }.toString()
        executeRestWrite(baseUrl, username, password, "PUT", "/rest/ip/dhcp-server/lease", body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            .map { "Đã cố định IP $cleanIp cho MAC $normalizedMac trên DHCP Server MikroTik!" }
    }

    suspend fun configureWifiBasic(
        baseUrl: String,
        username: String,
        password: String,
        ifaceName: String,
        ssid: String,
        channelFreq: String,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val cleanIface = ifaceName.trim()
        if (cleanIface.isEmpty() ||
            cleanIface.contains('/') ||
            cleanIface.contains('\\') ||
            cleanIface.contains("..") ||
            cleanIface.contains('%') ||
            cleanIface.contains('?') ||
            cleanIface.contains('#') ||
            cleanIface.any { it.isISOControl() } ||
            cleanIface.lowercase() in WIFI_FORBIDDEN_IFACE_NAMES
        ) {
            return@withContext Result.failure(
                IllegalArgumentException("Tên giao diện Wi-Fi không hợp lệ hoặc chứa ký tự đường dẫn bị cấm: '$ifaceName'")
            )
        }
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))

        val encodedSegment = URLEncoder.encode(cleanIface, "UTF-8").replace("+", "%20")
        val legacyFlatPatch = buildJsonObject {
            if (ssid.isNotBlank()) put("ssid", ssid.trim())
            if (channelFreq.isNotBlank() && !channelFreq.equals("auto", true)) put("frequency", channelFreq.trim())
        }.toString()
        val wifiQcomPatch = buildWifiQcomPatchJson(ssid, channelFreq)

        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        runCatchingNonCancel {
            runCatchingNonCancel {
                requestJson("PATCH", "$cleanBase/rest/interface/wireless/$encodedSegment", auth, legacyFlatPatch, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            }.fold(
                onSuccess = { it },
                onFailure = {
                    // RouterOS 7.13+ wifi-qcom expects nested configuration.ssid / channel.frequency JSON;
                    // fallback to flat JSON for earlier RouterOS 7.x wifiwave2 builds.
                    runCatchingNonCancel {
                        requestJson("PATCH", "$cleanBase/rest/interface/wifi/$encodedSegment", auth, wifiQcomPatch, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                    }.getOrElse {
                        requestJson("PATCH", "$cleanBase/rest/interface/wifi/$encodedSegment", auth, legacyFlatPatch, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                    }
                }
            )
            "Đã cập nhật Wi-Fi '$cleanIface' (SSID=${ssid.ifBlank { "giữ nguyên" }}, kênh/tần số=${channelFreq.ifBlank { "auto" }}) trên MikroTik!"
        }
    }

    suspend fun executeRestWrite(
        baseUrl: String,
        username: String,
        password: String,
        method: String,
        restPath: String,
        jsonBody: String?,
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val normMethod = method.trim().uppercase()
        if (normMethod !in setOf("POST", "PUT", "PATCH", "DELETE")) {
            return@withContext Result.failure(IllegalArgumentException("HTTP Method không được phép: $normMethod"))
        }
        val rawPath = if (restPath.startsWith("/")) restPath.trim() else "/${restPath.trim()}"
        val cleanPath = rawPath.replace(Regex("/+"), "/")
        val lowerPath = cleanPath.lowercase()
        if (!SAFE_REST_PATH_REGEX.matches(cleanPath) || cleanPath.contains("..")) {
            return@withContext Result.failure(IllegalArgumentException("Đường dẫn RouterOS REST không hợp lệ (chỉ chấp nhận /rest/... không chứa '..', '%', '?', '#', khoảng trắng)"))
        }
        if (blockedWritePaths.any { lowerPath == it || lowerPath.startsWith("$it/") }) {
            return@withContext Result.failure(SecurityException("Chặn bảo vệ: không cho phép gọi endpoint phá hủy '$cleanPath'"))
        }
        if (!RouterAutomationEngine.isAllowlistedMikroTikRestWrite(cleanPath)) {
            return@withContext Result.failure(SecurityException("Chặn bảo vệ: đường dẫn RouterOS REST '$cleanPath' không nằm trong danh sách quản trị phòng thủ được phép"))
        }
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)
        runCatchingNonCancel {
            val resp = requestJson(normMethod, "$cleanBase$cleanPath", auth, jsonBody, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
            if (resp.isBlank()) "OK ($normMethod $cleanPath)" else resp.take(260)
        }
    }

    /**
     * Executes explicitly user-confirmed high-risk RouterOS REST operations
     * (`ROUTER_REBOOT`, `ROUTER_FACTORY_RESET`, `ROUTER_WIFI_PASSWORD_CHANGE`).
     * Never reachable from `executeRestWrite` (which keeps `blockedWritePaths` locked down).
     */
    suspend fun executeConfirmedHighRiskAction(
        baseUrl: String,
        username: String,
        password: String,
        actionType: AiAppCommandTarget,
        payload: String = "",
        allowSelfSignedLan: Boolean = false,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL MikroTik REST")
        if (!check.ok) return@withContext Result.failure(IllegalArgumentException(check.error))
        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val auth = buildBasicAuth(username, password)

        when (actionType) {
            AiAppCommandTarget.ROUTER_REBOOT -> runCatchingNonCancel {
                requestJson("POST", "$cleanBase/rest/system/reboot", auth, "{}", allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                "Đã gửi lệnh khởi động lại RouterOS (/rest/system/reboot) theo xác nhận của bạn."
            }

            AiAppCommandTarget.ROUTER_FACTORY_RESET -> runCatchingNonCancel {
                // Important #5: Keep default factory config (no-defaults=no) so IP/DHCP/Wi-Fi are NOT bricked!
                val body = buildJsonObject {
                    put("no-defaults", "no")
                }.toString()
                requestJson("POST", "$cleanBase/rest/system/reset-configuration", auth, body, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                "Đã gửi lệnh khôi phục cài đặt gốc RouterOS (/rest/system/reset-configuration) theo xác nhận của bạn."
            }

            AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> runCatchingNonCancel {
                val hasScope = payload.contains("::")
                val targetName = if (hasScope) payload.substringBefore("::").trim() else ""
                val newPass = (if (hasScope) payload.substringAfter("::") else payload).trim()
                require(newPass.length in 8..63) {
                    "Mật khẩu Wi-Fi WPA2/WPA3 phải dài từ 8 đến 63 ký tự"
                }
                require(!newPass.any { it == '\r' || it == '\n' }) {
                    "Mật khẩu Wi-Fi không được chứa ký tự xuống dòng"
                }

                // Try RouterOS v7 Wi-Fi Wave2/CAPsMAN (/rest/interface/wifi/security) first, fallback to legacy wireless security-profiles
                val wave2Result = runCatchingNonCancel {
                    val secJson = requestJson("GET", "$cleanBase/rest/interface/wifi/security", auth, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                    val arr = parseJsonArray(secJson)
                    var id: String? = null
                    for (el in arr) {
                        val o = el as? JsonObject ?: continue
                        val nm = o.optStr("name")
                        if (targetName.isNotBlank() && nm.equals(targetName, ignoreCase = true)) {
                            id = o.optStr(".id")
                            break
                        }
                        if (id == null) id = o.optStr(".id")
                    }
                    val targetId = id?.takeIf { it.isNotBlank() } ?: throw IllegalStateException("No wifi security profile")
                    val patch = buildJsonObject { put("passphrase", newPass) }.toString()
                    requestJson("PATCH", "$cleanBase/rest/interface/wifi/security/$targetId", auth, patch, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                    "Đã đổi mật khẩu Wi-Fi (Wave2 security .id=$targetId) thành công trên MikroTik REST!"
                }
                wave2Result.getOrElse {
                    val legacyJson = requestJson("GET", "$cleanBase/rest/interface/wireless/security-profiles", auth, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                    val arr = parseJsonArray(legacyJson)
                    var id: String? = null
                    for (el in arr) {
                        val o = el as? JsonObject ?: continue
                        val nm = o.optStr("name")
                        if ((targetName.isNotBlank() && nm.equals(targetName, ignoreCase = true)) ||
                            (targetName.isBlank() && nm.equals("default", ignoreCase = true))
                        ) {
                            id = o.optStr(".id")
                            break
                        }
                        if (id == null) id = o.optStr(".id")
                    }
                    val targetId = id?.takeIf { it.isNotBlank() }
                        ?: throw IllegalStateException("Không tìm thấy security-profile Wi-Fi trên RouterOS")
                    val patch = buildJsonObject {
                        put("wpa2-pre-shared-key", newPass)
                        put("wpa-pre-shared-key", newPass)
                    }.toString()
                    requestJson("PATCH", "$cleanBase/rest/interface/wireless/security-profiles/$targetId", auth, patch, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
                    "Đã đổi mật khẩu Wi-Fi (security-profile .id=$targetId) thành công trên MikroTik REST!"
                }
            }

            else -> Result.failure(
                IllegalArgumentException("Thao tác '${actionType.name}' không thuộc nhóm lệnh RouterOS rủi ro cao được hỗ trợ")
            )
        }
    }

    private fun buildBasicAuth(username: String, password: String): String =
        "Basic " + Base64.getEncoder().encodeToString("$username:$password".toByteArray(Charsets.UTF_8))

    private fun requestWithProplistFallback(
        endpointUrl: String,
        proplist: String,
        authHeader: String,
        allowSelfSignedLan: Boolean,
        pinnedCertSha256: String,
        networkProfileId: String,
        pinStore: TofuPinStore,
        allowChangedPin: Boolean
    ): String {
        return runCatchingNonCancel {
            requestJson("GET", "$endpointUrl?.proplist=$proplist", authHeader, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
        }.getOrElse {
            requestJson("GET", endpointUrl, authHeader, null, allowSelfSignedLan, pinnedCertSha256, networkProfileId, pinStore, allowChangedPin)
        }
    }

    private fun requestJson(
        method: String,
        urlStr: String,
        authHeader: String,
        jsonBody: String?,
        allowSelfSignedLan: Boolean,
        pinnedCertSha256: String = "",
        networkProfileId: String = "default",
        pinStore: TofuPinStore = LanTlsPinning.defaultPinStore,
        allowChangedPin: Boolean = false
    ): String {
        val parsedUrl = URL(urlStr)
        val conn = try {
            (parsedUrl.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                instanceFollowRedirects = false
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Authorization", authHeader)
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "NetSentinelOS/4.0")
                if (jsonBody != null && method in setOf("POST", "PUT", "PATCH")) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                }
            }
        } catch (e: ProtocolException) {
            if (method == "PATCH" && parsedUrl.protocol.equals("https", ignoreCase = true)) {
                return requestHttpsPatchViaSslSocket(
                    parsedUrl = parsedUrl,
                    authHeader = authHeader,
                    jsonBody = jsonBody,
                    allowSelfSignedLan = allowSelfSignedLan,
                    pinnedCertSha256 = pinnedCertSha256,
                    networkProfileId = networkProfileId,
                    pinStore = pinStore,
                    allowChangedPin = allowChangedPin
                )
            }
            throw e
        }
        if (conn is HttpsURLConnection) {
            val effectivePort = if (parsedUrl.port > 0) parsedUrl.port else parsedUrl.defaultPort.takeIf { it > 0 } ?: 443
            val sslInfo = LanTlsPinning.createSslContextIfNeeded(
                host = parsedUrl.host,
                allowSelfSignedLan = allowSelfSignedLan,
                pinnedCertSha256 = pinnedCertSha256,
                port = effectivePort,
                allowChangedPin = allowChangedPin,
                networkProfileId = networkProfileId,
                pinStore = pinStore
            )
            if (sslInfo != null) {
                conn.sslSocketFactory = sslInfo.first.socketFactory
                if (sslInfo.second) {
                    conn.hostnameVerifier = LanTlsPinning.createPinnedOrDefaultHostnameVerifier(
                        expectedHost = parsedUrl.host,
                        expectedPinSha256 = pinnedCertSha256,
                        port = effectivePort,
                        networkProfileId = networkProfileId,
                        pinStore = pinStore
                    )
                }
            }
        }
        try {
            if (jsonBody != null && method in setOf("POST", "PUT", "PATCH")) {
                conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val out = ByteArrayOutputStream()
            stream?.use { inp ->
                val buf = ByteArray(4096)
                var total = 0
                while (true) {
                    val r = inp.read(buf)
                    if (r <= 0) break
                    total += r
                    if (total > MAX_RESPONSE_BYTES) {
                        throw IllegalStateException("Phản hồi RouterOS vượt giới hạn 128 KB")
                    }
                    out.write(buf, 0, r)
                }
            }
            val body = out.toString("UTF-8")
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code từ RouterOS REST (${body.take(140)})")
            }
            return body
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Direct HTTP/1.1 `PATCH` over pinned TLS [SSLSocket] used when the platform [HttpURLConnection]
     * stack (such as HotSpot JVM `sun.net.www.protocol.https`) rejects `requestMethod = "PATCH"`.
     */
    private fun requestHttpsPatchViaSslSocket(
        parsedUrl: URL,
        authHeader: String,
        jsonBody: String?,
        allowSelfSignedLan: Boolean,
        pinnedCertSha256: String,
        networkProfileId: String,
        pinStore: TofuPinStore,
        allowChangedPin: Boolean
    ): String {
        val effectivePort = if (parsedUrl.port > 0) parsedUrl.port else parsedUrl.defaultPort.takeIf { it > 0 } ?: 443
        val sslInfo = LanTlsPinning.createSslContextIfNeeded(
            host = parsedUrl.host,
            allowSelfSignedLan = allowSelfSignedLan,
            pinnedCertSha256 = pinnedCertSha256,
            port = effectivePort,
            allowChangedPin = allowChangedPin,
            networkProfileId = networkProfileId,
            pinStore = pinStore
        )
        val sslFactory = (sslInfo?.first ?: SSLContext.getDefault()).socketFactory
        val sock = sslFactory.createSocket() as SSLSocket
        sock.use { s ->
            if (sslInfo == null || !sslInfo.second) {
                s.sslParameters = s.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
                }
            }
            s.connect(java.net.InetSocketAddress(parsedUrl.host, effectivePort), CONNECT_TIMEOUT_MS)
            s.soTimeout = READ_TIMEOUT_MS
            s.startHandshake()

            val pathWithQuery = buildString {
                append(parsedUrl.path.ifBlank { "/" })
                if (!parsedUrl.query.isNullOrBlank()) append("?").append(parsedUrl.query)
            }
            val hostHeader = if (parsedUrl.port > 0) "${parsedUrl.host}:${parsedUrl.port}" else parsedUrl.host
            val bodyBytes = jsonBody?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
            val reqHead = buildString {
                append("PATCH $pathWithQuery HTTP/1.1\r\n")
                append("Host: $hostHeader\r\n")
                append("Authorization: $authHeader\r\n")
                append("Accept: application/json\r\n")
                append("User-Agent: NetSentinelOS/4.0\r\n")
                if (bodyBytes.isNotEmpty()) {
                    append("Content-Type: application/json; charset=utf-8\r\n")
                }
                append("Content-Length: ${bodyBytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }
            s.outputStream.write(reqHead.toByteArray(Charsets.ISO_8859_1))
            if (bodyBytes.isNotEmpty()) s.outputStream.write(bodyBytes)
            s.outputStream.flush()

            val inp = s.inputStream
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            while (true) {
                val r = inp.read(buf)
                if (r <= 0) break
                total += r
                if (total > MAX_RESPONSE_BYTES + 8192) {
                    throw IllegalStateException("Phản hồi RouterOS vượt giới hạn 128 KB")
                }
                out.write(buf, 0, r)
            }
            val raw = out.toString("UTF-8")
            val headerPart = raw.substringBefore("\r\n\r\n")
            val bodyPart = raw.substringAfter("\r\n\r\n", "")
            val code = Regex("""^HTTP/\d\.\d\s+(\d{3})\b""").find(headerPart)?.groupValues?.get(1)?.toIntOrNull()
                ?: throw IllegalStateException("Phản hồi HTTP PATCH không hợp lệ từ RouterOS")
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code từ RouterOS REST (${bodyPart.take(140)})")
            }
            return bodyPart
        }
    }

    private fun parseFirstObject(raw: String): JsonObject {
        val t = raw.trim()
        if (t.isEmpty()) return JsonObject(emptyMap())
        return when (val el = Json.parseToJsonElement(t)) {
            is JsonArray -> (el.firstOrNull() as? JsonObject) ?: JsonObject(emptyMap())
            is JsonObject -> el
            else -> JsonObject(emptyMap())
        }
    }

    private fun parseJsonArray(raw: String): JsonArray {
        val t = raw.trim()
        if (t.isEmpty()) return JsonArray(emptyList())
        return when (val el = Json.parseToJsonElement(t)) {
            is JsonArray -> el
            is JsonObject -> JsonArray(listOf(el))
            else -> JsonArray(emptyList())
        }
    }

    private fun JsonObject.optStr(key: String, default: String = ""): String =
        (this[key] as? JsonPrimitive)?.contentOrNull ?: default
}
