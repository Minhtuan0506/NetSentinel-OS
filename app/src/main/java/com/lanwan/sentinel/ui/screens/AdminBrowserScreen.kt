package com.lanwan.sentinel.ui.screens

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.net.http.SslCertificate
import android.net.http.SslError
import android.os.Build
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.HttpAuthHandler
import android.webkit.RenderProcessGoneDetail
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.webkit.WebSettingsCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.CommandRiskLevel
import com.lanwan.sentinel.model.LanTlsCertPin
import com.lanwan.sentinel.model.RouterCommandTarget
import com.lanwan.sentinel.model.RouterProfile
import com.lanwan.sentinel.model.WebDomAction
import com.lanwan.sentinel.model.WebDomActionType
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.net.URL
import java.security.MessageDigest

/** Strict cross-profile router isolation: never leaks unbound/other-profile routers when [activeProfileId] is set. */
fun filterProfileRoutersForBrowser(
    routers: List<RouterProfile>,
    activeProfileId: String
): List<RouterProfile> =
    if (activeProfileId.isNotBlank()) routers.filter { it.networkProfileId == activeProfileId }
    else routers

object WebViewSecurityPolicy {
    enum class SslDecision { PROCEED, PROMPT_TOFU, CANCEL }
    enum class RetainedLoadDecision { KEEP_EXISTING, LOAD_URL }

    fun extractHost(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return ""
        val u = runCatching { URL(trimmed) }.getOrNull() ?: return ""
        val scheme = u.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return ""
        return u.host.trim().trim('[', ']').lowercase()
    }

    fun extractHostPortKey(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return ""
        val u = runCatching { URL(trimmed) }.getOrNull() ?: return ""
        val scheme = u.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return ""
        val host = u.host.trim().trim('[', ']').lowercase()
        if (host.isEmpty()) return ""
        val port = when {
            u.port in 1..65535 -> u.port
            scheme == "https" -> 443
            else -> 80
        }
        return "$host:$port"
    }

    fun normalizePinTargetKey(rawKey: String, defaultPort: Int = 443): String {
        val clean = rawKey.trim().lowercase()
        if (clean.isEmpty()) return ""
        if (clean.contains("://")) return extractHostPortKey(clean)
        val colonIdx = clean.lastIndexOf(':')
        if (colonIdx > 0 && clean.indexOf(']') < colonIdx) {
            val host = clean.substring(0, colonIdx).trim('[', ']')
            val port = clean.substring(colonIdx + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: defaultPort
            return if (host.isNotEmpty()) "$host:$port" else ""
        }
        val host = clean.trim('[', ']')
        return if (host.isNotEmpty()) "$host:$defaultPort" else ""
    }

    fun decideRetainedInitialUrlAction(
        initialUrl: String,
        hasWebView: Boolean,
        currentWebUrl: String?,
        lastConsumedInitialUrl: String,
        openSeq: Long,
        lastConsumedOpenSeq: Long
    ): RetainedLoadDecision {
        if (initialUrl.isBlank()) return RetainedLoadDecision.KEEP_EXISTING
        if (!hasWebView) return RetainedLoadDecision.LOAD_URL
        val isExplicitNewRequest = openSeq > 0L && openSeq != lastConsumedOpenSeq
        val initialUrlChanged = initialUrl != lastConsumedInitialUrl
        if (!isExplicitNewRequest && !initialUrlChanged) {
            return RetainedLoadDecision.KEEP_EXISTING
        }
        return if (isExplicitNewRequest || currentWebUrl != initialUrl) {
            RetainedLoadDecision.LOAD_URL
        } else {
            RetainedLoadDecision.KEEP_EXISTING
        }
    }

    fun isSafeHttpOrHttpsScheme(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return false
        val u = runCatching { URL(trimmed) }.getOrNull() ?: return false
        val scheme = u.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return false
        return u.host.trim().trim('[', ']').isNotEmpty()
    }

    /**
     * Shared safe HTTP/HTTPS URL normalizer across AdminBrowserScreen & DeviceWebAdminTab.
     * Rejects javascript:, file:, content:, data:, intent: and malformed URLs.
     */
    fun normalizeHttpOrHttpsInput(rawUrl: String): String? {
        val clean = rawUrl.trim()
        if (clean.isEmpty() || clean.any { it.isISOControl() }) return null
        val hasExplicitScheme = clean.contains("://") ||
            clean.startsWith("javascript:", ignoreCase = true) ||
            clean.startsWith("data:", ignoreCase = true) ||
            clean.startsWith("file:", ignoreCase = true) ||
            clean.startsWith("content:", ignoreCase = true) ||
            clean.startsWith("intent:", ignoreCase = true)
        val full = if (hasExplicitScheme) clean else "http://$clean"
        return if (isSafeHttpOrHttpsScheme(full)) full else null
    }

    fun resolveWebAdminUrl(rawHostOrUrl: String, defaultPort: Int = 80, useTls: Boolean = false): String? {
        val clean = rawHostOrUrl.trim()
        if (clean.isEmpty()) return null
        if (clean.contains("://") || clean.startsWith("javascript:", true) || clean.startsWith("file:", true) ||
            clean.startsWith("content:", true) || clean.startsWith("intent:", true) || clean.startsWith("data:", true)
        ) {
            return normalizeHttpOrHttpsInput(clean)
        }
        val hostPart = clean.trim('[', ']')
        val scheme = if (useTls || defaultPort in setOf(443, 8443, 8006, 5001)) "https" else "http"
        val suffix = if (defaultPort !in 1..65535 || defaultPort == 80 || defaultPort == 443) "" else ":$defaultPort"
        return normalizeHttpOrHttpsInput("$scheme://$hostPart$suffix")
    }

    fun shouldAllowNavigationUrl(
        targetUrl: String,
        committedUrl: String,
        enforceAllowlist: Boolean
    ): Boolean {
        if (!isSafeHttpOrHttpsScheme(targetUrl)) return false
        if (!enforceAllowlist) return true
        return WebViewAiBridge.isAllowlistedBrowserUrl(targetUrl, committedUrl)
    }

    fun canAutofillCredentialsForCommittedUrl(
        committedUrl: String,
        credentialHost: String
    ): Boolean {
        val cleanUrl = committedUrl.trim()
        if (!isSafeHttpOrHttpsScheme(cleanUrl)) return false
        val u = runCatching { URL(cleanUrl) }.getOrNull() ?: return false
        val host = u.host.trim().trim('[', ']').lowercase()
        val expectedHost = credentialHost.trim().trim('[', ']').lowercase()
        if (host.isEmpty() || expectedHost.isEmpty() || !host.equals(expectedHost, ignoreCase = true)) {
            return false
        }
        val scheme = u.protocol.lowercase()
        return scheme == "https" || PacketCodec.isLanNonLoopbackIp(host)
    }

    fun sha256FingerprintHex(encodedBytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(encodedBytes)
            .joinToString(":") { "%02X".format(it) }

    @SuppressLint("SetJavaScriptEnabled")
    fun configureHardenedWebSettings(webView: WebView, isDarkTheme: Boolean, desktopUserAgent: String? = null) {
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            builtInZoomControls = true
            displayZoomControls = false
            useWideViewPort = true
            loadWithOverviewMode = true
            setSupportMultipleWindows(false)
            if (desktopUserAgent != null) userAgentString = desktopUserAgent
            if (WebViewFeature.isFeatureSupported(WebViewFeature.SAFE_BROWSING_ENABLE)) {
                WebSettingsCompat.setSafeBrowsingEnabled(this, true)
            }
            if (WebViewFeature.isFeatureSupported(WebViewFeature.ALGORITHMIC_DARKENING)) {
                WebSettingsCompat.setAlgorithmicDarkeningAllowed(this, isDarkTheme)
            }
        }
        runCatching {
            CookieManager.getInstance().apply {
                setAcceptCookie(true)
                setAcceptThirdPartyCookies(webView, false)
            }
        }
    }

    fun clearWebViewStorageAndCookies(webView: WebView?) {
        runCatching { webView?.clearCache(true) }
        runCatching { WebStorage.getInstance().deleteAllData() }
        runCatching {
            CookieManager.getInstance().apply {
                removeAllCookies(null)
                flush()
            }
        }
    }

    fun isWebViewAvailable(context: Context): Boolean =
        runCatching { WebViewCompat.getCurrentWebViewPackage(context) != null }.getOrDefault(false)

    fun formatFallbackCertFingerprint(
        issuedTo: String,
        issuedBy: String,
        validNotBefore: String,
        validNotAfter: String
    ): String = sha256FingerprintHex("$issuedTo|$issuedBy|$validNotBefore|$validNotAfter".toByteArray(Charsets.UTF_8))

    fun extractSslCertFingerprint(error: SslError?): Pair<String, String> {
        val cert = error?.certificate ?: return "" to "Không đọc được thông tin chứng chỉ"
        val issuedTo = cert.issuedTo?.dName.orEmpty().ifBlank { cert.issuedTo?.cName.orEmpty() }
        val issuedBy = cert.issuedBy?.dName.orEmpty().ifBlank { cert.issuedBy?.cName.orEmpty() }
        val validFrom = cert.validNotBeforeDate?.toString().orEmpty()
        val validUntil = cert.validNotAfterDate?.toString().orEmpty()
        val x509Encoded = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { cert.x509Certificate?.encoded }.getOrNull()
        } else {
            @Suppress("DEPRECATION")
            runCatching { SslCertificate.saveState(cert)?.getByteArray("x509-certificate") }.getOrNull()
        }
        val sha256 = if (x509Encoded != null && x509Encoded.isNotEmpty()) {
            sha256FingerprintHex(x509Encoded)
        } else {
            formatFallbackCertFingerprint(issuedTo, issuedBy, validFrom, validUntil)
        }
        val detail = buildString {
            if (issuedTo.isNotBlank()) append("Cấp cho: $issuedTo")
            if (issuedBy.isNotBlank()) {
                if (isNotEmpty()) append("\n")
                append("Cấp bởi: $issuedBy")
            }
        }.ifBlank { "Chứng chỉ tự ký LAN" }
        return sha256 to detail
    }

    fun evaluateSslError(
        errorUrl: String?,
        committedUrl: String,
        isUntrustedError: Boolean,
        allowSelfSignedLan: Boolean,
        approvedFingerprints: Map<String, String>,
        certFingerprint: String
    ): SslDecision {
        // Strict CA-only enforcement when TLS Trust Shield is OFF
        if (!allowSelfSignedLan) return SslDecision.CANCEL
        val targetUrl = errorUrl?.takeIf { it.isNotBlank() } ?: committedUrl
        val host = extractHost(targetUrl)
        if (!PacketCodec.isLanNonLoopbackIp(host)) return SslDecision.CANCEL
        if (!isUntrustedError) return SslDecision.CANCEL
        val cleanFp = certFingerprint.trim()
        if (cleanFp.isEmpty()) return SslDecision.CANCEL
        val hostPortKey = extractHostPortKey(targetUrl)
        val hasPortScopedEntries = approvedFingerprints.keys.any { it.startsWith("$host:") }
        val existing = when {
            hostPortKey.isNotEmpty() && approvedFingerprints.containsKey(hostPortKey) -> approvedFingerprints[hostPortKey]
            hasPortScopedEntries -> null
            else -> approvedFingerprints[host]
        }
        if (existing != null && existing.equals(cleanFp, ignoreCase = true)) {
            return SslDecision.PROCEED
        }
        // Always prompt TOFU on unseen LAN self-signed cert or rotated cert fingerprint
        return SslDecision.PROMPT_TOFU
    }

    internal fun handleSharedSslError(
        committedUrl: String,
        error: SslError?,
        handler: SslErrorHandler?,
        allowSelfSignedLan: Boolean,
        approvedFingerprints: Map<String, String>,
        currentPending: PendingSslTofuRequest?,
        onUpdatePending: (PendingSslTofuRequest?) -> Unit,
        onToast: (String) -> Unit
    ) {
        val targetUrl = error?.url?.takeIf { it.isNotBlank() } ?: committedUrl
        val host = extractHost(targetUrl)
        val targetKey = extractHostPortKey(targetUrl).ifBlank { "$host:443" }
        val hasPortScopedEntries = approvedFingerprints.keys.any { it.startsWith("$host:") }
        val hasExistingEntry = approvedFingerprints.containsKey(targetKey) ||
            (!hasPortScopedEntries && approvedFingerprints.containsKey(host))
        val isUntrusted = error?.primaryError == SslError.SSL_UNTRUSTED
        val (sha256, certDetail) = extractSslCertFingerprint(error)
        when (
            evaluateSslError(
                errorUrl = error?.url,
                committedUrl = committedUrl,
                isUntrustedError = isUntrusted,
                allowSelfSignedLan = allowSelfSignedLan,
                approvedFingerprints = approvedFingerprints,
                certFingerprint = sha256
            )
        ) {
            SslDecision.PROCEED -> handler?.proceed()
            SslDecision.PROMPT_TOFU -> {
                if (currentPending != null &&
                    currentPending.targetKey.equals(targetKey, ignoreCase = true) &&
                    currentPending.sha256Fingerprint.equals(sha256, ignoreCase = true)
                ) {
                    if (handler != null) {
                        onUpdatePending(currentPending.copy(handlers = currentPending.handlers + handler))
                    }
                } else if (currentPending != null) {
                    handler?.cancel()
                } else {
                    onUpdatePending(
                        PendingSslTofuRequest(
                            host = host,
                            targetKey = targetKey,
                            url = error?.url ?: committedUrl,
                            sha256Fingerprint = sha256,
                            certDetail = certDetail,
                            fingerprintChanged = hasExistingEntry,
                            handlers = listOfNotNull(handler)
                        )
                    )
                }
            }
            SslDecision.CANCEL -> {
                handler?.cancel()
                val isLan = PacketCodec.isLanNonLoopbackIp(host)
                val msg = when {
                    !allowSelfSignedLan -> "TLS Trust Shield đang TẮT (chỉ tin cậy CA chuẩn) — đã chặn chứng chỉ tự ký trên $host"
                    !isLan -> "Chặn chứng chỉ SSL không hợp lệ ngoài LAN ($host)"
                    sha256.isBlank() -> "Chặn chứng chỉ SSL trên LAN ($host — không đọc được dấu vân tay SHA-256)"
                    else -> "Chặn chứng chỉ SSL lỗi nghiêm trọng trên LAN ($host — hết hạn/sai tên miền/không hợp lệ)"
                }
                onToast(msg)
            }
        }
    }
}

/**
 * Activity-scoped retained WebView session holder so switching tabs does NOT lose modem login sessions,
 * while profile switches, explicit "Đóng phiên", and Activity disposal cleanly destroy WebView & handlers.
 */
@Stable
class WebViewSessionHolder {
    var activeProfileId by mutableStateOf("")
        private set
    val boundProfileId: String
        get() = activeProfileId
    var webView: WebView? by mutableStateOf(null)
        private set
    var urlInput by mutableStateOf("")
    var committedLoadedUrl by mutableStateOf("")
    var lastConsumedInitialUrl by mutableStateOf("")
    var lastConsumedOpenSeq by mutableLongStateOf(-1L)
    var loadProgress by mutableIntStateOf(100)
    var pageTitle by mutableStateOf("")
    var canGoBack by mutableStateOf(false)
    var canGoForward by mutableStateOf(false)
    internal var pendingSslTofu by mutableStateOf<PendingSslTofuRequest?>(null)
    internal var pendingCleartextHttpAuth by mutableStateOf<PendingCleartextAuthRequest?>(null)
    var webViewUnavailableMessage by mutableStateOf<String?>(null)
        private set
    val approvedSslFingerprints = mutableStateMapOf<String, String>()
    val httpAuthAttemptedHosts = mutableStateMapOf<String, Int>()

    // Mutable providers updated on each composition via SideEffect to avoid stale closures across tab switches
    var allowSelfSignedProvider: () -> Boolean = { false }
    var desktopModeProvider: () -> Boolean = { false }
    var routersProvider: () -> List<RouterProfile> = { emptyList() }
    var bioLockProvider: () -> Boolean = { true }
    var onToast: (String) -> Unit = {}
    var onBiometricGate: (reason: String, onAuthenticated: () -> Unit, onDenied: () -> Unit) -> Unit = { _, _, _ -> }

    fun retryWebViewInit() {
        webViewUnavailableMessage = null
    }

    fun clearUiCallbacks() {
        allowSelfSignedProvider = { false }
        desktopModeProvider = { false }
        routersProvider = { emptyList() }
        bioLockProvider = { true }
        onToast = {}
        onBiometricGate = { _, _, denied -> denied() }
    }

    fun syncPersistedPins(pins: List<LanTlsCertPin>, tlsShieldEnabled: Boolean) {
        approvedSslFingerprints.clear()
        if (!tlsShieldEnabled) return
        pins.forEach { pin ->
            val key = WebViewSecurityPolicy.normalizePinTargetKey(pin.targetKey)
            if (key.isNotBlank() && pin.sha256Fingerprint.isNotBlank()) {
                approvedSslFingerprints[key] = pin.sha256Fingerprint
            }
        }
    }

    fun seedPersistedPins(pins: List<LanTlsCertPin>) {
        syncPersistedPins(pins, tlsShieldEnabled = true)
    }

    fun markInitialUrlConsumed(url: String, openSeq: Long) {
        lastConsumedInitialUrl = url
        lastConsumedOpenSeq = openSeq
    }

    internal fun prepareSessionForProfileAttach(
        targetProfileId: String,
        onDestroyPrevious: () -> Unit = { destroySession() }
    ): Boolean {
        val cleanTarget = targetProfileId.trim()
        val switched = activeProfileId.isNotEmpty() && activeProfileId != cleanTarget
        if (switched) {
            onDestroyPrevious()
        }
        activeProfileId = cleanTarget
        return switched
    }

    fun onProfileChanged(newProfileId: String) {
        if (prepareSessionForProfileAttach(newProfileId)) {
            WebViewSecurityPolicy.clearWebViewStorageAndCookies(null)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    fun obtainOrAttachWebView(
        context: Context,
        profileId: String,
        initialUrlToLoad: String,
        openSeq: Long = 0L,
        isDarkTheme: Boolean = false
    ): WebView? {
        prepareSessionForProfileAttach(profileId)
        val existing = webView
        if (existing != null) {
            (existing.parent as? ViewGroup)?.removeView(existing)
            existing.onResume()
            webViewUnavailableMessage = null
            return existing
        }
        if (!WebViewSecurityPolicy.isWebViewAvailable(context)) {
            webViewUnavailableMessage = "Android System WebView đang cập nhật hoặc không khả dụng trên thiết bị này."
            return null
        }
        val created = try {
            WebView(context).apply {
                WebViewSecurityPolicy.configureHardenedWebSettings(
                    webView = this,
                    isDarkTheme = isDarkTheme,
                    desktopUserAgent = if (desktopModeProvider()) WebViewAiBridge.DESKTOP_USER_AGENT else null
                )
                webChromeClient = object : WebChromeClient() {
                    override fun onProgressChanged(view: WebView?, newProgress: Int) {
                        loadProgress = newProgress
                    }
                    override fun onReceivedTitle(view: WebView?, title: String?) {
                        pageTitle = title.orEmpty()
                    }
                }
                webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        view: WebView?,
                        request: WebResourceRequest?
                    ): Boolean {
                        val target = request?.url?.toString().orEmpty()
                        val committed = view?.url?.takeIf { it.isNotBlank() } ?: committedLoadedUrl
                        val allowed = WebViewSecurityPolicy.shouldAllowNavigationUrl(
                            targetUrl = target,
                            committedUrl = committed,
                            enforceAllowlist = true
                        )
                        if (!allowed) {
                            onToast("Đã chặn điều hướng không an toàn hoặc ngoài mạng LAN: ${target.take(64)}")
                            return true
                        }
                        return false
                    }
                    override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                        if (!url.isNullOrBlank()) {
                            committedLoadedUrl = url
                            urlInput = url
                        }
                        canGoBack = view?.canGoBack() == true
                        canGoForward = view?.canGoForward() == true
                    }
                    override fun onPageFinished(view: WebView?, url: String?) {
                        if (!url.isNullOrBlank()) {
                            committedLoadedUrl = url
                            urlInput = url
                        }
                        canGoBack = view?.canGoBack() == true
                        canGoForward = view?.canGoForward() == true
                        loadProgress = 100
                    }
                    @SuppressLint("WebViewClientOnReceivedSslError")
                    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
                        val committed = view?.url?.takeIf { it.isNotBlank() } ?: committedLoadedUrl
                        WebViewSecurityPolicy.handleSharedSslError(
                            committedUrl = committed,
                            error = error,
                            handler = handler,
                            allowSelfSignedLan = allowSelfSignedProvider(),
                            approvedFingerprints = approvedSslFingerprints,
                            currentPending = pendingSslTofu,
                            onUpdatePending = { pendingSslTofu = it },
                            onToast = onToast
                        )
                    }
                    override fun onReceivedHttpAuthRequest(
                        view: WebView?,
                        handler: HttpAuthHandler?,
                        host: String?,
                        realm: String?
                    ) {
                        val h = host.orEmpty().trim()
                        val authKey = "${h.lowercase()}|${realm.orEmpty()}"
                        val tries = httpAuthAttemptedHosts[authKey] ?: 0
                        val matched = if (h.isNotBlank()) {
                            routersProvider().firstOrNull { r ->
                                NetworkContextManager.extractHost(r.urlOrHost).equals(h, ignoreCase = true)
                            }
                        } else null
                        if (matched != null && matched.password.isNotBlank() && tries == 0) {
                            httpAuthAttemptedHosts[authKey] = 1
                            val liveUrl = view?.url?.takeIf { it.isNotBlank() }
                                ?: committedLoadedUrl.ifBlank { urlInput }
                            val isCleartext = liveUrl.trim().startsWith("http://", ignoreCase = true) ||
                                (!liveUrl.trim().startsWith("https://", ignoreCase = true) &&
                                    matched.urlOrHost.trim().startsWith("http://", ignoreCase = true))
                            if (isCleartext) {
                                pendingCleartextHttpAuth?.handler?.cancel()
                                pendingCleartextHttpAuth = PendingCleartextAuthRequest(
                                    host = h,
                                    username = matched.username,
                                    password = matched.password,
                                    handler = handler,
                                    authKey = authKey
                                )
                            } else if (bioLockProvider()) {
                                onBiometricGate(
                                    "Xác thực đăng nhập HTTP Basic vào $h",
                                    { handler?.proceed(matched.username, matched.password) },
                                    {
                                        httpAuthAttemptedHosts.remove(authKey)
                                        handler?.cancel()
                                    }
                                )
                            } else {
                                handler?.proceed(matched.username, matched.password)
                            }
                        } else {
                            httpAuthAttemptedHosts.remove(authKey)
                            handler?.cancel()
                            if (tries > 0) {
                                onToast("Sai tài khoản HTTP Basic trên $h — kiểm tra mật khẩu đã lưu")
                            }
                        }
                    }
                    override fun onRenderProcessGone(view: WebView?, detail: RenderProcessGoneDetail?): Boolean {
                        val crashed = detail?.didCrash() == true
                        runCatching {
                            (view?.parent as? ViewGroup)?.removeView(view)
                            view?.destroy()
                        }
                        if (webView === view) webView = null
                        val msg = if (crashed) {
                            "Tiến trình WebView vừa gặp sự cố — bấm Thử lại để khôi phục an toàn."
                        } else {
                            "Hệ thống vừa thu hồi bộ nhớ WebView — bấm Thử lại để tải lại trang."
                        }
                        webViewUnavailableMessage = msg
                        onToast(msg)
                        return true
                    }
                }
                if (initialUrlToLoad.isNotBlank() && WebViewSecurityPolicy.isSafeHttpOrHttpsScheme(initialUrlToLoad)) {
                    markInitialUrlConsumed(initialUrlToLoad, openSeq)
                    loadUrl(initialUrlToLoad)
                }
            }
        } catch (t: Throwable) {
            webViewUnavailableMessage = "Không thể khởi tạo WebView (${t.message ?: "lỗi hệ thống"})."
            return null
        }
        webViewUnavailableMessage = null
        webView = created
        return created
    }

    fun detachFromComposition(wv: WebView) {
        wv.onPause()
        (wv.parent as? ViewGroup)?.removeView(wv)
    }

    fun clearPendingSsl() {
        pendingSslTofu?.handlers?.forEach { it.cancel() }
        pendingSslTofu = null
    }

    fun clearPendingCleartextAuth() {
        pendingCleartextHttpAuth?.let { req ->
            runCatching { req.handler?.cancel() }
            httpAuthAttemptedHosts.remove(req.authKey)
        }
        pendingCleartextHttpAuth = null
    }

    fun destroySession() {
        clearPendingSsl()
        clearPendingCleartextAuth()
        val wv = webView
        webView = null
        WebViewSecurityPolicy.clearWebViewStorageAndCookies(wv)
        if (wv != null) {
            runCatching {
                wv.stopLoading()
                wv.onPause()
                wv.webViewClient = WebViewClient()
                wv.webChromeClient = null
                (wv.parent as? ViewGroup)?.removeView(wv)
                wv.removeAllViews()
                wv.destroy()
            }
        }
        webViewUnavailableMessage = null
        urlInput = ""
        committedLoadedUrl = ""
        lastConsumedInitialUrl = ""
        lastConsumedOpenSeq = -1L
        loadProgress = 100
        pageTitle = ""
        canGoBack = false
        canGoForward = false
        approvedSslFingerprints.clear()
        httpAuthAttemptedHosts.clear()
    }
}

internal data class PendingCleartextAuthRequest(
    val host: String,
    val username: String,
    val password: String,
    val handler: HttpAuthHandler?,
    val authKey: String
)

internal data class PendingSslTofuRequest(
    val host: String,
    val url: String,
    val sha256Fingerprint: String,
    val certDetail: String,
    val fingerprintChanged: Boolean,
    val handlers: List<SslErrorHandler>,
    val targetKey: String = WebViewSecurityPolicy.extractHostPortKey(url).ifBlank { "$host:443" }
)

@Composable
internal fun WebViewSslTofuDialog(
    req: PendingSslTofuRequest,
    onTrust: () -> Unit,
    onCancel: () -> Unit
) {
    val p = LocalHyperPalette.current
    AlertDialog(
        onDismissRequest = onCancel,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(
                    Icons.Rounded.VerifiedUser,
                    contentDescription = null,
                    tint = if (req.fingerprintChanged) HyperColors.HyperCrimson else HyperColors.HyperAmber
                )
                Text(
                    if (req.fingerprintChanged) "Chứng chỉ LAN đã thay đổi!" else "Xác nhận Chứng chỉ tự ký LAN (TOFU)",
                    fontSize = 15.5.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = if (req.fingerprintChanged) {
                        "⚠ CẢNH BÁO: Dấu vân tay SHA-256 của thiết bị LAN '${req.host}' đã THAY ĐỔI so với lần tin cậy trước đó trong phiên này. Chỉ tiếp tục nếu bạn vừa đổi/tạo lại chứng chỉ trên Router."
                    } else {
                        "Thiết bị LAN '${req.host}' đang dùng chứng chỉ HTTPS tự ký (SSL_UNTRUSTED). Hãy đối chiếu mã SHA-256 bên dưới trước khi tin cậy tạm trong phiên này:"
                    },
                    color = if (req.fingerprintChanged) HyperColors.HyperCrimson else p.textPrimary,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = Color(0xFF0C111B),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(9.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = "SHA-256:",
                            color = Color(0xFF94A3B8),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 10.sp
                        )
                        Text(
                            text = req.sha256Fingerprint.ifBlank { "Không trích xuất được SHA-256" },
                            color = Color(0xFF7DD3FC),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp,
                            lineHeight = 14.sp
                        )
                        if (req.certDetail.isNotBlank()) {
                            Text(
                                text = req.certDetail,
                                color = Color(0xFFCBD5E1),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                lineHeight = 14.sp
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            HyperPrimaryButton(
                text = "Tin cậy phiên này",
                icon = Icons.Rounded.VerifiedUser,
                accentColor = if (req.fingerprintChanged) HyperColors.HyperCrimson else HyperColors.HyperAmber,
                compact = true,
                maxLines = 2,
                onClick = onTrust
            )
        },
        dismissButton = {
            TextButton(onClick = onCancel) { Text("Chặn / Hủy") }
        }
    )
}

/**
 * Dedicated Built-in Enterprise Browser for Router / Modem / Switch / Camera / NAS Administration
 * paired with a Live AI Co-Pilot Bridge (reads password-redacted DOM & drives configuration directly).
 */
@OptIn(ExperimentalLayoutApi::class)
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun AdminBrowserScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit, onDenied: () -> Unit) -> Unit,
    hasBottomBar: Boolean = true,
    sessionHolder: WebViewSessionHolder? = null
) {
    val p = LocalHyperPalette.current
    val fallbackHolder = remember { WebViewSessionHolder() }
    val holder = sessionHolder ?: fallbackHolder

    val initialUrl by vm.browserUrl.collectAsStateWithLifecycle()
    val openSeq by vm.browserOpenSeq.collectAsStateWithLifecycle()
    val pinsVersion by vm.pinsVersion.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val routers by vm.repo.routers.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val customBookmarks by vm.repo.customBookmarks.collectAsStateWithLifecycle()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsStateWithLifecycle()
    val bioLock by vm.repo.biometricLockEnabled.collectAsStateWithLifecycle()

    val activeRouterPins by vm.activeProfileRouterPins.collectAsStateWithLifecycle()

    val profileRouters = remember(routers, activeProfileId) {
        filterProfileRoutersForBrowser(routers, activeProfileId)
    }

    val aiBusy by vm.browserAiBusy.collectAsStateWithLifecycle()
    val aiReply by vm.browserAiReply.collectAsStateWithLifecycle()
    val webActions by vm.browserWebActions.collectAsStateWithLifecycle()
    val routerActions by vm.browserRouterActions.collectAsStateWithLifecycle()
    val routerActionBusy by vm.routerActionBusy.collectAsStateWithLifecycle()

    var desktopMode by remember(advSettings.browserDesktopMode) { mutableStateOf(advSettings.browserDesktopMode) }
    var allowSelfSignedLan by remember(advSettings.browserAllowSelfSignedLan) { mutableStateOf(advSettings.browserAllowSelfSignedLan) }
    var showAiPanel by remember(activeProfileId) { mutableStateOf(false) }
    var aiGoal by remember(activeProfileId) { mutableStateOf("") }
    var runningWebBatch by remember(activeProfileId) { mutableStateOf(false) }
    var pendingHighRiskWebDialog by remember(activeProfileId) { mutableStateOf<Pair<WebDomAction, List<WebDomAction>>?>(null) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }
    val uiScope = rememberCoroutineScope()
    val imeVisible = WindowInsets.isImeVisible

    LaunchedEffect(activeProfileId, activeRouterPins, allowSelfSignedLan) {
        holder.onProfileChanged(activeProfileId)
        val (_, tlsPins) = activeRouterPins
        holder.syncPersistedPins(tlsPins, allowSelfSignedLan)
    }

    LaunchedEffect(activeProfileId, localNet.gatewayIp) {
        val gw = localNet.gatewayIp.trim()
        val effectiveTarget = holder.urlInput.ifBlank { initialUrl }
        if (gw.isNotBlank() &&
            openSeq == 0L &&
            !localNet.transportType.equals("CELLULAR", ignoreCase = true) &&
            holder.webView == null &&
            (effectiveTarget.isBlank() || effectiveTarget == "http://$gw" || effectiveTarget == "http://192.168.1.1" || effectiveTarget == "https://192.168.1.1")
        ) {
            val probed = vm.probeGatewayDefaultUrl(gw)
            if (probed.isNotBlank() && WebViewSecurityPolicy.isSafeHttpOrHttpsScheme(probed) && openSeq == 0L && holder.webView == null) {
                holder.urlInput = probed
                vm.syncBrowserBarUrl(probed)
            }
        }
    }

    SideEffect {
        holder.allowSelfSignedProvider = { allowSelfSignedLan }
        holder.desktopModeProvider = { desktopMode }
        holder.routersProvider = { profileRouters }
        holder.bioLockProvider = { bioLock }
        holder.onToast = { vm.postToast(it) }
        holder.onBiometricGate = onRequestBiometricGate
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner, holder) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> {
                    holder.webView?.onPause()
                    holder.webView?.pauseTimers()
                }
                Lifecycle.Event.ON_RESUME -> {
                    holder.webView?.onResume()
                    holder.webView?.resumeTimers()
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    DisposableEffect(holder) {
        onDispose {
            holder.clearPendingSsl()
            holder.clearPendingCleartextAuth()
            holder.clearUiCallbacks()
            if (sessionHolder == null) {
                holder.destroySession()
            }
        }
    }

    BackHandler(enabled = holder.canGoBack) {
        holder.webView?.goBack()
    }

    LaunchedEffect(initialUrl, openSeq, activeProfileId) {
        val wv = holder.webView
        val currentUrl = wv?.url?.takeIf { it.isNotBlank() } ?: holder.committedLoadedUrl
        val decision = WebViewSecurityPolicy.decideRetainedInitialUrlAction(
            initialUrl = initialUrl,
            hasWebView = wv != null,
            currentWebUrl = currentUrl,
            lastConsumedInitialUrl = holder.lastConsumedInitialUrl,
            openSeq = openSeq,
            lastConsumedOpenSeq = holder.lastConsumedOpenSeq
        )
        if (decision == WebViewSecurityPolicy.RetainedLoadDecision.LOAD_URL) {
            if (!WebViewSecurityPolicy.isSafeHttpOrHttpsScheme(initialUrl)) {
                vm.postToast("Đã chặn URL không hợp lệ (chỉ hỗ trợ http/https)")
                return@LaunchedEffect
            }
            holder.urlInput = initialUrl
            holder.markInitialUrlConsumed(initialUrl, openSeq)
            if (wv != null) {
                wv.loadUrl(initialUrl)
            }
        } else if (wv != null && currentUrl.isNotBlank()) {
            holder.urlInput = currentUrl
        }
    }

    fun currentCommittedUrl(): String =
        holder.webView?.url?.takeIf { it.isNotBlank() } ?: holder.committedLoadedUrl

    fun navigateTo(raw: String) {
        val full = WebViewSecurityPolicy.normalizeHttpOrHttpsInput(raw)
        if (full == null) {
            if (raw.isNotBlank()) vm.postToast("Chỉ cho phép mở địa chỉ http:// hoặc https://")
            return
        }
        holder.urlInput = full
        holder.markInitialUrlConsumed(full, openSeq)
        vm.syncBrowserBarUrl(full)
        holder.webView?.loadUrl(full)
    }

    fun executeWebActionInBrowser(action: WebDomAction) {
        val wv = holder.webView ?: return
        val committed = wv.url.orEmpty().trim()
        if (committed.isBlank() || !WebViewAiBridge.isAllowlistedWebAction(action, committed)) {
            vm.postToast("Thao tác DOM bị chặn bởi bộ lọc an toàn")
            return
        }
        val js = WebViewAiBridge.buildActionExecutionJs(action, currentPageUrl = committed)
        wv.evaluateJavascript(js) { res ->
            val clean = res?.trim('"')?.replace("\\\"", "\"").orEmpty()
            vm.postToast("${action.description}: $clean")
        }
    }

    fun executeWebActionsSequentially(actions: List<WebDomAction>) {
        if (actions.isEmpty() || runningWebBatch) return
        uiScope.launch {
            runningWebBatch = true
            try {
                for (idx in actions.indices) {
                    val op = actions[idx]
                    val committed = holder.webView?.url.orEmpty().trim()
                    if (committed.isBlank() || !WebViewAiBridge.isAllowlistedWebAction(op, committed)) {
                        vm.postToast("Thao tác DOM bị chặn bởi bộ lọc an toàn")
                        continue
                    }
                    if (WebViewAiBridge.isHighRiskWebAction(op)) {
                        pendingHighRiskWebDialog = op to actions.drop(idx + 1)
                        return@launch
                    }
                    executeWebActionInBrowser(op)
                    if (idx < actions.lastIndex) delay(180L)
                }
            } finally {
                runningWebBatch = false
            }
        }
    }

    fun requestOrRunWebAction(action: WebDomAction) {
        val committed = holder.webView?.url.orEmpty().trim()
        if (committed.isBlank() || !WebViewAiBridge.isAllowlistedWebAction(action, committed)) {
            vm.postToast("Thao tác DOM bị chặn bởi bộ lọc an toàn")
            return
        }
        if (WebViewAiBridge.isHighRiskWebAction(action)) {
            pendingHighRiskWebDialog = action to emptyList()
        } else {
            executeWebActionInBrowser(action)
        }
    }

    fun triggerAiReadCurrentPage(goal: String) {
        val wv = holder.webView
        if (wv == null) {
            vm.postToast("Trình duyệt đang khởi tạo, thử lại sau 1 giây!")
            return
        }
        val committed = currentCommittedUrl()
        wv.evaluateJavascript(WebViewAiBridge.DOM_SNAPSHOT_JS) { raw ->
            val snap = WebViewAiBridge.parseDomSnapshotJson(raw.orEmpty())
            val effectiveSnap = if (snap.url.isBlank()) snap.copy(url = committed, title = holder.pageTitle) else snap
            vm.runBrowserAiAssist(effectiveSnap, goal)
        }
    }

    fun autofillMatchingCredentials() {
        val wv = holder.webView ?: return
        val committed = wv.url.orEmpty().trim()
        if (committed.isBlank()) {
            vm.postToast("Trang chưa tải xong — từ chối tự điền mật khẩu")
            return
        }
        val host = WebViewSecurityPolicy.extractHost(committed)
        if (!WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl(committed, host)) {
            vm.postToast("Chỉ cho phép tự điền mật khẩu trên HTTPS hoặc IP LAN nội bộ đã tải thực tế")
            return
        }
        val matchedRouter = profileRouters.firstOrNull { r ->
            NetworkContextManager.extractHost(r.urlOrHost).equals(host, ignoreCase = true)
        }
        val devCreds = vm.repo.getDeviceCredentials(host)
        val user = matchedRouter?.username?.takeIf { it.isNotBlank() }
            ?: devCreds.mikrotikUser.takeIf { it.isNotBlank() }
            ?: devCreds.sshUser.takeIf { it.isNotBlank() }
            ?: "admin"
        val pass = matchedRouter?.password?.takeIf { it.isNotBlank() }
            ?: devCreds.mikrotikPassword.takeIf { it.isNotBlank() }
            ?: devCreds.sshPassword.takeIf { it.isNotBlank() }
            ?: devCreds.onvifPassword
        if (pass.isBlank()) {
            vm.postToast("Chưa lưu mật khẩu khớp chính xác máy chủ '$host' trong Profile hiện tại")
            return
        }
        val doFill = {
            val liveCommitted = wv.url.orEmpty().trim()
            if (!WebViewSecurityPolicy.canAutofillCredentialsForCommittedUrl(liveCommitted, host)) {
                vm.postToast("Trang đích đã thay đổi — hủy tự điền mật khẩu để bảo vệ tài khoản")
            } else {
                wv.evaluateJavascript(WebViewAiBridge.buildCredentialAutofillJs(user, pass)) { res ->
                    vm.postToast(res?.trim('"') ?: "Đã điền tài khoản")
                }
            }
        }
        if (bioLock) {
            onRequestBiometricGate("Xác thực để tự điền mật khẩu Keystore vào $host", doFill, {})
        } else {
            doFill()
        }
    }

    val quickTargets = remember(localNet, profileRouters, devices, customBookmarks) {
        val list = mutableListOf<Triple<String, String, Boolean>>() // label, targetUrl, isGatewayProbe
        if (localNet.gatewayIp.isNotBlank() && !localNet.transportType.equals("CELLULAR", ignoreCase = true)) {
            list += Triple("Router chính (${localNet.gatewayIp})", localNet.gatewayIp, true)
        }
        profileRouters.forEach { r ->
            val u = WebViewSecurityPolicy.resolveWebAdminUrl(r.urlOrHost, r.port, r.connectorType.name.contains("HTTPS"))
            if (u != null) list += Triple(r.name, u, false)
        }
        devices.filter { it.isOnline && it.webAdminPort != null && it.ip != localNet.gatewayIp }.take(10).forEach { d ->
            val port = d.webAdminPort ?: 80
            val u = WebViewSecurityPolicy.resolveWebAdminUrl(d.ip, port)
            if (u != null) list += Triple("${d.displayName.take(18)} ($port)", u, false)
        }
        customBookmarks.forEach { url ->
            list += Triple(url.removePrefix("https://").removePrefix("http://").take(20), url, false)
        }
        list.distinctBy { it.second }
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .then(if (imeVisible) Modifier else Modifier.navigationBarsPadding())
            .padding(bottom = if (hasBottomBar && !imeVisible) 96.dp else 8.dp)
    ) {
        val aiPanelMaxHeight = (maxHeight * 0.40f).coerceIn(160.dp, 270.dp)
        Column(modifier = Modifier.fillMaxSize()) {
        // 1. Address Bar + Go + Bookmark
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = holder.urlInput,
                onValueChange = { holder.urlInput = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                placeholder = { Text("https://192.168.1.1 hoặc URL quản trị...", fontSize = 12.sp) },
                textStyle = HyperType.codeMono.copy(color = p.textPrimary),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                keyboardActions = KeyboardActions(onGo = { navigateTo(holder.urlInput) }),
                shape = RoundedCornerShape(14.dp),
                trailingIcon = {
                    val isBookmarked = customBookmarks.any { it.equals(holder.urlInput.trim(), ignoreCase = true) }
                    IconButton(
                        onClick = {
                            val trimmed = holder.urlInput.trim()
                            if (trimmed.isBlank()) return@IconButton
                            if (isBookmarked) {
                                vm.repo.removeCustomBookmark(trimmed)
                                vm.postToast("Đã gỡ dấu trang")
                            } else {
                                vm.repo.addCustomBookmark(trimmed)
                                vm.postToast("Đã lưu dấu trang nhanh")
                            }
                        },
                        modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                    ) {
                        Icon(
                            if (isBookmarked) Icons.Rounded.Star else Icons.Rounded.StarBorder,
                            contentDescription = "Lưu trang",
                            tint = if (isBookmarked) HyperColors.HyperAmber else p.textMuted,
                            modifier = Modifier.size(19.dp)
                        )
                    }
                }
            )
            HyperPrimaryButton(
                text = "Đi",
                compact = true,
                modifier = Modifier.heightIn(min = 48.dp),
                onClick = { navigateTo(holder.urlInput) }
            )
        }

        // 2. Toolbar Controls: History, In-Header AI Trigger, Autofill, PC Mode, Honest TLS Trust Shield, Close Session
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            IconButton(
                onClick = { holder.webView?.goBack() },
                enabled = holder.canGoBack,
                modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
            ) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Quay lại", tint = if (holder.canGoBack) p.textPrimary else p.textMuted, modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = { holder.webView?.goForward() },
                enabled = holder.canGoForward,
                modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
            ) {
                Icon(Icons.AutoMirrored.Rounded.ArrowForward, "Tiến tới", tint = if (holder.canGoForward) p.textPrimary else p.textMuted, modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = { holder.webView?.reload() },
                modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
            ) {
                Icon(Icons.Rounded.Refresh, "Tải lại", tint = p.textPrimary, modifier = Modifier.size(18.dp))
            }

            // Moved AI trigger into top toolbar so it never obstructs router Save/Apply buttons!
            HyperPrimaryButton(
                text = if (showAiPanel) "Ẩn AI" else "AI Đọc & Sửa",
                icon = Icons.Rounded.AutoAwesome,
                accentColor = HyperColors.HyperIndigo,
                compact = true,
                onClick = {
                    val nextOpen = !showAiPanel
                    showAiPanel = nextOpen
                    if (nextOpen && !aiBusy && aiReply.isBlank()) {
                        triggerAiReadCurrentPage(aiGoal)
                    }
                }
            )

            AssistChip(
                onClick = { autofillMatchingCredentials() },
                leadingIcon = { Icon(Icons.Rounded.Key, null, Modifier.size(15.dp)) },
                label = { Text("Điền MK", fontSize = 11.sp) },
                modifier = Modifier.heightIn(min = 48.dp)
            )

            FilterChip(
                selected = desktopMode,
                onClick = {
                    desktopMode = !desktopMode
                    vm.updateAiAdvancedSettings(advSettings.copy(browserDesktopMode = desktopMode))
                    holder.webView?.let { wv ->
                        wv.settings.userAgentString = if (desktopMode) WebViewAiBridge.DESKTOP_USER_AGENT else null
                        wv.reload()
                    }
                },
                label = { Text(if (desktopMode) "PC Mode" else "Mobile", fontSize = 11.sp) },
                modifier = Modifier.heightIn(min = 48.dp)
            )

            FilterChip(
                selected = allowSelfSignedLan,
                onClick = {
                    allowSelfSignedLan = !allowSelfSignedLan
                    vm.updateAiAdvancedSettings(advSettings.copy(browserAllowSelfSignedLan = allowSelfSignedLan))
                    if (!allowSelfSignedLan) {
                        holder.approvedSslFingerprints.clear()
                        vm.postToast("TLS Trust Shield TẮT: chỉ chấp nhận chứng chỉ CA chuẩn")
                    } else {
                        val (_, tlsPins) = activeRouterPins
                        holder.syncPersistedPins(tlsPins, tlsShieldEnabled = true)
                        vm.postToast("TLS Trust Shield BẬT: hỗ trợ xác thực TOFU chứng chỉ tự ký LAN")
                        holder.webView?.reload()
                    }
                },
                leadingIcon = {
                    Icon(
                        if (allowSelfSignedLan) Icons.Rounded.VerifiedUser else Icons.Rounded.GppGood,
                        contentDescription = null,
                        modifier = Modifier.size(15.dp)
                    )
                },
                label = {
                    Text(
                        if (allowSelfSignedLan) "TLS Trust Shield: TOFU" else "TLS Trust Shield: CA",
                        fontSize = 11.sp
                    )
                },
                modifier = Modifier.heightIn(min = 48.dp)
            )

            if (holder.webView != null) {
                AssistChip(
                    onClick = {
                        holder.destroySession()
                        showAiPanel = false
                        vm.postToast("Đã đóng phiên WebView an toàn")
                    },
                    leadingIcon = { Icon(Icons.Rounded.Close, null, Modifier.size(15.dp), tint = p.crimsonInk) },
                    label = { Text("Đóng phiên", fontSize = 11.sp, color = p.crimsonInk) },
                    modifier = Modifier.heightIn(min = 48.dp)
                )
            }
        }

        // 3. Quick-Jump Strip for Discovered Routers / Modems / Cameras / Bookmarks
        if (quickTargets.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 12.dp, vertical = 2.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                quickTargets.forEach { (label, targetUrl, isGatewayProbe) ->
                    AssistChip(
                        onClick = {
                            if (isGatewayProbe) {
                                uiScope.launch {
                                    val probed = vm.probeGatewayDefaultUrl(targetUrl)
                                    navigateTo(probed)
                                }
                            } else {
                                navigateTo(targetUrl)
                            }
                        },
                        label = { Text(label, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        modifier = Modifier.heightIn(min = 48.dp)
                    )
                }
            }
        }

        if (holder.loadProgress in 1..99) {
            LinearProgressIndicator(
                progress = { holder.loadProgress / 100f },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp),
                color = HyperColors.HyperBlue
            )
        }

        // 4. Collapsible Live AI Co-Pilot Panel
        if (showAiPanel) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 4.dp)
                    .heightIn(max = aiPanelMaxHeight)
                    .clip(RoundedCornerShape(20.dp))
                    .background(p.surface)
                    .border(1.dp, HyperColors.HyperIndigo.copy(alpha = 0.35f), RoundedCornerShape(20.dp))
                    .verticalScroll(rememberScrollState())
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "AI Co-Pilot • Điều khiển Trang Quản trị",
                        color = HyperColors.HyperIndigo,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.5.sp
                    )
                    HyperBadge("Đề xuất an toàn", HyperColors.HyperAmber)
                }

                OutlinedTextField(
                    value = aiGoal,
                    onValueChange = { aiGoal = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text("VD: Đổi kênh Wi-Fi ít nhiễu, tắt WPS, đặt DNS 1.1.1.1...", fontSize = 12.sp) },
                    shape = RoundedCornerShape(12.dp)
                )

                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HyperPrimaryButton(
                        text = if (aiBusy) "AI đang đọc trang..." else "AI Đọc & Cấu hình trang",
                        icon = Icons.Rounded.AutoAwesome,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        enabled = !aiBusy,
                        modifier = Modifier.weight(1f),
                        onClick = { triggerAiReadCurrentPage(aiGoal) }
                    )
                    if (webActions.isNotEmpty()) {
                        HyperTonalButton(
                            text = if (runningWebBatch) "Đang chạy..." else "Chạy hết (${webActions.size})",
                            icon = Icons.Rounded.PlayArrow,
                            accentColor = HyperColors.HyperEmerald,
                            compact = true,
                            enabled = !runningWebBatch,
                            onClick = { executeWebActionsSequentially(webActions) }
                        )
                    }
                }

                if (aiBusy) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(50)))
                }

                if (aiReply.isNotBlank()) {
                    HyperRichMarkdownView(markdown = aiReply)
                }

                if (webActions.isNotEmpty()) {
                    Text("Thao tác trực tiếp trên trang Web (${webActions.size}):", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    webActions.forEach { act ->
                        val isHighRisk = WebViewAiBridge.isHighRiskWebAction(act)
                        HyperTonalButton(
                            text = "${if (isHighRisk) "⚠ " else ""}${act.type.labelVi}: ${act.description}",
                            icon = if (isHighRisk) Icons.Rounded.WarningAmber else Icons.Rounded.TouchApp,
                            accentColor = if (isHighRisk) HyperColors.HyperAmber else HyperColors.HyperBlue,
                            compact = true,
                            maxLines = 2,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { requestOrRunWebAction(act) }
                        )
                    }
                }

                if (routerActions.isNotEmpty()) {
                    Text("Lệnh API/SSH Router đi kèm:", color = HyperColors.HyperIndigo, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    routerActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.forEach { act ->
                        val identityValid = vm.isValidCurrentExecutionIdentity(act)
                        HyperPrimaryButton(
                            text = if (!identityValid) "Phiên cũ — quét lại để chạy" else "Chạy Router: ${act.description}",
                            icon = Icons.Rounded.Router,
                            accentColor = if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) Color(0xFFFF6B00) else HyperColors.HyperIndigo,
                            compact = true,
                            maxLines = 2,
                            enabled = !routerActionBusy && identityValid,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                if (act.riskLevel == CommandRiskLevel.HIGH_IMPACT) {
                                    pendingHighRiskRouterAction = act
                                } else {
                                    val run = { vm.executeAiRouterAction(act) }
                                    if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                                        onRequestBiometricGate("Xác thực chạy lệnh Router: ${act.description}", run, {})
                                    } else {
                                        run()
                                    }
                                }
                            }
                        )
                    }
                }
            }
        }

        // 5. Retained Embedded Enterprise WebView Surface (preserves login session across tab switches)
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 4.dp)
                .clip(RoundedCornerShape(20.dp))
                .border(1.dp, p.border, RoundedCornerShape(20.dp))
                .background(if (holder.webViewUnavailableMessage != null) p.surface else Color.White)
        ) {
            val unavailableMsg = holder.webViewUnavailableMessage
            if (unavailableMsg != null) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(20.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = HyperColors.HyperAmber, modifier = Modifier.size(36.dp))
                    Spacer(Modifier.height(10.dp))
                    Text("Trình duyệt WebView tạm thời không sẵn sàng", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    Spacer(Modifier.height(6.dp))
                    Text(unavailableMsg, color = p.textSecondary, fontSize = 12.5.sp)
                    Spacer(Modifier.height(14.dp))
                    HyperPrimaryButton(
                        text = "Thử khởi tạo lại",
                        icon = Icons.Rounded.Refresh,
                        compact = true,
                        onClick = { holder.retryWebViewInit() }
                    )
                }
            } else {
                key(activeProfileId) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { factoryCtx ->
                            holder.obtainOrAttachWebView(
                                context = factoryCtx,
                                profileId = activeProfileId,
                                initialUrlToLoad = holder.urlInput.ifBlank { initialUrl },
                                openSeq = openSeq,
                                isDarkTheme = p.isDark
                            ) ?: View(factoryCtx)
                        },
                        onRelease = { wv ->
                            (wv as? WebView)?.let { holder.detachFromComposition(it) }
                        }
                    )
                }
            }
        }
        }
    }

    pendingHighRiskWebDialog?.let { (riskAct, remainingBatch) ->
        var revealFillValue by remember(riskAct.id) { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = {
                pendingHighRiskWebDialog = null
                vm.postToast("Đã hủy thao tác Web rủi ro cao: ${riskAct.description}")
            },
            title = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = HyperColors.HyperAmber)
                    Text("Xác nhận thao tác Web rủi ro cao", fontSize = 16.sp, fontWeight = FontWeight.Bold)
                }
            },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "${riskAct.type.labelVi}: ${riskAct.description}",
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.5.sp
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = p.surfaceSubtle,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = "Phần tử đích: ${riskAct.selectorOrTarget}" +
                                    if (riskAct.value.isNotBlank() && riskAct.type != WebDomActionType.FILL) "\nGiá trị: ${riskAct.value}" else "",
                                color = p.textSecondary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp
                            )
                            if (riskAct.type == WebDomActionType.FILL && riskAct.value.isNotBlank()) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "Giá trị sẽ điền: ${if (revealFillValue) riskAct.value else "••••••••"}",
                                        color = p.textPrimary,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 11.5.sp,
                                        modifier = Modifier.weight(1f)
                                    )
                                    TextButton(
                                        onClick = { revealFillValue = !revealFillValue },
                                        modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp),
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                                    ) {
                                        Icon(
                                            if (revealFillValue) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                            contentDescription = "Hiện/Ẩn giá trị sẽ điền",
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(Modifier.width(4.dp))
                                        Text(
                                            if (revealFillValue) "Ẩn giá trị" else "Hiện giá trị",
                                            fontSize = 11.sp
                                        )
                                    }
                                }
                            }
                        }
                    }
                    Text(
                        text = "⚠ Cảnh báo hoàn tác: Thao tác này có thể thay đổi mật khẩu Wi-Fi/Admin hoặc khởi động lại/khôi phục gốc Modem/Router, làm ngắt kết nối mạng tạm thời. Hãy đảm bảo bạn nhớ mật khẩu mới hoặc đã sao lưu cấu hình.",
                        color = HyperColors.HyperCrimson,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                    if (remainingBatch.isNotEmpty()) {
                        Text(
                            text = "Còn ${remainingBatch.size} bước phía sau sẽ chạy tiếp sau khi bạn xác nhận.",
                            color = HyperColors.HyperBlue,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xác nhận thực hiện",
                    icon = Icons.Rounded.CheckCircle,
                    accentColor = HyperColors.HyperAmber,
                    compact = true,
                    maxLines = 2,
                    onClick = {
                        pendingHighRiskWebDialog = null
                        executeWebActionInBrowser(riskAct)
                        if (remainingBatch.isNotEmpty()) {
                            uiScope.launch {
                                delay(180L)
                                executeWebActionsSequentially(remainingBatch)
                            }
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        pendingHighRiskWebDialog = null
                        vm.postToast("Đã hủy thao tác Web rủi ro cao: ${riskAct.description}")
                    }
                ) {
                    Text("Bỏ qua / Hủy")
                }
            }
        )
    }

    holder.pendingSslTofu?.let { req ->
        WebViewSslTofuDialog(
            req = req,
            onTrust = {
                if (req.host.isNotBlank() && req.sha256Fingerprint.isNotBlank()) {
                    val key = req.targetKey.ifBlank { WebViewSecurityPolicy.extractHostPortKey(req.url) }
                        .ifBlank { "${req.host.lowercase()}:443" }
                    holder.approvedSslFingerprints[key] = req.sha256Fingerprint
                    val pid = activeProfileId.ifBlank { "default" }
                    vm.saveLanTlsPin(
                        LanTlsCertPin(
                            networkProfileId = pid,
                            targetKey = key,
                            sha256Fingerprint = req.sha256Fingerprint,
                            firstSeenMs = System.currentTimeMillis()
                        )
                    )
                }
                req.handlers.forEach { it.proceed() }
                holder.pendingSslTofu = null
                vm.postToast("Đã tin cậy & ghim TOFU '${req.targetKey}' cho Profile hiện tại")
            },
            onCancel = {
                req.handlers.forEach { it.cancel() }
                holder.pendingSslTofu = null
                vm.postToast("Đã chặn chứng chỉ tự ký trên ${req.host}")
            }
        )
    }

    holder.pendingCleartextHttpAuth?.let { authReq ->
        AlertDialog(
            onDismissRequest = {
                holder.clearPendingCleartextAuth()
                vm.postToast("Đã hủy gửi mật khẩu qua HTTP không mã hóa (${authReq.host})")
            },
            title = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = HyperColors.HyperAmber)
                    Text("Cảnh báo gửi mật khẩu HTTP không mã hóa", fontSize = 15.5.sp, fontWeight = FontWeight.Bold)
                }
            },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "Thiết bị '${authReq.host}' yêu cầu đăng nhập HTTP Basic qua kết nối http:// không mã hóa. Chỉ tiếp tục nếu đây là mạng LAN tin cậy do bạn quản lý.",
                        color = p.textPrimary,
                        fontSize = 12.5.sp,
                        lineHeight = 17.sp
                    )
                }
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Gửi xác thực",
                    icon = Icons.Rounded.Key,
                    accentColor = HyperColors.HyperAmber,
                    compact = true,
                    onClick = {
                        val req = holder.pendingCleartextHttpAuth ?: return@HyperPrimaryButton
                        holder.pendingCleartextHttpAuth = null
                        if (bioLock) {
                            onRequestBiometricGate(
                                "Xác thực đăng nhập HTTP Basic vào ${req.host}",
                                { req.handler?.proceed(req.username, req.password) },
                                {
                                    holder.httpAuthAttemptedHosts.remove(req.authKey)
                                    req.handler?.cancel()
                                }
                            )
                        } else {
                            req.handler?.proceed(req.username, req.password)
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        holder.clearPendingCleartextAuth()
                        vm.postToast("Đã hủy đăng nhập HTTP Basic vào ${authReq.host}")
                    }
                ) { Text("Hủy") }
            }
        )
    }

    pendingHighRiskRouterAction?.let { act ->
        val matchedRouter = remember(profileRouters, localNet.gatewayIp) {
            vm.repo.findMatchingRouterForCurrentNetwork() ?: profileRouters.firstOrNull()
        }
        val targetLabel = matchedRouter?.let { "${it.name} (${it.urlOrHost})" }
            ?: localNet.gatewayIp.ifBlank { act.target.labelVi }
        AiRouterActionHighImpactDialog(
            action = act,
            targetRouterLabel = targetLabel,
            onConfirm = {
                pendingHighRiskRouterAction = null
                val run = { vm.executeAiRouterAction(act) }
                if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                    onRequestBiometricGate("Xác thực chạy lệnh Router: ${act.description}", run, {})
                } else {
                    run()
                }
            },
            onDismiss = {
                pendingHighRiskRouterAction = null
                vm.postToast("Đã hủy thao tác Router: ${act.description}")
            }
        )
    }
}
