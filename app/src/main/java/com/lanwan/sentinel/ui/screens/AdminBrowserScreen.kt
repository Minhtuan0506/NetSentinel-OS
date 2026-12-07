package com.lanwan.sentinel.ui.screens

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.net.http.SslError
import android.os.Build
import android.webkit.CookieManager
import android.webkit.HttpAuthHandler
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import java.security.MessageDigest
import androidx.activity.compose.BackHandler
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.CommandRiskLevel
import com.lanwan.sentinel.model.RouterCommandTarget
import com.lanwan.sentinel.model.WebDomAction
import com.lanwan.sentinel.model.WebDomActionType
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.net.URL

object WebViewSecurityPolicy {
    enum class SslDecision { PROCEED, PROMPT_TOFU, CANCEL }

    fun extractHost(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return ""
        val u = runCatching { URL(trimmed) }.getOrNull() ?: return ""
        val scheme = u.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return ""
        return u.host.trim().trim('[', ']').lowercase()
    }

    fun isSafeHttpOrHttpsScheme(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return false
        val u = runCatching { URL(trimmed) }.getOrNull() ?: return false
        val scheme = u.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return false
        return u.host.trim().trim('[', ']').isNotEmpty()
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
            null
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
        @Suppress("UNUSED_PARAMETER") allowSelfSignedLan: Boolean,
        approvedFingerprints: Map<String, String>,
        certFingerprint: String
    ): SslDecision {
        val host = extractHost(errorUrl?.takeIf { it.isNotBlank() } ?: committedUrl)
        if (!PacketCodec.isLanNonLoopbackIp(host)) return SslDecision.CANCEL
        if (!isUntrustedError) return SslDecision.CANCEL
        val cleanFp = certFingerprint.trim()
        if (cleanFp.isEmpty()) return SslDecision.CANCEL
        val existing = approvedFingerprints[host]
        if (existing != null && existing.equals(cleanFp, ignoreCase = true)) {
            return SslDecision.PROCEED
        }
        // Never silently proceed on first contact for unseen certificates or fingerprint changes,
        // even when allowSelfSignedLan is true (protects upgrades from v2.6.0 persisted JSON).
        return SslDecision.PROMPT_TOFU
    }
}

internal data class PendingSslTofuRequest(
    val host: String,
    val url: String,
    val sha256Fingerprint: String,
    val certDetail: String,
    val fingerprintChanged: Boolean,
    val handlers: List<SslErrorHandler>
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
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun AdminBrowserScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit, onDenied: () -> Unit) -> Unit,
    hasBottomBar: Boolean = true
) {
    val p = LocalHyperPalette.current
    val initialUrl by vm.browserUrl.collectAsState()
    val localNet by vm.repo.localNetwork.collectAsState()
    val devices by vm.repo.devices.collectAsState()
    val routers by vm.repo.routers.collectAsState()
    val activeProfileId by vm.repo.activeProfileId.collectAsState()
    val customBookmarks by vm.repo.customBookmarks.collectAsState()
    val advSettings by vm.repo.aiAdvancedSettings.collectAsState()
    val bioLock by vm.repo.biometricLockEnabled.collectAsState()

    val profileRouters = remember(routers, activeProfileId) {
        routers
            .filter { activeProfileId.isBlank() || it.networkProfileId.isBlank() || it.networkProfileId == activeProfileId }
            .sortedByDescending { it.networkProfileId == activeProfileId && activeProfileId.isNotBlank() }
    }

    val aiBusy by vm.browserAiBusy.collectAsState()
    val aiReply by vm.browserAiReply.collectAsState()
    val webActions by vm.browserWebActions.collectAsState()
    val routerActions by vm.browserRouterActions.collectAsState()
    val routerActionBusy by vm.routerActionBusy.collectAsState()

    var urlInput by remember(activeProfileId) { mutableStateOf(initialUrl) }
    var committedLoadedUrl by remember(activeProfileId) { mutableStateOf("") }
    var desktopMode by remember(advSettings.browserDesktopMode) { mutableStateOf(advSettings.browserDesktopMode) }
    var allowSelfSignedLan by remember(advSettings.browserAllowSelfSignedLan) { mutableStateOf(advSettings.browserAllowSelfSignedLan) }
    var showAiPanel by remember(activeProfileId) { mutableStateOf(false) }
    var aiGoal by remember(activeProfileId) { mutableStateOf("") }
    var loadProgress by remember(activeProfileId) { mutableIntStateOf(100) }
    var pageTitle by remember(activeProfileId) { mutableStateOf("") }
    var canGoBack by remember(activeProfileId) { mutableStateOf(false) }
    var canGoForward by remember(activeProfileId) { mutableStateOf(false) }
    var webViewRef by remember(activeProfileId) { mutableStateOf<WebView?>(null) }
    var runningWebBatch by remember(activeProfileId) { mutableStateOf(false) }
    var pendingHighRiskWebDialog by remember(activeProfileId) { mutableStateOf<Pair<WebDomAction, List<WebDomAction>>?>(null) }
    var pendingSslTofu by remember(activeProfileId) { mutableStateOf<PendingSslTofuRequest?>(null) }
    var pendingHighRiskRouterAction by remember(activeProfileId) { mutableStateOf<AiRouterAction?>(null) }
    val approvedSslFingerprints = remember(activeProfileId) { mutableStateMapOf<String, String>() }
    val uiScope = rememberCoroutineScope()

    val latestAllowSelfSigned by rememberUpdatedState(allowSelfSignedLan)
    val latestRouters by rememberUpdatedState(profileRouters)
    val latestCommittedUrl by rememberUpdatedState(committedLoadedUrl)
    val latestBioLock by rememberUpdatedState(bioLock)
    val latestBiometricGate by rememberUpdatedState(onRequestBiometricGate)
    val httpAuthAttemptedHosts = remember(activeProfileId) { mutableStateMapOf<String, Int>() }

    DisposableEffect(activeProfileId) {
        onDispose {
            pendingSslTofu?.handlers?.forEach { it.cancel() }
            pendingSslTofu = null
        }
    }

    BackHandler(enabled = canGoBack) {
        webViewRef?.goBack()
    }

    LaunchedEffect(initialUrl, activeProfileId) {
        if (initialUrl.isNotBlank()) {
            urlInput = initialUrl
            val wv = webViewRef
            if (wv != null && wv.url != initialUrl) {
                if (!WebViewSecurityPolicy.isSafeHttpOrHttpsScheme(initialUrl)) {
                    vm.postToast("Đã chặn URL không hợp lệ (chỉ hỗ trợ http/https)")
                    return@LaunchedEffect
                }
                wv.loadUrl(initialUrl)
            }
        }
    }

    fun currentCommittedUrl(): String =
        webViewRef?.url?.takeIf { it.isNotBlank() } ?: committedLoadedUrl

    fun navigateTo(raw: String) {
        val clean = raw.trim()
        if (clean.isBlank()) return
        val hasExplicitScheme = clean.contains("://") ||
            clean.startsWith("javascript:", true) ||
            clean.startsWith("data:", true) ||
            clean.startsWith("file:", true) ||
            clean.startsWith("content:", true) ||
            clean.startsWith("intent:", true)
        val full = if (hasExplicitScheme) clean else "http://$clean"
        if (!WebViewSecurityPolicy.isSafeHttpOrHttpsScheme(full)) {
            vm.postToast("Chỉ cho phép mở địa chỉ http:// hoặc https://")
            return
        }
        val sameAsCurrent = initialUrl == full
        urlInput = full
        vm.openInAdminBrowser(full)
        if (sameAsCurrent) {
            webViewRef?.loadUrl(full)
        }
    }

    fun executeWebActionInBrowser(action: WebDomAction) {
        val wv = webViewRef ?: return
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
                    val committed = webViewRef?.url.orEmpty().trim()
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
        val committed = webViewRef?.url.orEmpty().trim()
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
        val wv = webViewRef
        if (wv == null) {
            vm.postToast("Trình duyệt đang khởi tạo, thử lại sau 1 giây!")
            return
        }
        val committed = currentCommittedUrl()
        wv.evaluateJavascript(WebViewAiBridge.DOM_SNAPSHOT_JS) { raw ->
            val snap = WebViewAiBridge.parseDomSnapshotJson(raw.orEmpty())
            val effectiveSnap = if (snap.url.isBlank()) snap.copy(url = committed, title = pageTitle) else snap
            vm.runBrowserAiAssist(effectiveSnap, goal)
        }
    }

    fun autofillMatchingCredentials() {
        val wv = webViewRef ?: return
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
            // Re-verify live WebView committed URL right before JS evaluation (guards against redirect during biometric prompt)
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

    // Build quick-jump chips: Gateway + Active Profile's Saved Routers + LAN Web Devices + Profile Bookmarks
    val quickTargets = remember(localNet, profileRouters, devices, customBookmarks) {
        val list = mutableListOf<Pair<String, String>>()
        if (localNet.gatewayIp.isNotBlank() && !localNet.transportType.equals("CELLULAR", ignoreCase = true)) {
            list += "Router chính (${localNet.gatewayIp})" to "http://${localNet.gatewayIp}"
        }
        profileRouters.forEach { r ->
            val u = if (r.urlOrHost.startsWith("http", true)) r.urlOrHost else "https://${r.urlOrHost}"
            list += r.name to u
        }
        devices.filter { it.isOnline && it.webAdminPort != null && it.ip != localNet.gatewayIp }.take(10).forEach { d ->
            val port = d.webAdminPort ?: 80
            val scheme = if (port == 443 || port == 8443 || port == 8006 || port == 5001) "https" else "http"
            val suffix = if (port == 80 || port == 443) "" else ":$port"
            list += "${d.displayName.take(18)} ($port)" to "$scheme://${d.ip}$suffix"
        }
        customBookmarks.forEach { url ->
            list += url.removePrefix("https://").removePrefix("http://").take(20) to url
        }
        list.distinctBy { it.second }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .navigationBarsPadding()
            .padding(bottom = if (hasBottomBar) 96.dp else 8.dp)
    ) {
        // 1. Address Bar + Go + Bookmark
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                placeholder = { Text("http://192.168.1.1 hoặc URL quản trị...", fontSize = 12.sp) },
                textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                keyboardActions = KeyboardActions(onGo = { navigateTo(urlInput) }),
                shape = RoundedCornerShape(14.dp),
                trailingIcon = {
                    val isBookmarked = customBookmarks.any { it.equals(urlInput.trim(), ignoreCase = true) }
                    IconButton(onClick = {
                        val trimmed = urlInput.trim()
                        if (trimmed.isBlank()) return@IconButton
                        if (isBookmarked) {
                            vm.repo.removeCustomBookmark(trimmed)
                            vm.postToast("Đã gỡ dấu trang")
                        } else {
                            vm.repo.addCustomBookmark(trimmed)
                            vm.postToast("Đã lưu dấu trang nhanh")
                        }
                    }) {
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
                modifier = Modifier.height(50.dp),
                onClick = { navigateTo(urlInput) }
            )
        }

        // 2. Compact Browser Controls + Desktop UA + LAN HTTPS + Keystore Autofill + AI Co-Pilot Button
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            IconButton(
                onClick = { webViewRef?.goBack() },
                enabled = canGoBack,
                modifier = Modifier.size(34.dp)
            ) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, "Quay lại", tint = if (canGoBack) p.textPrimary else p.textMuted, modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = { webViewRef?.goForward() },
                enabled = canGoForward,
                modifier = Modifier.size(34.dp)
            ) {
                Icon(Icons.AutoMirrored.Rounded.ArrowForward, "Tiến tới", tint = if (canGoForward) p.textPrimary else p.textMuted, modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = { webViewRef?.reload() },
                modifier = Modifier.size(34.dp)
            ) {
                Icon(Icons.Rounded.Refresh, "Tải lại", tint = p.textPrimary, modifier = Modifier.size(18.dp))
            }

            FilterChip(
                selected = showAiPanel,
                onClick = { showAiPanel = !showAiPanel },
                leadingIcon = { Icon(Icons.Rounded.AutoAwesome, null, Modifier.size(15.dp)) },
                label = { Text(if (showAiPanel) "Ẩn AI" else "Trợ lý AI", fontSize = 11.sp, fontWeight = FontWeight.Bold) }
            )

            AssistChip(
                onClick = { autofillMatchingCredentials() },
                leadingIcon = { Icon(Icons.Rounded.Key, null, Modifier.size(15.dp)) },
                label = { Text("Điền MK", fontSize = 11.sp) }
            )

            FilterChip(
                selected = desktopMode,
                onClick = {
                    desktopMode = !desktopMode
                    vm.updateAiAdvancedSettings(advSettings.copy(browserDesktopMode = desktopMode))
                    webViewRef?.let { wv ->
                        wv.settings.userAgentString = if (desktopMode) WebViewAiBridge.DESKTOP_USER_AGENT else null
                        wv.reload()
                    }
                },
                label = { Text(if (desktopMode) "PC Mode" else "Mobile", fontSize = 11.sp) }
            )

            FilterChip(
                selected = allowSelfSignedLan,
                onClick = {
                    allowSelfSignedLan = !allowSelfSignedLan
                    vm.updateAiAdvancedSettings(advSettings.copy(browserAllowSelfSignedLan = allowSelfSignedLan))
                    if (!allowSelfSignedLan) {
                        approvedSslFingerprints.clear()
                    } else {
                        webViewRef?.reload()
                    }
                },
                label = { Text("HTTPS LAN", fontSize = 11.sp) }
            )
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
                quickTargets.forEach { (label, targetUrl) ->
                    AssistChip(
                        onClick = { navigateTo(targetUrl) },
                        label = { Text(label, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    )
                }
            }
        }

        if (loadProgress in 1..99) {
            LinearProgressIndicator(
                progress = { loadProgress / 100f },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp),
                color = HyperColors.HyperBlue
            )
        }

        // 4. Collapsible Live AI Co-Pilot Panel (Reads Open Web Page & Drives Actions!)
        if (showAiPanel) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 4.dp)
                    .heightIn(max = 270.dp)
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
                    HyperBadge(
                        "Đề xuất an toàn",
                        HyperColors.HyperAmber
                    )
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

        // 5. Embedded Enterprise WebView Surface
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 4.dp)
                .clip(RoundedCornerShape(20.dp))
                .border(1.dp, p.border, RoundedCornerShape(20.dp))
                .background(Color.White)
        ) {
            key(activeProfileId) {
                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            settings.allowFileAccess = false
                            settings.allowContentAccess = false
                            settings.builtInZoomControls = true
                            settings.displayZoomControls = false
                            settings.useWideViewPort = true
                            settings.loadWithOverviewMode = true
                            settings.setSupportMultipleWindows(false)
                            val wvInstance = this
                            CookieManager.getInstance().apply {
                                setAcceptCookie(true)
                                setAcceptThirdPartyCookies(wvInstance, false)
                            }
                            if (desktopMode) {
                                settings.userAgentString = WebViewAiBridge.DESKTOP_USER_AGENT
                            }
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
                                    val committed = view?.url?.takeIf { it.isNotBlank() } ?: latestCommittedUrl
                                    val allowed = WebViewSecurityPolicy.shouldAllowNavigationUrl(
                                        targetUrl = target,
                                        committedUrl = committed,
                                        enforceAllowlist = true
                                    )
                                    if (!allowed) {
                                        vm.postToast("Đã chặn điều hướng không an toàn hoặc ngoài mạng LAN: ${target.take(64)}")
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
                                    val committed = view?.url?.takeIf { it.isNotBlank() } ?: latestCommittedUrl
                                    val host = WebViewSecurityPolicy.extractHost(error?.url?.takeIf { it.isNotBlank() } ?: committed)
                                    val isUntrusted = error?.primaryError == SslError.SSL_UNTRUSTED
                                    val (sha256, certDetail) = WebViewSecurityPolicy.extractSslCertFingerprint(error)
                                    val decision = WebViewSecurityPolicy.evaluateSslError(
                                        errorUrl = error?.url,
                                        committedUrl = committed,
                                        isUntrustedError = isUntrusted,
                                        allowSelfSignedLan = latestAllowSelfSigned,
                                        approvedFingerprints = approvedSslFingerprints,
                                        certFingerprint = sha256
                                    )
                                    when (decision) {
                                        WebViewSecurityPolicy.SslDecision.PROCEED -> {
                                            handler?.proceed()
                                        }
                                        WebViewSecurityPolicy.SslDecision.PROMPT_TOFU -> {
                                            val existing = pendingSslTofu
                                            if (existing != null &&
                                                existing.host.equals(host, ignoreCase = true) &&
                                                existing.sha256Fingerprint.equals(sha256, ignoreCase = true)
                                            ) {
                                                if (handler != null) {
                                                    pendingSslTofu = existing.copy(handlers = existing.handlers + handler)
                                                }
                                            } else if (existing != null) {
                                                handler?.cancel()
                                            } else {
                                                pendingSslTofu = PendingSslTofuRequest(
                                                    host = host,
                                                    url = error?.url ?: committed,
                                                    sha256Fingerprint = sha256,
                                                    certDetail = certDetail,
                                                    fingerprintChanged = approvedSslFingerprints.containsKey(host),
                                                    handlers = listOfNotNull(handler)
                                                )
                                            }
                                        }
                                        WebViewSecurityPolicy.SslDecision.CANCEL -> {
                                            handler?.cancel()
                                            val isLan = PacketCodec.isLanNonLoopbackIp(host)
                                            val msg = when {
                                                !isLan -> "Chặn chứng chỉ SSL không hợp lệ ngoài LAN ($host)"
                                                sha256.isBlank() -> "Chặn chứng chỉ SSL trên LAN ($host — không đọc được dấu vân tay SHA-256)"
                                                else -> "Chặn chứng chỉ SSL lỗi nghiêm trọng trên LAN ($host — hết hạn/sai tên miền/không hợp lệ)"
                                            }
                                            vm.postToast(msg)
                                        }
                                    }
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
                                        latestRouters.firstOrNull { r ->
                                            NetworkContextManager.extractHost(r.urlOrHost).equals(h, ignoreCase = true)
                                        }
                                    } else null
                                    if (matched != null && matched.password.isNotBlank() && tries == 0) {
                                        httpAuthAttemptedHosts[authKey] = 1
                                        if (latestBioLock) {
                                            latestBiometricGate(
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
                                            vm.postToast("Sai tài khoản HTTP Basic trên $h — kiểm tra mật khẩu đã lưu")
                                        }
                                    }
                                }
                            }
                            webViewRef = this
                            if (initialUrl.isNotBlank() && WebViewSecurityPolicy.isSafeHttpOrHttpsScheme(initialUrl)) {
                                loadUrl(initialUrl)
                            }
                        }
                    },
                    onRelease = { wv ->
                        wv.stopLoading()
                        wv.onPause()
                        wv.webViewClient = WebViewClient()
                        wv.webChromeClient = null
                        wv.removeAllViews()
                        wv.destroy()
                        if (webViewRef === wv) webViewRef = null
                    }
                )
            }

            // Floating 1-Tap AI Quick Trigger Pill in bottom-right of WebView when panel is closed
            if (!showAiPanel) {
                Box(
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(12.dp)
                ) {
                    HyperPrimaryButton(
                        text = "AI Đọc & Sửa trang",
                        icon = Icons.Rounded.AutoAwesome,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        onClick = {
                            showAiPanel = true
                            triggerAiReadCurrentPage(aiGoal)
                        }
                    )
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
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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
                                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp)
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

    pendingSslTofu?.let { req ->
        WebViewSslTofuDialog(
            req = req,
            onTrust = {
                if (req.host.isNotBlank() && req.sha256Fingerprint.isNotBlank()) {
                    approvedSslFingerprints[req.host] = req.sha256Fingerprint
                }
                req.handlers.forEach { it.proceed() }
                pendingSslTofu = null
                vm.postToast("Đã tin cậy chứng chỉ tự ký LAN '${req.host}' cho phiên hiện tại")
            },
            onCancel = {
                req.handlers.forEach { it.cancel() }
                pendingSslTofu = null
                vm.postToast("Đã chặn chứng chỉ tự ký trên ${req.host}")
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
