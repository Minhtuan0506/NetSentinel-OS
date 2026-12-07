package com.lanwan.sentinel.ui.screens

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.net.http.SslError
import android.webkit.CookieManager
import android.webkit.HttpAuthHandler
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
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
import com.lanwan.sentinel.model.CommandRiskLevel
import com.lanwan.sentinel.model.RouterCommandTarget
import com.lanwan.sentinel.model.WebDomAction
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.net.URL

/**
 * Dedicated Built-in Enterprise Browser for Router / Modem / Switch / Camera / NAS Administration
 * paired with a Live AI Co-Pilot Bridge (reads password-redacted DOM & drives configuration directly).
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun AdminBrowserScreen(
    vm: MainViewModel,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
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

    var urlInput by remember(initialUrl) { mutableStateOf(initialUrl) }
    var desktopMode by remember(advSettings.browserDesktopMode) { mutableStateOf(advSettings.browserDesktopMode) }
    var allowSelfSignedLan by remember(advSettings.browserAllowSelfSignedLan) { mutableStateOf(advSettings.browserAllowSelfSignedLan) }
    var showAiPanel by remember { mutableStateOf(false) }
    var aiGoal by remember { mutableStateOf("") }
    var loadProgress by remember { mutableIntStateOf(100) }
    var pageTitle by remember { mutableStateOf("") }
    var canGoBack by remember { mutableStateOf(false) }
    var canGoForward by remember { mutableStateOf(false) }
    var webViewRef by remember { mutableStateOf<WebView?>(null) }
    var runningWebBatch by remember { mutableStateOf(false) }
    var pendingHighRiskWebDialog by remember { mutableStateOf<Pair<WebDomAction, List<WebDomAction>>?>(null) }
    val uiScope = rememberCoroutineScope()

    val latestAllowSelfSigned by rememberUpdatedState(allowSelfSignedLan)
    val latestRouters by rememberUpdatedState(profileRouters)
    val latestUrlInput by rememberUpdatedState(urlInput)
    val latestBioLock by rememberUpdatedState(bioLock)
    val httpAuthAttemptedHosts = remember { mutableStateMapOf<String, Int>() }

    BackHandler(enabled = canGoBack) {
        webViewRef?.goBack()
    }

    LaunchedEffect(initialUrl) {
        val wv = webViewRef ?: return@LaunchedEffect
        if (initialUrl.isNotBlank() && wv.url != initialUrl) {
            urlInput = initialUrl
            wv.loadUrl(initialUrl)
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            webViewRef?.apply {
                loadUrl("about:blank")
                stopLoading()
                (parent as? android.view.ViewGroup)?.removeView(this)
                destroy()
            }
            webViewRef = null
        }
    }

    fun navigateTo(raw: String) {
        val clean = raw.trim()
        if (clean.isBlank()) return
        val full = if (clean.startsWith("http://", true) || clean.startsWith("https://", true)) clean else "http://$clean"
        val sameAsCurrent = initialUrl == full
        urlInput = full
        vm.openInAdminBrowser(full)
        if (sameAsCurrent) {
            webViewRef?.loadUrl(full)
        }
    }

    fun executeWebActionInBrowser(action: WebDomAction) {
        if (!WebViewAiBridge.isAllowlistedWebAction(action, urlInput)) {
            vm.postToast("Thao tác DOM bị chặn bởi bộ lọc an toàn")
            return
        }
        val wv = webViewRef ?: return
        val js = WebViewAiBridge.buildActionExecutionJs(action, currentPageUrl = urlInput)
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
                    if (!WebViewAiBridge.isAllowlistedWebAction(op, urlInput)) {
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
        if (!WebViewAiBridge.isAllowlistedWebAction(action, urlInput)) {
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
        wv.evaluateJavascript(WebViewAiBridge.DOM_SNAPSHOT_JS) { raw ->
            val snap = WebViewAiBridge.parseDomSnapshotJson(raw.orEmpty())
            val effectiveSnap = if (snap.url.isBlank()) snap.copy(url = urlInput, title = pageTitle) else snap
            vm.runBrowserAiAssist(effectiveSnap, goal)
        }
    }

    fun autofillMatchingCredentials() {
        val wv = webViewRef ?: return
        val host = runCatching { URL(urlInput).host }.getOrDefault("").trim()
        if (host.isBlank()) {
            vm.postToast("URL hiện tại không hợp lệ để tự điền mật khẩu")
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
            wv.evaluateJavascript(WebViewAiBridge.buildCredentialAutofillJs(user, pass)) { res ->
                vm.postToast(res?.trim('"') ?: "Đã điền tài khoản")
            }
        }
        if (bioLock) {
            onRequestBiometricGate("Xác thực để tự điền mật khẩu Keystore vào $host", doFill)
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
                    if (allowSelfSignedLan) webViewRef?.reload()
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
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { requestOrRunWebAction(act) }
                        )
                    }
                }

                if (routerActions.isNotEmpty()) {
                    Text("Lệnh API/SSH Router đi kèm:", color = HyperColors.HyperIndigo, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    routerActions.filter { it.riskLevel != CommandRiskLevel.BLOCKED }.forEach { act ->
                        HyperPrimaryButton(
                            text = "Chạy Router: ${act.description}",
                            icon = Icons.Rounded.Router,
                            accentColor = HyperColors.HyperIndigo,
                            compact = true,
                            enabled = !routerActionBusy,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                val run = { vm.executeAiRouterAction(act) }
                                if (bioLock && act.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                                    onRequestBiometricGate("Xác thực chạy lệnh Router: ${act.description}", run)
                                } else {
                                    run()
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
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    WebView(ctx).apply {
                        settings.javaScriptEnabled = true
                        settings.domStorageEnabled = true
                        settings.builtInZoomControls = true
                        settings.displayZoomControls = false
                        settings.useWideViewPort = true
                        settings.loadWithOverviewMode = true
                        settings.setSupportMultipleWindows(false)
                        val wvInstance = this
                        CookieManager.getInstance().apply {
                            setAcceptCookie(true)
                            setAcceptThirdPartyCookies(wvInstance, true)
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
                            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                                if (!url.isNullOrBlank()) urlInput = url
                                canGoBack = view?.canGoBack() == true
                                canGoForward = view?.canGoForward() == true
                            }
                            override fun onPageFinished(view: WebView?, url: String?) {
                                if (!url.isNullOrBlank()) urlInput = url
                                canGoBack = view?.canGoBack() == true
                                canGoForward = view?.canGoForward() == true
                                loadProgress = 100
                            }
                            @SuppressLint("WebViewClientOnReceivedSslError")
                            override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
                                val host = runCatching { URL(error?.url ?: latestUrlInput).host }.getOrDefault("")
                                val isLan = PacketCodec.isPrivateOrLanIp(host)
                                if (latestAllowSelfSigned && isLan) {
                                    handler?.proceed()
                                } else {
                                    handler?.cancel()
                                    val msg = if (isLan) {
                                        "Đã tắt HTTPS tự ký LAN ($host) — bật nút 'HTTPS LAN' để tiếp tục"
                                    } else {
                                        "Chặn chứng chỉ SSL không hợp lệ ngoài LAN ($host)"
                                    }
                                    vm.postToast(msg)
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
                                        onRequestBiometricGate("Xác thực đăng nhập HTTP Basic vào $h") {
                                            handler?.proceed(matched.username, matched.password)
                                        }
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
                        if (initialUrl.isNotBlank()) loadUrl(initialUrl)
                    }
                }
            )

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
                        Text(
                            text = "Phần tử đích: ${riskAct.selectorOrTarget}" +
                                if (riskAct.value.isNotBlank() && riskAct.type.name != "FILL") "\nGiá trị: ${riskAct.value}" else "",
                            color = p.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(8.dp)
                        )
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
                    onClick = {
                        pendingHighRiskWebDialog = null
                        executeWebActionInBrowser(riskAct)
                        if (remainingBatch.isNotEmpty()) {
                            executeWebActionsSequentially(remainingBatch)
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
}
