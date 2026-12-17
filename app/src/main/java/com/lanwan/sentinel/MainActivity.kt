package com.lanwan.sentinel

import android.Manifest
import android.app.Activity
import android.app.KeyguardManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.edit
import androidx.core.net.toUri
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.WindowCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lanwan.sentinel.model.AiProposalStatus
import com.lanwan.sentinel.model.AppExperienceMode
import com.lanwan.sentinel.model.ConsumerNavTab
import com.lanwan.sentinel.model.VpnInspectionMode
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.HyperCapsuleBottomBar
import com.lanwan.sentinel.ui.components.HyperIslandHeader
import com.lanwan.sentinel.ui.components.HyperSinglePillTabs
import com.lanwan.sentinel.ui.components.MainNavTab
import com.lanwan.sentinel.ui.components.NetworkProfileStrip
import com.lanwan.sentinel.ui.screens.*
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import com.lanwan.sentinel.ui.theme.NetSentinelTheme
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import java.io.File
import java.util.Locale

/**
 * Pure JVM-testable decision policy for Biometric / Device Credential authentication
 * and lock settings transitions (prevents permanent self-lockout and handles API 26-29 fallback).
 */
object BiometricGatePolicy {
    enum class AuthMethod { BIOMETRIC_PROMPT, DEVICE_CREDENTIAL_FALLBACK, UNAVAILABLE }
    enum class LockToggleAction {
        ALLOW_ENABLE,
        BLOCK_ENABLE_NO_AUTH,
        ALLOW_DISABLE_DIRECT,
        REQUIRE_BIOMETRIC_TO_DISABLE,
        ALLOW_DESTRUCTIVE_RECOVERY
    }

    fun allowedAuthenticators(sdkInt: Int): Int =
        if (sdkInt >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }

    fun resolveAuthMethod(sdkInt: Int, biometricCanAuthResult: Int, isDeviceSecure: Boolean): AuthMethod =
        when {
            biometricCanAuthResult == BiometricManager.BIOMETRIC_SUCCESS -> AuthMethod.BIOMETRIC_PROMPT
            sdkInt <= Build.VERSION_CODES.Q &&
                (biometricCanAuthResult == BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ||
                    biometricCanAuthResult == BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE) &&
                isDeviceSecure -> AuthMethod.DEVICE_CREDENTIAL_FALLBACK
            else -> AuthMethod.UNAVAILABLE
        }

    fun canAuthenticate(sdkInt: Int, biometricCanAuthResult: Int, isDeviceSecure: Boolean): Boolean =
        resolveAuthMethod(sdkInt, biometricCanAuthResult, isDeviceSecure) != AuthMethod.UNAVAILABLE

    fun evaluateToggleTransition(
        currentlyEnabled: Boolean,
        wantEnable: Boolean,
        canAuthenticateNow: Boolean
    ): LockToggleAction = when {
        wantEnable && canAuthenticateNow -> LockToggleAction.ALLOW_ENABLE
        wantEnable && !canAuthenticateNow -> LockToggleAction.BLOCK_ENABLE_NO_AUTH
        !wantEnable && !currentlyEnabled -> LockToggleAction.ALLOW_DISABLE_DIRECT
        !wantEnable && currentlyEnabled && canAuthenticateNow -> LockToggleAction.REQUIRE_BIOMETRIC_TO_DISABLE
        else -> LockToggleAction.ALLOW_DESTRUCTIVE_RECOVERY
    }
}

fun canAuthenticateBiometricOrCredential(ctx: Context): Boolean {
    val authenticators = BiometricGatePolicy.allowedAuthenticators(Build.VERSION.SDK_INT)
    val bmStatus = BiometricManager.from(ctx).canAuthenticate(authenticators)
    val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
    val isSecure = km?.isDeviceSecure == true
    return BiometricGatePolicy.canAuthenticate(Build.VERSION.SDK_INT, bmStatus, isSecure)
}

private data class NotificationDeepLink(
    val tabName: String,
    val subTab: Int? = null
)

private fun <T : Enum<T>> enumNameSaver(
    valueOfFn: (String) -> T,
    fallback: T
): Saver<T, String> = Saver(
    save = { it.name },
    restore = { saved -> runCatching { valueOfFn(saved) }.getOrDefault(fallback) }
)

class MainActivity : FragmentActivity() {

    private val deepLinkChannel = Channel<NotificationDeepLink>(Channel.BUFFERED)
    private var pendingCredentialCallbacks: Pair<() -> Unit, () -> Unit>? = null
    private var pendingCredentialError: ((String) -> Unit)? = null

    private val deviceCredentialLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val callbacks = pendingCredentialCallbacks
        val errorCb = pendingCredentialError
        pendingCredentialCallbacks = null
        pendingCredentialError = null
        if (res.resultCode == Activity.RESULT_OK) {
            callbacks?.first?.invoke()
        } else {
            errorCb?.invoke("Xác thực mã PIN/mật khẩu hệ thống bị hủy")
            callbacks?.second?.invoke()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // I7: Apply FLAG_SECURE synchronously BEFORE setContent {} to eliminate unprotected startup frame
        val initialFlagSecure = runCatching {
            SentinelApplication.instance.repository.flagSecureEnabled.value
        }.getOrDefault(true)
        applyFlagSecure(initialFlagSecure)

        enableEdgeToEdge()
        dispatchNavigationIntent(intent)

        setContent {
            val vm: MainViewModel = viewModel()
            val darkTheme by vm.repo.darkTheme.collectAsStateWithLifecycle()
            val flagSecure by vm.repo.flagSecureEnabled.collectAsStateWithLifecycle()

            LaunchedEffect(flagSecure) {
                applyFlagSecure(flagSecure)
            }

            LaunchedEffect(darkTheme) {
                val controller = WindowCompat.getInsetsController(window, window.decorView)
                controller.isAppearanceLightStatusBars = !darkTheme
                controller.isAppearanceLightNavigationBars = !darkTheme
            }

            NetSentinelTheme(darkTheme = darkTheme) {
                NetSentinelRoot(
                    vm = vm,
                    deepLinkFlow = remember(deepLinkChannel) { deepLinkChannel.receiveAsFlow() },
                    onRequestBiometric = { reason, onSuccess, onDenied ->
                        authenticateWithBiometricOrPin(
                            reason = reason,
                            onSuccess = onSuccess,
                            onDenied = onDenied,
                            onError = { err -> vm.postToast(err) }
                        )
                    }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        dispatchNavigationIntent(intent)
    }

    private fun dispatchNavigationIntent(incoming: Intent?) {
        val tab = incoming?.getStringExtra(EXTRA_OPEN_TAB)?.trim().orEmpty()
        if (tab.isNotBlank()) {
            val sub = incoming?.getIntExtra(EXTRA_OPEN_SUB_TAB, -1)?.takeIf { it >= 0 }
            deepLinkChannel.trySend(NotificationDeepLink(tabName = tab, subTab = sub))
            incoming?.removeExtra(EXTRA_OPEN_TAB)
            incoming?.removeExtra(EXTRA_OPEN_SUB_TAB)
        }
    }

    private fun applyFlagSecure(enabled: Boolean) {
        if (enabled) {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    fun authenticateWithBiometricOrPin(
        reason: String,
        onSuccess: () -> Unit,
        onDenied: () -> Unit = {},
        onError: (String) -> Unit = {}
    ) {
        val authenticators = BiometricGatePolicy.allowedAuthenticators(Build.VERSION.SDK_INT)
        val bmStatus = BiometricManager.from(this).canAuthenticate(authenticators)
        val km = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isSecure = km?.isDeviceSecure == true
        when (BiometricGatePolicy.resolveAuthMethod(Build.VERSION.SDK_INT, bmStatus, isSecure)) {
            BiometricGatePolicy.AuthMethod.UNAVAILABLE -> {
                onError("Thiết bị chưa cài khóa màn hình / vân tay — hãy thiết lập PIN/Vân tay trong Cài đặt Android để dùng Khóa bảo mật")
                onDenied()
                return
            }
            BiometricGatePolicy.AuthMethod.DEVICE_CREDENTIAL_FALLBACK -> {
                @Suppress("DEPRECATION")
                val credIntent = if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.Q) {
                    km?.createConfirmDeviceCredentialIntent("NetSentinel OS • Kho Bảo mật", reason)
                } else null
                if (credIntent == null || credIntent.resolveActivity(packageManager) == null) {
                    onError("Không thể mở màn hình xác thực mã PIN hệ thống")
                    onDenied()
                    return
                }
                pendingCredentialCallbacks = onSuccess to onDenied
                pendingCredentialError = onError
                try {
                    deviceCredentialLauncher.launch(credIntent)
                } catch (_: ActivityNotFoundException) {
                    pendingCredentialCallbacks = null
                    pendingCredentialError = null
                    onError("Thiết bị không hỗ trợ xác thực mã PIN hệ thống")
                    onDenied()
                }
                return
            }
            BiometricGatePolicy.AuthMethod.BIOMETRIC_PROMPT -> Unit
        }
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError("Xác thực bị hủy: $errString")
                    onDenied()
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("NetSentinel OS • Kho Bảo mật")
            .setSubtitle(reason)
            .setAllowedAuthenticators(authenticators)
            .build()
        try {
            prompt.authenticate(info)
        } catch (t: Throwable) {
            onError("Không thể khởi chạy xác thực bảo mật: ${t.message}")
            onDenied()
        }
    }

    companion object {
        const val EXTRA_OPEN_TAB = "com.lanwan.sentinel.EXTRA_OPEN_TAB"
        const val EXTRA_OPEN_SUB_TAB = "com.lanwan.sentinel.EXTRA_OPEN_SUB_TAB"
        private const val PREFS_OTA_INSTALL = "netsentinel_ota_install_prefs"
        private const val KEY_PENDING_INSTALL_APK_PATH = "pending_install_apk_path"

        internal fun savePendingInstallApkPath(ctx: Context, path: String) {
            runCatching {
                ctx.getSharedPreferences(PREFS_OTA_INSTALL, Context.MODE_PRIVATE).edit {
                    putString(KEY_PENDING_INSTALL_APK_PATH, path)
                }
            }
        }

        internal fun peekPendingInstallApkPath(ctx: Context): String? = runCatching {
            ctx.getSharedPreferences(PREFS_OTA_INSTALL, Context.MODE_PRIVATE)
                .getString(KEY_PENDING_INSTALL_APK_PATH, null)
                ?.takeIf { it.isNotBlank() }
        }.getOrNull()

        internal fun consumePendingInstallApkPath(ctx: Context): String? = runCatching {
            val prefs = ctx.getSharedPreferences(PREFS_OTA_INSTALL, Context.MODE_PRIVATE)
            val path = prefs.getString(KEY_PENDING_INSTALL_APK_PATH, null)?.takeIf { it.isNotBlank() }
            if (path != null) {
                prefs.edit { remove(KEY_PENDING_INSTALL_APK_PATH) }
            }
            path
        }.getOrNull()
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NetSentinelRoot(
    vm: MainViewModel,
    deepLinkFlow: kotlinx.coroutines.flow.Flow<NotificationDeepLink>,
    onRequestBiometric: (reason: String, onAuthenticated: () -> Unit, onDenied: () -> Unit) -> Unit
) {
    val requestBiometricSimple: (String, () -> Unit) -> Unit = { reason, onSuccess ->
        onRequestBiometric(reason, onSuccess, {})
    }
    val ctx = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val p = LocalHyperPalette.current
    val snackbarHostState = remember { SnackbarHostState() }

    DisposableEffect(lifecycleOwner, vm) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_START) {
                vm.onAppForegrounded()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val vpnRunning by vm.repo.vpnRunning.collectAsStateWithLifecycle()
    val collectorRunning by vm.repo.collectorRunning.collectAsStateWithLifecycle()
    val aiAutoObserver by vm.repo.aiAutoObserver.collectAsStateWithLifecycle()
    val darkTheme by vm.repo.darkTheme.collectAsStateWithLifecycle()
    val appMode by vm.repo.appMode.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val unackedAlerts by remember(vm) {
        vm.repo.alerts.map { list -> list.count { !it.acknowledged } }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = 0)
    val unknownOnlineCount by remember(vm) {
        vm.repo.devices.map { list -> list.count { it.isOnline && !it.isTrusted } }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = 0)
    val pendingProposalsCount by remember(vm) {
        vm.aiProposals.map { list -> list.count { it.status == AiProposalStatus.PENDING } }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = 0)
    val hasOtaUpdate by remember(vm) {
        vm.otaUpdateInfo.map { it != null }.distinctUntilChanged()
    }.collectAsStateWithLifecycle(initialValue = false)

    val webViewSessionHolder = remember(ctx) { WebViewSessionHolder() }
    DisposableEffect(webViewSessionHolder) {
        onDispose { webViewSessionHolder.destroySession() }
    }

    var currentTab by rememberSaveable(
        stateSaver = enumNameSaver(MainNavTab::valueOf, MainNavTab.DASHBOARD)
    ) { mutableStateOf(MainNavTab.DASHBOARD) }
    var consumerTab by rememberSaveable(
        stateSaver = enumNameSaver(ConsumerNavTab::valueOf, ConsumerNavTab.HOME)
    ) { mutableStateOf(ConsumerNavTab.HOME) }
    var showConsumerBrowser by rememberSaveable { mutableStateOf(false) }
    var consumerAiQaSignal by rememberSaveable { mutableIntStateOf(0) }
    var openAlertsSheetSignal by rememberSaveable { mutableIntStateOf(0) }
    var openBlockedRulesSheetSignal by rememberSaveable { mutableIntStateOf(0) }
    var openAiKeySheetSignal by rememberSaveable { mutableIntStateOf(0) }
    var focusShieldSignal by rememberSaveable { mutableIntStateOf(0) }
    var aiModeTab by rememberSaveable { mutableIntStateOf(0) }
    var monitorSubTab by rememberSaveable { mutableIntStateOf(0) }
    var settingsSubTab by rememberSaveable { mutableIntStateOf(0) }
    var selectedDeviceIp by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingInstallApkPath by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingVpnConsentMode by rememberSaveable { mutableStateOf<String?>(null) }

    LaunchedEffect(activeProfileId) {
        selectedDeviceIp = null
        webViewSessionHolder.onProfileChanged(activeProfileId)
    }

    fun openDeviceDetail(ip: String) {
        vm.prepareForDeviceDetail(ip)
        selectedDeviceIp = ip
    }

    fun safeLaunchActivity(intent: Intent, unavailableMsg: String): Boolean {
        if (intent.resolveActivity(ctx.packageManager) == null) {
            vm.postToast(unavailableMsg)
            return false
        }
        return try {
            ctx.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            vm.postToast(unavailableMsg)
            false
        } catch (t: Throwable) {
            vm.postToast("$unavailableMsg: ${t.message}")
            false
        }
    }

    fun safeLaunchForResult(
        launcher: ActivityResultLauncher<Intent>,
        intent: Intent,
        unavailableMsg: String,
        onUnavailable: () -> Unit = {}
    ): Boolean {
        if (intent.resolveActivity(ctx.packageManager) == null) {
            onUnavailable()
            vm.postToast(unavailableMsg)
            return false
        }
        return try {
            launcher.launch(intent)
            true
        } catch (_: ActivityNotFoundException) {
            onUnavailable()
            vm.postToast(unavailableMsg)
            false
        } catch (t: Throwable) {
            onUnavailable()
            vm.postToast("$unavailableMsg: ${t.message}")
            false
        }
    }

    fun launchApkInstallerIntent(apkFile: File) {
        val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", apkFile)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        safeLaunchActivity(intent, "Thiết bị không có trình cài đặt gói APK")
    }

    val unknownSourcesLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) {
        val persistedPath = MainActivity.consumePendingInstallApkPath(ctx) ?: pendingInstallApkPath
        pendingInstallApkPath = null
        val pending = persistedPath?.let { File(it) }
        if (pending != null && pending.exists() && ctx.packageManager.canRequestPackageInstalls()) {
            runCatching { launchApkInstallerIntent(pending) }
                .onFailure { vm.postToast("Lỗi mở trình cài đặt APK: ${it.message}") }
        }
    }

    // I7: Resume pending OTA APK install automatically if Android 11+ restarted the process after granting unknown-sources permission
    LaunchedEffect(Unit) {
        val savedApkPath = MainActivity.peekPendingInstallApkPath(ctx)
        if (savedApkPath != null) {
            val pendingFile = File(savedApkPath)
            if (!pendingFile.exists()) {
                MainActivity.consumePendingInstallApkPath(ctx)
            } else if (ctx.packageManager.canRequestPackageInstalls()) {
                MainActivity.consumePendingInstallApkPath(ctx)
                pendingInstallApkPath = null
                runCatching { launchApkInstallerIntent(pendingFile) }
                    .onFailure { vm.postToast("Lỗi mở trình cài đặt APK: ${it.message}") }
            }
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val desiredMode = pendingVpnConsentMode?.let { name ->
            runCatching { VpnInspectionMode.valueOf(name) }.getOrNull()
        }
        pendingVpnConsentMode = null
        if (res.resultCode == Activity.RESULT_OK) {
            if (desiredMode != null) {
                vm.setVpnModeAndNotify(desiredMode)
            }
            vm.startVpnService()
            vm.postToast(
                if (desiredMode == VpnInspectionMode.DNS_GUARD) "Đã bật Lá chắn chặn kết nối xấu!"
                else "Đã kích hoạt DPI Firewall Shield!"
            )
        } else {
            vm.postToast("Bạn cần cấp quyền VPN cục bộ để bật Lá chắn bảo vệ mạng")
        }
    }

    val runtimePermsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val locationOrWifiGranted =
            grants[Manifest.permission.ACCESS_FINE_LOCATION] == true ||
                grants[Manifest.permission.ACCESS_COARSE_LOCATION] == true ||
                (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    grants[Manifest.permission.NEARBY_WIFI_DEVICES] == true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            grants[Manifest.permission.POST_NOTIFICATIONS] == false
        ) {
            vm.postToast("Chưa cấp quyền Thông báo — cảnh báo an ninh nền có thể không hiển thị trên thanh trạng thái")
        }
        if (grants[Manifest.permission.ACCESS_FINE_LOCATION] == false) {
            vm.postToast("Chưa cấp quyền Vị trí chính xác — Android sẽ ẩn tên Wi-Fi (SSID/BSSID) khi quét sóng")
        }
        if (locationOrWifiGranted) {
            vm.refreshNetworkAndWan()
            vm.scanWifiSpectrum()
        }
    }

    // I7: Only request permissions that are NOT already granted (avoid re-prompting on Activity recreation / duplicating init refresh)
    LaunchedEffect(Unit) {
        val perms = mutableListOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms += Manifest.permission.POST_NOTIFICATIONS
            perms += Manifest.permission.NEARBY_WIFI_DEVICES
        }
        val missing = perms.filter { perm ->
            ContextCompat.checkSelfPermission(ctx, perm) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            runCatching { runtimePermsLauncher.launch(missing.toTypedArray()) }
        }
    }

    // I6: Collect Channel-backed toastEvents so rapid or identical consecutive toasts are NEVER dropped
    LaunchedEffect(vm) {
        vm.toastEvents.collect { currentMsg ->
            snackbarHostState.showSnackbar(currentMsg)
            vm.consumeToast()
        }
    }

    fun applyTabNavigation(tabName: String, subTab: Int?, effectiveMode: AppExperienceMode) {
        selectedDeviceIp = null
        val up = tabName.trim().uppercase(Locale.US)
        if (effectiveMode == AppExperienceMode.SIMPLE) {
            val target = ConsumerDeepLinkRouter.resolve(up)
            showConsumerBrowser = target.openModemBrowser
            if (!target.openModemBrowser) {
                consumerTab = target.tab
            }
            if (target.openAiAssistant) consumerAiQaSignal++
            if (target.openAlertsSheet) openAlertsSheetSignal++
            if (target.openBlockedRulesSheet) openBlockedRulesSheetSignal++
            if (target.openAiKeySheet) openAiKeySheetSignal++
            if (target.focusShield) focusShieldSignal++
        } else {
            when (up) {
                "AI_SOC", "HOME", "AI_SIMPLE", "PROPOSALS" -> {
                    currentTab = MainNavTab.AI_SOC
                    subTab?.let { aiModeTab = it.coerceIn(0, 2) }
                }
                "AI_CONSOLE", "CONSOLE" -> {
                    currentTab = MainNavTab.AI_SOC
                    aiModeTab = 1
                }
                "SETTINGS", "AI_HUB", "AI_SETTINGS" -> {
                    currentTab = MainNavTab.AI_SOC
                    aiModeTab = 2
                }
                "BROWSER", "MODEM_BROWSER" -> {
                    currentTab = MainNavTab.BROWSER
                }
                "DEVICES" -> {
                    currentTab = MainNavTab.DEVICES
                }
                "DASHBOARD", "NOC" -> {
                    currentTab = MainNavTab.DASHBOARD
                    monitorSubTab = if (subTab != null) subTab.coerceIn(0, 3) else 0
                }
                "PACKETS", "DPI" -> {
                    currentTab = MainNavTab.DASHBOARD
                    monitorSubTab = 1
                }
                "FIREWALL", "PROTECTION", "SHIELD" -> {
                    currentTab = MainNavTab.DASHBOARD
                    monitorSubTab = 2
                }
                "IDS", "ALERTS" -> {
                    currentTab = MainNavTab.DASHBOARD
                    monitorSubTab = 3
                }
                "WAN_TOOLS", "WAN", "SPEED" -> {
                    currentTab = MainNavTab.WAN_TOOLS
                    settingsSubTab = if (subTab != null) subTab.coerceIn(0, 1) else 0
                }
                "TOOLBOX", "TOOLS" -> {
                    currentTab = MainNavTab.WAN_TOOLS
                    settingsSubTab = 1
                }
            }
        }
    }

    // E4: Handle singleTop notification deep-links from onCreate / onNewIntent
    LaunchedEffect(deepLinkFlow) {
        deepLinkFlow.collect { link ->
            applyTabNavigation(link.tabName, link.subTab, vm.repo.appMode.value)
        }
    }

    LaunchedEffect(vm) {
        vm.uiEvents.collect { ev ->
            if (ev.requestVpnConsent) {
                val prep = VpnService.prepare(ctx)
                if (prep != null) {
                    pendingVpnConsentMode = ev.desiredVpnMode?.name
                    safeLaunchForResult(
                        vpnPermissionLauncher,
                        prep,
                        "Thiết bị không hỗ trợ cấp quyền VPN cục bộ"
                    ) { pendingVpnConsentMode = null }
                } else {
                    ev.desiredVpnMode?.let { vm.setVpnModeAndNotify(it) }
                    vm.startVpnService()
                }
            }

            if (ev.experienceMode != null) {
                // M3: Avoid duplicate mode set & duplicate toast when already in target experience mode
                if (vm.repo.appMode.value != ev.experienceMode) {
                    vm.setAppExperienceMode(ev.experienceMode)
                }
                if (ev.experienceMode == AppExperienceMode.SIMPLE && ev.tabName.isBlank() && ev.browserUrl.isNullOrBlank()) {
                    showConsumerBrowser = false
                }
            }

            val effectiveMode = ev.experienceMode ?: vm.repo.appMode.value

            if (!ev.browserUrl.isNullOrBlank()) {
                vm.openInAdminBrowser(ev.browserUrl)
                selectedDeviceIp = null
                if (effectiveMode == AppExperienceMode.SIMPLE) {
                    showConsumerBrowser = true
                } else {
                    currentTab = MainNavTab.BROWSER
                }
            }

            if (ev.tabName.isNotBlank()) {
                applyTabNavigation(ev.tabName, ev.subTab, effectiveMode)
            }
        }
    }

    fun toggleVpnWithConsent(preferredMode: VpnInspectionMode? = null) {
        if (vpnRunning) {
            val activeMode = vm.repo.vpnMode.value
            vm.stopVpnService()
            vm.postToast(
                if (activeMode == VpnInspectionMode.DNS_GUARD) "Đã tắt Lá chắn chặn kết nối xấu"
                else "Đã tắt DPI Firewall Shield"
            )
        } else {
            val targetMode = preferredMode ?: vm.repo.vpnMode.value
            val prepIntent = VpnService.prepare(ctx)
            if (prepIntent != null) {
                pendingVpnConsentMode = targetMode.name
                safeLaunchForResult(
                    vpnPermissionLauncher,
                    prepIntent,
                    "Thiết bị không hỗ trợ cấp quyền VPN cục bộ"
                ) { pendingVpnConsentMode = null }
            } else {
                if (preferredMode != null) {
                    vm.setVpnModeAndNotify(preferredMode)
                }
                vm.startVpnService()
                vm.postToast(
                    if (targetMode == VpnInspectionMode.DNS_GUARD) "Đã bật Lá chắn chặn kết nối xấu!"
                    else "Đã kích hoạt DPI Firewall Shield!"
                )
            }
        }
    }

    fun shareExportFile(path: String) {
        try {
            val file = File(path)
            if (!file.exists()) {
                vm.postToast("Không tìm thấy tệp xuất: $path")
                return
            }
            val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", file)
            val mime = if (path.endsWith(".pcap")) "application/vnd.tcpdump.pcap" else "text/markdown"
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = mime
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            if (intent.resolveActivity(ctx.packageManager) == null) {
                vm.postToast("Không tìm thấy ứng dụng hỗ trợ chia sẻ tệp")
                return
            }
            val chooser = Intent.createChooser(intent, "Xuất / Chia sẻ tệp NetSentinel OS")
            try {
                ctx.startActivity(chooser)
            } catch (_: ActivityNotFoundException) {
                vm.postToast("Không tìm thấy ứng dụng hỗ trợ chia sẻ tệp")
            }
        } catch (e: Exception) {
            vm.postToast("Lỗi chia sẻ tệp: ${e.message}")
        }
    }

    fun installDownloadedApk(apkFile: File) {
        try {
            if (!ctx.packageManager.canRequestPackageInstalls()) {
                pendingInstallApkPath = apkFile.absolutePath
                MainActivity.savePendingInstallApkPath(ctx, apkFile.absolutePath)
                vm.postToast("Hãy bật 'Cho phép cài từ nguồn này' rồi quay lại — trình cài đặt sẽ tự mở!")
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    "package:${ctx.packageName}".toUri()
                )
                safeLaunchForResult(
                    unknownSourcesLauncher,
                    permIntent,
                    "Không thể mở cài đặt 'Nguồn không xác định' trên thiết bị này"
                ) {
                    MainActivity.consumePendingInstallApkPath(ctx)
                    pendingInstallApkPath = null
                }
                return
            }
            MainActivity.consumePendingInstallApkPath(ctx)
            pendingInstallApkPath = null
            launchApkInstallerIntent(apkFile)
        } catch (e: Exception) {
            vm.postToast("Lỗi mở trình cài đặt APK: ${e.message}")
        }
    }

    val activeDeviceIp = selectedDeviceIp
    val imeVisible = WindowInsets.isImeVisible
    val showConsumerBottomBar = appMode == AppExperienceMode.SIMPLE &&
        activeDeviceIp == null &&
        !showConsumerBrowser &&
        !imeVisible

    BackHandler(enabled = activeDeviceIp != null) {
        selectedDeviceIp = null
    }
    BackHandler(enabled = activeDeviceIp == null && appMode == AppExperienceMode.SIMPLE && !showConsumerBrowser && consumerTab != ConsumerNavTab.HOME) {
        consumerTab = ConsumerNavTab.HOME
    }
    BackHandler(enabled = activeDeviceIp == null && appMode == AppExperienceMode.IT_PRO && currentTab != MainNavTab.DASHBOARD) {
        currentTab = MainNavTab.DASHBOARD
    }

    Scaffold(
        containerColor = p.background,
        bottomBar = {
            if (showConsumerBottomBar) {
                ConsumerBottomBar(
                    selectedTab = consumerTab,
                    unknownDevicesCount = unknownOnlineCount,
                    pendingProposalsCount = pendingProposalsCount,
                    hasOtaUpdate = hasOtaUpdate,
                    onSelect = { consumerTab = it }
                )
            }
        },
        snackbarHost = {
            val isSimple = appMode == AppExperienceMode.SIMPLE
            SnackbarHost(
                hostState = snackbarHostState,
                modifier = if (isSimple) {
                    Modifier
                        .then(if (!showConsumerBottomBar) Modifier.navigationBarsPadding() else Modifier)
                        .imePadding()
                        .padding(bottom = 12.dp)
                } else {
                    Modifier
                        .navigationBarsPadding()
                        .imePadding()
                        .padding(bottom = if (activeDeviceIp != null || imeVisible) 16.dp else 84.dp)
                }
            )
        }
    ) { innerPadding ->
        if (activeDeviceIp != null) {
            DeviceDetailScreen(
                deviceIp = activeDeviceIp,
                vm = vm,
                onBack = { selectedDeviceIp = null },
                onDiagnoseWithAi = { dev ->
                    vm.diagnoseSpecificDeviceWithAi(dev)
                    selectedDeviceIp = null
                    aiModeTab = 1
                    currentTab = MainNavTab.AI_SOC
                },
                onOpenInAiBrowser = { url ->
                    vm.openInAdminBrowser(url)
                    selectedDeviceIp = null
                    currentTab = MainNavTab.BROWSER
                }
            )
            return@Scaffold
        }

        val contentModifier = if (appMode == AppExperienceMode.SIMPLE) {
            Modifier
                .fillMaxSize()
                .background(p.background)
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .displayCutoutPadding()
                .imePadding()
        } else {
            Modifier
                .fillMaxSize()
                .background(p.background)
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .displayCutoutPadding()
                .imePadding()
        }
        Box(modifier = contentModifier) {
            if (appMode == AppExperienceMode.SIMPLE) {
                BackHandler(enabled = showConsumerBrowser) {
                    showConsumerBrowser = false
                }
                if (showConsumerBrowser) {
                    Column(modifier = Modifier.fillMaxSize()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            IconButton(
                                modifier = Modifier.size(48.dp),
                                onClick = { showConsumerBrowser = false }
                            ) {
                                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Quay lại", tint = p.textPrimary)
                            }
                            Text(
                                text = "Trang cài đặt Modem / Wi-Fi (Trợ lý AI)",
                                color = p.textPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp
                            )
                        }
                        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                            AdminBrowserScreen(
                                vm = vm,
                                onRequestBiometricGate = onRequestBiometric,
                                hasBottomBar = false,
                                sessionHolder = webViewSessionHolder
                            )
                        }
                    }
                } else {
                    Column(modifier = Modifier.fillMaxSize()) {
                        ConsumerTopHeader(
                            vm = vm,
                            darkTheme = darkTheme,
                            onToggleTheme = { vm.repo.toggleDarkTheme() },
                            onSwitchToItPro = {
                                currentTab = MainNavTab.DASHBOARD
                                vm.setAppExperienceMode(AppExperienceMode.IT_PRO)
                            }
                        )

                        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                            when (consumerTab) {
                                ConsumerNavTab.HOME -> ConsumerHomeScreen(
                                    vm = vm,
                                    onRequestBiometricGate = requestBiometricSimple,
                                    onInstallApk = { apk -> installDownloadedApk(apk) },
                                    onOpenDevicesTab = { consumerTab = ConsumerNavTab.DEVICES },
                                    onOpenModemBrowserWithUrl = { url ->
                                        if (url.isNotBlank()) vm.openInAdminBrowser(url)
                                        showConsumerBrowser = true
                                    },
                                    onToggleVpnRequest = { mode -> toggleVpnWithConsent(mode) },
                                    openAiQaSignal = consumerAiQaSignal,
                                    openAlertsSheetSignal = openAlertsSheetSignal,
                                    onConsumeAiQaSignal = { consumerAiQaSignal = 0 },
                                    onConsumeAlertsSheetSignal = { openAlertsSheetSignal = 0 }
                                )
                                ConsumerNavTab.DEVICES -> ConsumerDevicesScreen(
                                    vm = vm,
                                    onAskAiCheckDevice = { dev ->
                                        vm.runAiAutopilotRequest("Kiểm tra thiết bị '${dev.displayName}' (${dev.ip}, hãng ${dev.vendor}): đây là máy gì, có an toàn không hay đang dùng chùa Wi-Fi, nếu nguy hiểm thì chặn giúp mình")
                                        consumerTab = ConsumerNavTab.HOME
                                    },
                                    onToggleVpnRequest = { mode -> toggleVpnWithConsent(mode) }
                                )
                                ConsumerNavTab.SETTINGS -> ConsumerSettingsScreen(
                                    vm = vm,
                                    onRequestBiometricGate = requestBiometricSimple,
                                    onSwitchToItPro = {
                                        currentTab = MainNavTab.DASHBOARD
                                        vm.setAppExperienceMode(AppExperienceMode.IT_PRO)
                                    },
                                    onOpenModemBrowser = { showConsumerBrowser = true },
                                    onOpenHomeTab = { consumerTab = ConsumerNavTab.HOME },
                                    onInstallApk = { apk -> installDownloadedApk(apk) },
                                    onToggleVpnRequest = { mode -> toggleVpnWithConsent(mode) },
                                    openBlockedRulesSheetSignal = openBlockedRulesSheetSignal,
                                    openAiKeySheetSignal = openAiKeySheetSignal,
                                    focusShieldSignal = focusShieldSignal,
                                    onConsumeBlockedRulesSheetSignal = { openBlockedRulesSheetSignal = 0 },
                                    onConsumeAiKeySheetSignal = { openAiKeySheetSignal = 0 },
                                    onConsumeFocusShieldSignal = { focusShieldSignal = 0 }
                                )
                            }
                        }
                    }
                }
            } else {
                Column(modifier = Modifier.fillMaxSize()) {
                    LiveIslandHeaderBar(
                        vm = vm,
                        currentTab = currentTab,
                        vpnActive = vpnRunning,
                        collectorActive = collectorRunning,
                        aiAutoActive = aiAutoObserver.enabled,
                        darkTheme = darkTheme,
                        onToggleTheme = { vm.repo.toggleDarkTheme() }
                    )

                    NetworkProfileStrip(
                        vm = vm,
                        onSwitchToSimpleMode = {
                            consumerTab = ConsumerNavTab.HOME
                            showConsumerBrowser = false
                            vm.setAppExperienceMode(AppExperienceMode.SIMPLE)
                        }
                    )

                    Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                        when (currentTab) {
                            MainNavTab.AI_SOC -> AiSimpleAssistantScreen(
                                vm = vm,
                                selectedModeTab = aiModeTab,
                                onSelectModeTab = { aiModeTab = it },
                                onRequestBiometricGate = requestBiometricSimple,
                                onInstallApk = { apk -> installDownloadedApk(apk) },
                                onOpenSettingsTab = { aiModeTab = 2 },
                                onOpenBrowserTab = { currentTab = MainNavTab.BROWSER },
                                onToggleVpnRequest = { mode -> toggleVpnWithConsent(mode) }
                            )
                            MainNavTab.BROWSER -> AdminBrowserScreen(
                                vm = vm,
                                onRequestBiometricGate = onRequestBiometric,
                                hasBottomBar = !imeVisible,
                                sessionHolder = webViewSessionHolder
                            )
                            MainNavTab.DEVICES -> DevicesScreen(
                                vm = vm,
                                onSelectDevice = { ip -> openDeviceDetail(ip) }
                            )
                            MainNavTab.DASHBOARD -> MonitorCenterContainer(
                                vm = vm,
                                subTab = monitorSubTab,
                                unackedAlerts = unackedAlerts,
                                onSelectSubTab = { monitorSubTab = it },
                                onToggleVpnRequest = { toggleVpnWithConsent() },
                                onToggleVpnModeRequest = { mode -> toggleVpnWithConsent(mode) },
                                onShareFile = { shareExportFile(it) },
                                onNavigateTab = { tab ->
                                    if (tab == MainNavTab.WAN_TOOLS) settingsSubTab = 0
                                    currentTab = tab
                                },
                                onOpenWanSubTab = {
                                    settingsSubTab = 0
                                    currentTab = MainNavTab.WAN_TOOLS
                                },
                                onOpenAiHubSettings = {
                                    aiModeTab = 2
                                    currentTab = MainNavTab.AI_SOC
                                },
                                onSelectDevice = { ip -> openDeviceDetail(ip) },
                                onInstallApk = { apk -> installDownloadedApk(apk) },
                                onRequestBiometricGate = requestBiometricSimple,
                                onAnalyzeAlertWithAi = { alert ->
                                    vm.analyzeSpecificAlertWithAi(alert)
                                    aiModeTab = 1
                                    currentTab = MainNavTab.AI_SOC
                                }
                            )
                            MainNavTab.WAN_TOOLS -> SettingsAndToolsContainer(
                                vm = vm,
                                subTab = settingsSubTab,
                                onSelectSubTab = { settingsSubTab = it },
                                onShareFile = { shareExportFile(it) },
                                onOpenAiHubSettings = {
                                    aiModeTab = 2
                                    currentTab = MainNavTab.AI_SOC
                                }
                            )
                        }
                    }
                }

                if (!imeVisible) {
                    Box(modifier = Modifier.align(Alignment.BottomCenter)) {
                        HyperCapsuleBottomBar(
                            selectedTab = currentTab,
                            unackedAlerts = unackedAlerts,
                            onSelect = { currentTab = it }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun LiveIslandHeaderBar(
    vm: MainViewModel,
    currentTab: MainNavTab,
    vpnActive: Boolean,
    collectorActive: Boolean,
    aiAutoActive: Boolean,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit
) {
    val trafficHistory by vm.repo.trafficHistory.collectAsStateWithLifecycle()
    val latest = trafficHistory.lastOrNull()
    HyperIslandHeader(
        title = when (currentTab) {
            MainNavTab.AI_SOC -> "NetSentinel AI"
            MainNavTab.BROWSER -> "Trình duyệt Quản trị AI"
            MainNavTab.DEVICES -> "Thiết bị & Router"
            MainNavTab.DASHBOARD -> "Giám sát & Bảo vệ"
            MainNavTab.WAN_TOOLS -> "Tùy chỉnh & Công cụ"
        },
        subtitle = when (currentTab) {
            MainNavTab.AI_SOC -> "AI toàn quyền tự kiểm tra, cấu hình & xử lý mạng"
            MainNavTab.BROWSER -> "Cấu hình Router • Modem • Camera với Trợ lý AI"
            MainNavTab.DEVICES -> "Thiết bị LAN • Router Vault • Sóng Wi-Fi"
            MainNavTab.DASHBOARD -> "Tổng quan NOC • Gói tin DPI • Tường lửa & IDS"
            MainNavTab.WAN_TOOLS -> "Đường truyền WAN • Tốc độ • Công cụ Kỹ sư IT"
        },
        vpnActive = vpnActive,
        collectorActive = collectorActive,
        aiAutoActive = aiAutoActive,
        rxBytesSec = latest?.rxBytesPerSec ?: 0L,
        txBytesSec = latest?.txBytesPerSec ?: 0L,
        darkTheme = darkTheme,
        onToggleTheme = onToggleTheme
    )
}

@Composable
private fun MonitorCenterContainer(
    vm: MainViewModel,
    subTab: Int,
    unackedAlerts: Int,
    onSelectSubTab: (Int) -> Unit,
    onToggleVpnRequest: () -> Unit,
    onShareFile: (String) -> Unit,
    onNavigateTab: (MainNavTab) -> Unit,
    onOpenWanSubTab: () -> Unit,
    onOpenAiHubSettings: () -> Unit,
    onSelectDevice: (String) -> Unit,
    onInstallApk: (File) -> Unit,
    onRequestBiometricGate: (reason: String, onAuthenticated: () -> Unit) -> Unit,
    onAnalyzeAlertWithAi: (com.lanwan.sentinel.model.SecurityAlert) -> Unit,
    onToggleVpnModeRequest: (VpnInspectionMode) -> Unit = { _ -> onToggleVpnRequest() }
) {
    val activeSub = subTab.coerceIn(0, 3)
    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            HyperSinglePillTabs(
                tabs = listOf(
                    "Tổng quan NOC",
                    "Gói tin DPI",
                    "Firewall & DLP",
                    if (unackedAlerts > 0) "IDS ($unackedAlerts)" else "Cảnh báo IDS"
                ),
                selectedIndex = activeSub,
                onSelect = onSelectSubTab,
                scrollable = true
            )
        }
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (activeSub == 0) {
                DashboardScreen(
                    vm = vm,
                    onToggleVpnRequest = onToggleVpnRequest,
                    onShareFile = onShareFile,
                    onNavigateTab = onNavigateTab,
                    onOpenWanSubTab = onOpenWanSubTab,
                    onOpenAiHubSettings = onOpenAiHubSettings,
                    onSelectDevice = onSelectDevice,
                    onInstallApk = onInstallApk,
                    onRequestBiometricGate = onRequestBiometricGate,
                    onAnalyzeAlertWithAi = onAnalyzeAlertWithAi,
                    onOpenPacketsSubTab = { onSelectSubTab(3) },
                    onToggleVpnModeRequest = onToggleVpnModeRequest,
                    onOpenModemBrowser = { _ -> onNavigateTab(MainNavTab.BROWSER) }
                )
            } else {
                PacketDpiScreen(
                    vm = vm,
                    onToggleVpnRequest = onToggleVpnRequest,
                    onShareFile = onShareFile,
                    onAnalyzeAlertWithAi = onAnalyzeAlertWithAi,
                    selectedSubTab = activeSub - 1
                )
            }
        }
    }
}

@Composable
private fun SettingsAndToolsContainer(
    vm: MainViewModel,
    subTab: Int,
    onSelectSubTab: (Int) -> Unit,
    onShareFile: (String) -> Unit,
    onOpenAiHubSettings: () -> Unit
) {
    val activeSub = subTab.coerceIn(0, 1)
    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            HyperSinglePillTabs(
                tabs = listOf("WAN / Tốc độ", "Công cụ IT"),
                selectedIndex = activeSub,
                onSelect = onSelectSubTab
            )
        }
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (activeSub == 0) {
                WanSecurityScreen(
                    vm = vm,
                    onShareFile = onShareFile,
                    onOpenAiHubSettings = onOpenAiHubSettings
                )
            } else {
                ToolboxScreen(vm = vm)
            }
        }
    }
}
