package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.vps.OtaUpdater
import com.lanwan.sentinel.engine.vps.VpsSyncClient
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Coordinates HTTPS VPS telemetry push, `/api/v1/sentinel/sync-bundle` ETag/304 reconciliation,
 * cross-site `fleetIocs` advisory vs opt-in auto-block handling, and signed APK OTA updates (**M21**).
 */
class FleetSyncOtaController(
    private val repo: SentinelRepository,
    private val scope: CoroutineScope,
    private val profileCoordinator: ProfileLifecycleCoordinator,
    private val recomputeCorrelationOffMain: suspend (Long) -> CorrelationReport = { ep ->
        withContext(Dispatchers.Default) { repo.recomputeCorrelation(expectedEpoch = ep) }
    },
    private val postToast: (String) -> Unit = {},
    private val syncBundlePuller: suspend (VpsSyncConfig, Int, String) -> VpsSyncClient.SyncBundleResult = { cfg, rev, et ->
        VpsSyncClient.pullSyncBundle(cfg, rev, et)
    },
    private val otaUpdateChecker: suspend (String) -> OtaUpdater.UpdateCheckResult = { url ->
        OtaUpdater.checkForUpdate(url)
    },
    private val otaApkDownloader: suspend (OtaUpdateInfo, (Float) -> Unit) -> Result<File> = { _, _ ->
        Result.failure(UnsupportedOperationException("Android Context required for APK download"))
    },
    private val apkSigningVerifier: (File) -> Result<Unit> = { Result.success(Unit) },
    private val currentVersionCodeProvider: () -> Int = { BuildConfig.VERSION_CODE }
) {
    private val _vpsBusy = MutableStateFlow(false)
    val vpsBusy: StateFlow<Boolean> = _vpsBusy.asStateFlow()

    private val _vpsStatusNote = MutableStateFlow("")
    val vpsStatusNote: StateFlow<String> = _vpsStatusNote.asStateFlow()

    private val _lastSyncEtag = MutableStateFlow("")
    val lastSyncEtag: StateFlow<String> = _lastSyncEtag.asStateFlow()

    private val _otaUpdateInfo = MutableStateFlow<OtaUpdateInfo?>(null)
    val otaUpdateInfo: StateFlow<OtaUpdateInfo?> = _otaUpdateInfo.asStateFlow()

    private val _otaStatus = MutableStateFlow("Cập nhật Online qua soc.tuannguyenminh.com")
    val otaStatus: StateFlow<String> = _otaStatus.asStateFlow()

    private val _otaBusy = MutableStateFlow(false)
    val otaBusy: StateFlow<Boolean> = _otaBusy.asStateFlow()

    private val _otaChecking = MutableStateFlow(false)
    val otaChecking: StateFlow<Boolean> = _otaChecking.asStateFlow()

    private val _otaDownloading = MutableStateFlow(false)
    val otaDownloading: StateFlow<Boolean> = _otaDownloading.asStateFlow()

    private val _otaDownloadProgress = MutableStateFlow(0f)
    val otaDownloadProgress: StateFlow<Float> = _otaDownloadProgress.asStateFlow()

    val fleetIocs: StateFlow<List<FleetIocNotice>> = repo.fleetIocs
    val autoBlockFleetIocs: StateFlow<Boolean> = repo.autoBlockFleetIocs

    private var vpsJob: Job? = null
    private var otaJob: Job? = null

    fun setOtaUpdateInfoForTest(info: OtaUpdateInfo?) {
        _otaUpdateInfo.value = info
    }

    fun cancelForProfileTransition(callerJob: Job?) {
        if (!vpsJob.isOrContainsJob(callerJob)) {
            vpsJob?.cancel(); vpsJob = null; _vpsBusy.value = false
        }
    }

    fun onCleared() {
        vpsJob?.cancel()
        otaJob?.cancel()
    }

    fun saveVpsSettings(baseUrl: String, token: String, agentName: String, autoSync: Boolean): Boolean {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL VPS Sync")
        if (!check.ok) {
            _vpsStatusNote.value = check.error; postToast(check.error); return false
        }
        val tokCheck = SecurityConfigValidator.validateVpsToken(token.trim())
        if (!tokCheck.ok) {
            _vpsStatusNote.value = tokCheck.error; postToast(tokCheck.error); return false
        }
        val curr = repo.vpsConfig.value
        val nextBaseUrl = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val prevBaseUrl = SecurityConfigValidator.normalizeBaseUrl(curr.baseUrl)
        val urlChanged = !nextBaseUrl.equals(prevBaseUrl, ignoreCase = true)
        val saved = repo.updateVpsConfig(
            curr.copy(
                baseUrl = nextBaseUrl,
                apiToken = token.trim(),
                agentName = agentName.trim().ifBlank { "Android-SOC-Admin" },
                autoSyncOnWatchdog = autoSync
            )
        )
        if (!saved) {
            val err = "Lỗi lưu VPS vào Keystore: ${repo.vault.lastVaultError ?: "không thể mã hóa"}"
            _vpsStatusNote.value = err; postToast(err); return false
        }
        if (urlChanged) {
            _lastSyncEtag.value = ""
            repo.updateFleetIocs(repo.fleetIocs.value, syncRevision = 0L)
        }
        _vpsStatusNote.value = "Đã lưu cấu hình VPS vào Android Keystore (vps-sync.enc)"
        postToast("Đã lưu cấu hình đồng bộ VPS an toàn")
        return true
    }

    fun testVpsHealth(baseUrl: String, token: String, agentName: String, autoSync: Boolean) {
        if (_vpsBusy.value) return
        if (!saveVpsSettings(baseUrl, token, agentName, autoSync)) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _vpsBusy.value = true
            try {
                _vpsStatusNote.value = "Đang kiểm tra kết nối HTTPS tới ${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}..."
                val res = VpsSyncClient.testHealth(repo.vpsConfig.value)
                _vpsStatusNote.value = res.message
                postToast(res.message)
            } finally {
                if (vpsJob === currentCoroutineContext()[Job]) _vpsBusy.value = false
            }
        }
        vpsJob?.cancel(); vpsJob = newJob; newJob.start()
    }

    fun syncTelemetryToVpsNow() {
        if (_vpsBusy.value) return
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _vpsBusy.value = true
            try {
                val cfg = repo.vpsConfig.value
                val corr = recomputeCorrelationOffMain(epoch)
                if (epoch != repo.currentProfileEpoch()) return@launchProfileJob
                _vpsStatusNote.value = "Đang đẩy snapshot mã hóa đường truyền (đã ẩn mật khẩu) lên ${cfg.baseUrl}..."
                val res = VpsSyncClient.pushRedactedTelemetry(
                    config = cfg,
                    siteName = repo.activeSite()?.name.orEmpty(),
                    localNet = repo.localNetwork.value,
                    wan = repo.wanTelemetry.value,
                    correlation = corr,
                    devices = repo.devices.value,
                    alerts = repo.alerts.value,
                    wifiScan = repo.wifiScan.value,
                    networkProfileId = repo.activeProfileId.value,
                    networkKey = repo.currentNetworkKey.value
                )
                val latestVps = repo.vpsConfig.value
                if (MainViewModel.canCommitPostAwaitVpsConfig(latestVps)) {
                    repo.updateVpsConfig(latestVps.copy(lastSyncMs = System.currentTimeMillis(), lastSyncStatus = res.message))
                }
                if (epoch == repo.currentProfileEpoch()) {
                    _vpsStatusNote.value = res.message
                    postToast(res.message)
                }
            } finally {
                if (vpsJob === currentCoroutineContext()[Job]) _vpsBusy.value = false
            }
        }
        vpsJob?.cancel(); vpsJob = newJob; newJob.start()
    }

    fun pullFirewallPolicyFromVps() {
        pullSyncBundleFromVps()
    }

    fun pullSyncBundleFromVps() {
        if (_vpsBusy.value) return
        val newJob = profileCoordinator.launchProfileJob(CoroutineStart.LAZY) { epoch ->
            _vpsBusy.value = true
            try {
                val res = pullSyncBundleInternal(epoch)
                if (epoch == repo.currentProfileEpoch()) {
                    _vpsStatusNote.value = res.message
                    postToast(res.message)
                }
            } finally {
                if (vpsJob === currentCoroutineContext()[Job]) _vpsBusy.value = false
            }
        }
        vpsJob?.cancel(); vpsJob = newJob; newJob.start()
    }

    /**
     * Authoritatively reconciles `origin == "VPS"` rules, handles `304 Not Modified`,
     * and applies User Decision on `fleetIocs` (strictly advisory IDS alerts unless `autoBlockFleetIocs == true`).
     */
    suspend fun pullSyncBundleInternal(expectedEpoch: Long): VpsSyncClient.SyncBundleResult {
        val cfg = repo.vpsConfig.value
        val sinceRev = repo.currentVpsSyncRevision().toInt().coerceAtLeast(0)
        val res = syncBundlePuller(cfg, sinceRev, _lastSyncEtag.value)
        if (!res.ok) return res
        if (res.notModified) {
            if (res.etag.isNotBlank()) _lastSyncEtag.value = res.etag
            return res
        }
        if (expectedEpoch != repo.currentProfileEpoch()) return res

        if (res.etag.isNotBlank()) {
            _lastSyncEtag.value = res.etag
        } else if (res.notModified.not()) {
            _lastSyncEtag.value = ""
        }
        reconcileSyncBundle(
            repo = repo,
            res = res,
            expectedEpoch = expectedEpoch,
            currentVersionCode = currentVersionCodeProvider(),
            onOtaUpdate = { info ->
                _otaUpdateInfo.value = info
                _otaStatus.value = "Có bản cập nhật mới: v${info.versionName} (build ${info.versionCode})"
            }
        )
        return res
    }

    companion object {
        internal fun reconcileSyncBundle(
            repo: SentinelRepository,
            res: VpsSyncClient.SyncBundleResult,
            expectedEpoch: Long,
            currentVersionCode: Int = BuildConfig.VERSION_CODE,
            onOtaUpdate: (OtaUpdateInfo) -> Unit = {}
        ) {
            if (!res.ok || res.notModified || expectedEpoch != repo.currentProfileEpoch()) return
            repo.reconcileVpsRules(res.policies, expectedEpoch = expectedEpoch)

            val prevRev = repo.currentVpsSyncRevision()
            if (res.hasFleetIocs || res.fleetIocs.isNotEmpty()) {
                val autoBlock = repo.autoBlockFleetIocs.value
                val prevIds = repo.fleetIocs.value.map { it.id }.toSet()
                val currentRules = repo.rules.value
                val updatedIocs = res.fleetIocs.map { ioc ->
                    val alreadyBlocked = currentRules.any {
                        it.enabled && it.type == ioc.type && it.value.equals(ioc.value, ignoreCase = true)
                    }
                    ioc.copy(blockedLocally = autoBlock || alreadyBlocked)
                }
                repo.updateFleetIocs(updatedIocs, syncRevision = res.revision.toLong())

                for (ioc in updatedIocs) {
                    if (autoBlock) {
                        repo.addFirewallRule(
                            type = ioc.type,
                            value = ioc.value,
                            description = "[Fleet IOC] Chặn chéo chi nhánh (${ioc.siteCount} site)",
                            expectedEpoch = expectedEpoch,
                            origin = "VPS_IOC",
                            remotePolicyId = "ioc-${ioc.id}"
                        )
                    } else if (ioc.id !in prevIds) {
                        repo.addAlert(
                            severity = ioc.severity,
                            category = AlertCategory.ATTACK_INTRUSION,
                            title = "Fleet IOC chéo chi nhánh (${ioc.siteCount} site): ${ioc.value}",
                            detail = "VPS phát hiện mối nguy ${ioc.value} trên ${ioc.sites.joinToString(", ").ifBlank { "${ioc.siteCount} site" }} — bấm Chặn ngay nếu muốn áp dụng cục bộ.",
                            targetIp = if (ioc.type == RuleType.BLOCK_IP) ioc.value else "",
                            expectedEpoch = expectedEpoch
                        )
                    }
                }
            } else if (res.revision.toLong() > prevRev) {
                repo.updateFleetIocs(repo.fleetIocs.value, syncRevision = res.revision.toLong())
            }

            res.otaUpdateInfo?.let { info ->
                if (info.versionCode > currentVersionCode) {
                    onOtaUpdate(info)
                }
            }
        }
    }

    fun approveFleetIocBlock(iocId: String) {
        val epoch = repo.currentProfileEpoch()
        val ioc = repo.fleetIocs.value.firstOrNull { it.id == iocId } ?: run {
            postToast("Không tìm thấy Fleet IOC '$iocId'")
            return
        }
        val added = repo.addFirewallRule(
            type = ioc.type,
            value = ioc.value,
            description = "[Duyệt 1 chạm Fleet IOC] ${ioc.value} (${ioc.siteCount} site)",
            expectedEpoch = epoch,
            origin = "VPS_IOC",
            remotePolicyId = "ioc-${ioc.id}"
        )
        val updated = repo.fleetIocs.value.map {
            if (it.id == iocId) it.copy(blockedLocally = true) else it
        }
        repo.updateFleetIocs(updated)
        postToast(
            if (added) "Đã chặn ${ioc.value} (Fleet IOC) trên tường lửa DPI"
            else "Đã kích hoạt/ghi nhận chặn ${ioc.value}"
        )
    }

    fun setAutoBlockFleetIocs(enabled: Boolean) {
        repo.setAutoBlockFleetIocs(enabled)
        if (enabled) {
            val epoch = repo.currentProfileEpoch()
            val updated = repo.fleetIocs.value.map { ioc ->
                repo.addFirewallRule(
                    type = ioc.type,
                    value = ioc.value,
                    description = "[Tự động chặn Fleet IOC] (${ioc.siteCount} site)",
                    expectedEpoch = epoch,
                    origin = "VPS_IOC",
                    remotePolicyId = "ioc-${ioc.id}"
                )
                ioc.copy(blockedLocally = true)
            }
            repo.updateFleetIocs(updated)
        }
        postToast(
            if (enabled) "Đã bật Tự động chặn IOC chéo chi nhánh từ VPS"
            else "Đã chuyển Fleet IOC về chế độ cảnh báo (tự bấm Chặn từng mục)"
        )
    }

    fun checkOtaUpdate(silent: Boolean = false) {
        if (_otaBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _otaBusy.value = true
            _otaChecking.value = true
            try {
                repo.awaitHydrated()
                val url = repo.vpsConfig.value.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }
                val res = otaUpdateChecker(url)
                _otaStatus.value = res.statusMessage
                _otaUpdateInfo.value = if (res.hasUpdate) res.info else null
                if (!silent) postToast(res.statusMessage)
            } finally {
                if (otaJob === currentCoroutineContext()[Job]) {
                    _otaChecking.value = false
                    _otaBusy.value = false
                }
            }
        }
        otaJob?.cancel(); otaJob = newJob; newJob.start()
    }

    /**
     * M21: Verifies both SHA-256 checksum AND APK signing-certificate lineage before invoking [onReadyToInstall].
     */
    fun downloadAndInstallOta(
        onReadyToInstall: (File) -> Unit,
        onCompletedForTest: () -> Unit = {}
    ) {
        val info = _otaUpdateInfo.value ?: return
        if (_otaBusy.value) return
        val newJob = scope.launch(start = CoroutineStart.LAZY) {
            _otaBusy.value = true
            _otaDownloading.value = true
            _otaDownloadProgress.value = 0f
            try {
                _otaStatus.value = "Đang tải NetSentinel OS v${info.versionName} & xác thực SHA-256..."
                val res = otaApkDownloader(info) { pct -> _otaDownloadProgress.value = pct }
                res.fold(
                    onSuccess = { apkFile ->
                        val sigCheck = apkSigningVerifier(apkFile)
                        if (sigCheck.isFailure) {
                            runCatching { apkFile.delete() }
                            val msg = sigCheck.exceptionOrNull()?.message
                                ?: "Chữ ký APK OTA không khớp chứng chỉ gốc!"
                            _otaStatus.value = "Lỗi bảo mật OTA: $msg"
                            postToast(_otaStatus.value)
                        } else {
                            _otaStatus.value = "Tải xong & xác thực chữ ký hợp lệ — đang mở trình cài đặt..."
                            onReadyToInstall(apkFile)
                        }
                    },
                    onFailure = { err ->
                        _otaStatus.value = "Lỗi cập nhật OTA: ${err.message}"
                        postToast("Lỗi tải bản cập nhật: ${err.message}")
                    }
                )
            } finally {
                if (otaJob === currentCoroutineContext()[Job]) {
                    _otaDownloading.value = false
                    _otaBusy.value = false
                }
                onCompletedForTest()
            }
        }
        otaJob?.cancel(); otaJob = newJob; newJob.start()
    }

    suspend fun executeVpsCommandByAi(
        rawOp: String,
        canMutate: Boolean,
        epoch: Long = repo.currentProfileEpoch()
    ): Pair<Boolean, String> {
        val op = rawOp.trim().uppercase()
        val cfg = repo.vpsConfig.value
        return when (op) {
            "TEST_HEALTH", "HEALTH", "TEST" -> {
                val res = VpsSyncClient.testHealth(cfg)
                if (epoch == repo.currentProfileEpoch()) _vpsStatusNote.value = res.message
                res.ok to res.message
            }
            "PUSH_SNAPSHOT", "PUSH", "SYNC" -> {
                if (!canMutate) return false to "Chế độ Chỉ tư vấn: không tự đẩy snapshot lên VPS"
                val corr = recomputeCorrelationOffMain(epoch)
                val res = VpsSyncClient.pushRedactedTelemetry(
                    config = cfg, siteName = repo.activeSite()?.name.orEmpty(),
                    localNet = repo.localNetwork.value, wan = repo.wanTelemetry.value,
                    correlation = corr, devices = repo.devices.value, alerts = repo.alerts.value,
                    wifiScan = repo.wifiScan.value, networkProfileId = repo.activeProfileId.value,
                    networkKey = repo.currentNetworkKey.value
                )
                val latestVps = repo.vpsConfig.value
                if (MainViewModel.canCommitPostAwaitVpsConfig(latestVps)) {
                    repo.updateVpsConfig(latestVps.copy(lastSyncMs = System.currentTimeMillis(), lastSyncStatus = res.message))
                }
                if (epoch == repo.currentProfileEpoch()) _vpsStatusNote.value = res.message
                res.ok to res.message
            }
            "PULL_POLICY", "PULL", "SYNC_BUNDLE" -> {
                if (!canMutate) return false to "Chế độ Chỉ tư vấn: không tự kéo & áp dụng policy từ VPS"
                val res = pullSyncBundleInternal(epoch)
                if (epoch == repo.currentProfileEpoch()) _vpsStatusNote.value = res.message
                res.ok to res.message
            }
            "CHECK_OTA", "OTA" -> {
                val url = cfg.baseUrl.ifBlank { VpsSyncConfig.DEFAULT_VPS_URL }
                val res = otaUpdateChecker(url)
                _otaStatus.value = res.statusMessage
                _otaUpdateInfo.value = if (res.hasUpdate) res.info else null
                true to res.statusMessage
            }
            else -> false to "Lệnh APP_VPS_SYNC không hợp lệ: '$rawOp'"
        }
    }
}
