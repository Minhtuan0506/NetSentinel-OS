package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.lan.DeepNetworkForensicsEngine
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.wan.WanMonitorEngine
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference

/**
 * Owns NetworkProfile lifecycle, single-flight transition guard, monotonic `profileSwitchEpoch`
 * handling, replaceable profile-scoped `SupervisorJob`, and site/profile AI directives.
 */
class ProfileLifecycleCoordinator(
    @PublishedApi internal val repo: SentinelRepository,
    @PublishedApi internal val scope: CoroutineScope,
    private val readSnapshot: suspend () -> LocalNetworkSnapshot = { repo.localNetwork.value },
    private val fetchWanInfo: suspend () -> WanTelemetry = { WanMonitorEngine.fetchPublicWanInfo(WanTelemetry()) },
    private val probeGatewaySig: suspend (String) -> GatewayHardwareSignature? = { gw ->
        DeepNetworkForensicsEngine.probeGatewayHardwareSignature(gw)
    },
    private val verifyDnsIntegrity: suspend (String?) -> Pair<Boolean, String> = { dns ->
        WanMonitorEngine.verifyDnsIntegrity(dns)
    },
    private val postToast: (String) -> Unit = {},
    private val onCancelNotifications: () -> Unit = {},
    private val onResetVpnState: () -> Unit = {}
) {
    @PublishedApi internal val profileTransitionGuard = MainViewModel.ProfileTransitionGuard(repo.currentProfileEpoch())
    private val profileScopeLock = Any()

    @Volatile
    private var profileJob: CompletableJob = SupervisorJob(scope.coroutineContext[Job])

    @Volatile
    private var profileScope: CoroutineScope = CoroutineScope(scope.coroutineContext + profileJob)

    val profileMutationMutex = Mutex()
    private val refreshNetworkJobRef = AtomicReference<Job?>(null)
    private val networkChangeDebounceJobRef = AtomicReference<Job?>(null)
    private val autonomySwitchDebounceJobRef = AtomicReference<Job?>(null)

    var onTransitionCleanup: ((newSnap: LocalNetworkSnapshot, cancelLanScan: Boolean, cancelFullSweep: Boolean, callerJob: Job?) -> Unit)? = null
    var onInitDefaultSlaTargets: ((snap: LocalNetworkSnapshot, forceReplaceDefaults: Boolean, expectedEpoch: Long) -> Unit)? = null
    var onScanWifiSpectrum: (() -> Unit)? = null
    var onStartLanDiscovery: (() -> Unit)? = null
    var isScanningLanOrSweep: () -> Boolean = { false }
    var onResetBrowserUrlToDefault: (() -> Unit)? = null
    var onResolveDefaultBrowserUrl: (suspend (gatewayIp: String, onlyIfPlaceholder: Boolean) -> Unit)? = null
    var onNetworkSwitchedForAutonomy: (() -> Unit)? = null

    suspend fun awaitPendingNetworkRefresh(timeoutMs: Long = 8_000L) {
        val debounce = networkChangeDebounceJobRef.get()
        if (debounce != null && debounce.isActive) {
            withTimeoutOrNull(timeoutMs) { debounce.join() }
        }
        val refresh = refreshNetworkJobRef.get()
        if (refresh != null && refresh.isActive) {
            withTimeoutOrNull(timeoutMs) { refresh.join() }
        }
    }

    internal fun scheduleAutonomyNetworkSwitchTrigger() {
        if (!repo.aiAutoObserver.value.enabled) return
        val callback = onNetworkSwitchedForAutonomy ?: return
        val targetProfileId = repo.activeProfileId.value
        val targetEpoch = repo.currentProfileEpoch()
        val next = scope.launch {
            delay(AUTONOMY_NETWORK_SWITCH_DEBOUNCE_MS)
            if (repo.aiAutoObserver.value.enabled &&
                repo.activeProfileId.value == targetProfileId &&
                repo.currentProfileEpoch() == targetEpoch
            ) {
                callback()
            }
        }
        autonomySwitchDebounceJobRef.getAndSet(next)?.cancel()
    }

    fun startExternalProfileObserver() {
        scope.launch {
            repo.activeProfileId.collect {
                val curEpoch = repo.currentProfileEpoch()
                if (profileTransitionGuard.tryClaimExternalTransition(curEpoch)) {
                    handleProfileTransition(
                        newSnap = repo.localNetwork.value,
                        cancelLanScan = true,
                        cancelFullSweep = true
                    )
                    scheduleAutonomyNetworkSwitchTrigger()
                }
            }
        }
    }

    fun launchProfileJob(
        start: kotlinx.coroutines.CoroutineStart = kotlinx.coroutines.CoroutineStart.DEFAULT,
        block: suspend CoroutineScope.(epoch: Long) -> Unit
    ): Job {
        val (scoped, epoch) = synchronized(profileScopeLock) {
            profileScope to repo.currentProfileEpoch()
        }
        return scoped.launch(start = start) {
            block(epoch)
        }
    }

    fun resetProfileScope(excludeJob: Job? = null) {
        val oldJob: CompletableJob
        synchronized(profileScopeLock) {
            oldJob = profileJob
            val nextJob = SupervisorJob(scope.coroutineContext[Job])
            profileJob = nextJob
            profileScope = CoroutineScope(scope.coroutineContext + nextJob)
        }
        MainViewModel.cancelOrCompleteJobTree(oldJob, excludeJob)
    }

    internal inline fun <T> runLocalProfileMutation(block: () -> T): T =
        profileTransitionGuard.withLocalMutation(
            currentEpochProvider = { repo.currentProfileEpoch() },
            onDeferredExternalTransition = {
                scope.launch {
                    val curEpoch = repo.currentProfileEpoch()
                    if (profileTransitionGuard.tryClaimExternalTransition(curEpoch)) {
                        handleProfileTransition(
                            newSnap = repo.localNetwork.value,
                            cancelLanScan = true,
                            cancelFullSweep = true
                        )
                    }
                }
            },
            block = block
        )

    fun getGuardForTest(): MainViewModel.ProfileTransitionGuard = profileTransitionGuard

    fun scheduleNetworkReconcile() {
        val next = scope.launch {
            delay(1_200L)
            refreshNetworkAndWan(autoScanIfSwitched = true)
        }
        networkChangeDebounceJobRef.getAndSet(next)?.cancel()
    }

    fun cancelNonExcludedRefreshJobs(callerJob: Job?) {
        val prevRefresh = refreshNetworkJobRef.get()
        if (!prevRefresh.isOrContainsJob(callerJob)) {
            if (refreshNetworkJobRef.compareAndSet(prevRefresh, null)) prevRefresh?.cancel()
        }
        val prevDebounce = networkChangeDebounceJobRef.get()
        if (!prevDebounce.isOrContainsJob(callerJob)) {
            if (networkChangeDebounceJobRef.compareAndSet(prevDebounce, null)) prevDebounce?.cancel()
        }
        val prevAutonomyDebounce = autonomySwitchDebounceJobRef.get()
        if (!prevAutonomyDebounce.isOrContainsJob(callerJob)) {
            if (autonomySwitchDebounceJobRef.compareAndSet(prevAutonomyDebounce, null)) prevAutonomyDebounce?.cancel()
        }
    }

    /**
     * Cancels all in-flight scans/tools from the previous profile without self-cancelling [callerJob],
     * recreates [profileScope], clears transient coordinator states, resets notifications & VPN flow map,
     * and probes HTTPS-443 before HTTP-80 for the default admin browser URL (**M20**).
     */
    fun handleProfileTransition(
        newSnap: LocalNetworkSnapshot,
        cancelLanScan: Boolean = true,
        cancelFullSweep: Boolean = true,
        cancelRefreshJob: Boolean = false,
        callerJob: Job? = null
    ) {
        profileTransitionGuard.markEpochHandled(repo.currentProfileEpoch())
        resetProfileScope(excludeJob = callerJob)

        if (cancelRefreshJob) {
            cancelNonExcludedRefreshJobs(callerJob)
        }
        onResetBrowserUrlToDefault?.invoke()
        onTransitionCleanup?.invoke(newSnap, cancelLanScan, cancelFullSweep, callerJob)

        if (newSnap.isConnected && !newSnap.transportType.equals("CELLULAR", ignoreCase = true) && newSnap.gatewayIp.isNotBlank()) {
            launchProfileJob {
                onResolveDefaultBrowserUrl?.invoke(newSnap.gatewayIp, false)
            }
        }
        onCancelNotifications()
        if (repo.vpnRunning.value) {
            onResetVpnState()
        }
    }

    fun refreshNetworkAndWan(autoScanIfSwitched: Boolean = false) {
        val next = scope.launch {
            val myJob = currentCoroutineContext()[Job]
            val snap = withContext(Dispatchers.IO) { readSnapshot() }
            repo.awaitHydrated()
            val switched = runLocalProfileMutation {
                val didSwitch = repo.updateLocalNetwork(snap)
                if (didSwitch) {
                    handleProfileTransition(snap, callerJob = myJob)
                }
                didSwitch
            }
            if (switched) {
                val profName = repo.activeProfile()?.name ?: NetworkContextManager.describeNetworkLabel(snap)
                postToast("Đã chuyển Profile mạng: $profName — tách riêng dữ liệu mạng cũ")
                onScanWifiSpectrum?.invoke()
            } else {
                if (snap.gatewayIp.isNotBlank() && !snap.transportType.equals("CELLULAR", ignoreCase = true)) {
                    launchProfileJob {
                        onResolveDefaultBrowserUrl?.invoke(snap.gatewayIp, true)
                    }
                }
                if (repo.wifiScan.value.accessPoints.isEmpty()) {
                    onScanWifiSpectrum?.invoke()
                }
            }
            var epoch = repo.currentProfileEpoch()
            onInitDefaultSlaTargets?.invoke(snap, switched, epoch)

            if (snap.isConnected) {
                val (updatedWan, gwSig) = coroutineScope {
                    val wanJob = async { fetchWanInfo() }
                    val gwJob = async {
                        if (!snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                            probeGatewaySig(snap.gatewayIp)
                        } else null
                    }
                    wanJob.await() to gwJob.await()
                }
                val hwWanSwitched = runLocalProfileMutation {
                    val didSwitch = repo.reconcileActiveProfileWithHardwareAndWan(gwSig, updatedWan, snap, expectedEpoch = epoch)
                    if (didSwitch) {
                        handleProfileTransition(snap, callerJob = myJob)
                    }
                    didSwitch
                }
                if (hwWanSwitched) {
                    epoch = repo.currentProfileEpoch()
                    onInitDefaultSlaTargets?.invoke(snap, true, epoch)
                    val profName = repo.activeProfile()?.name ?: NetworkContextManager.describeNetworkLabel(snap)
                    val hwTag = gwSig?.friendlyRouterLabel?.takeIf { it.isNotBlank() } ?: updatedWan.isp
                    postToast("Tự nhận diện mạng khác ($hwTag) → Profile: $profName")
                    onScanWifiSpectrum?.invoke()
                }
                val (ok, note) = verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                    it.copy(dnsIntegrityOk = ok, dnsIntegrityNote = note)
                }
                if (!ok && epoch == repo.currentProfileEpoch()) {
                    repo.addAlert(
                        severity = AlertSeverity.HIGH,
                        category = AlertCategory.DNS_TUNNEL,
                        title = "Cảnh báo bất thường DNS / DNS Hijack",
                        detail = note,
                        expectedEpoch = epoch
                    )
                }
                if ((switched || hwWanSwitched) &&
                    autoScanIfSwitched &&
                    !snap.transportType.equals("CELLULAR", ignoreCase = true) &&
                    !isScanningLanOrSweep()
                ) {
                    onStartLanDiscovery?.invoke()
                }
                if (switched || hwWanSwitched) {
                    scheduleAutonomyNetworkSwitchTrigger()
                }
            } else if (switched) {
                scheduleAutonomyNetworkSwitchTrigger()
            }
        }
        refreshNetworkJobRef.getAndSet(next)?.cancel()
    }

    suspend fun switchNetworkProfileInternal(
        profileId: String,
        callerJob: Job? = null
    ): NetworkProfile? = profileMutationMutex.withLock {
        val snap = withContext(Dispatchers.IO) { readSnapshot() }
        val prevProfileId = repo.activeProfileId.value
        cancelNonExcludedRefreshJobs(callerJob)
        val (switched, epoch) = runLocalProfileMutation {
            val res = repo.switchToProfile(profileId) ?: return@runLocalProfileMutation (null to repo.currentProfileEpoch())
            val ep = repo.currentProfileEpoch()
            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = callerJob)
            res to ep
        }
        if (switched == null) return@withLock null
        val matchesLiveNetwork = snap.isConnected && (
            (switched.networkKey.isNotBlank() && switched.networkKey == NetworkContextManager.computeNetworkKey(snap)) ||
                NetworkContextManager.scoreProfileMatch(switched, snap) >= 50
            )
        if (matchesLiveNetwork) {
            onInitDefaultSlaTargets?.invoke(snap, true, epoch)
            onScanWifiSpectrum?.invoke()
        }
        if (switched.id != prevProfileId) {
            scheduleAutonomyNetworkSwitchTrigger()
        }
        switched
    }

    fun switchNetworkProfile(profileId: String) {
        scope.launch {
            val switched = switchNetworkProfileInternal(profileId, callerJob = currentCoroutineContext()[Job])
                ?: return@launch
            postToast("Đã chuyển sang Profile: ${switched.name} (${switched.devices.size} thiết bị • ${switched.alerts.size} cảnh báo)")
        }
    }

    fun createFreshNetworkProfile(name: String, bindCurrentNetwork: Boolean = true) {
        scope.launch {
            val created = profileMutationMutex.withLock {
                refreshNetworkJobRef.getAndSet(null)?.cancel()
                networkChangeDebounceJobRef.getAndSet(null)?.cancel()
                val snap = withContext(Dispatchers.IO) { readSnapshot() }
                val newProfile = runLocalProfileMutation {
                    val createdProfile = repo.createNewProfile(name, bindCurrentNetwork, liveSnapshot = snap)
                    val caller = currentCoroutineContext()[Job]
                    handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                    createdProfile
                }
                if (bindCurrentNetwork && snap.isConnected) {
                    val epoch0 = repo.currentProfileEpoch()
                    onInitDefaultSlaTargets?.invoke(snap, true, epoch0)
                    onScanWifiSpectrum?.invoke()
                    val freshJob = scope.launch {
                        var epoch = epoch0
                        val (freshWan, gwSig) = coroutineScope {
                            val wanJob = async { fetchWanInfo() }
                            val gwJob = async {
                                if (!snap.transportType.equals("CELLULAR", ignoreCase = true) && snap.gatewayIp.isNotBlank()) {
                                    probeGatewaySig(snap.gatewayIp)
                                } else null
                            }
                            wanJob.await() to gwJob.await()
                        }
                        if (epoch != repo.currentProfileEpoch()) return@launch
                        val hwWanSwitched = runLocalProfileMutation {
                            val didSwitch = repo.reconcileActiveProfileWithHardwareAndWan(gwSig, freshWan, snap, expectedEpoch = epoch)
                            if (didSwitch) {
                                handleProfileTransition(snap, cancelRefreshJob = false, callerJob = currentCoroutineContext()[Job])
                            }
                            didSwitch
                        }
                        if (hwWanSwitched) {
                            epoch = repo.currentProfileEpoch()
                            onInitDefaultSlaTargets?.invoke(snap, true, epoch)
                            onScanWifiSpectrum?.invoke()
                        }
                        val (ok, note) = verifyDnsIntegrity(snap.dnsServers.firstOrNull())
                        if (epoch != repo.currentProfileEpoch()) return@launch
                        repo.updateWanTelemetryTransform(expectedEpoch = epoch) {
                            it.copy(dnsIntegrityOk = ok, dnsIntegrityNote = note)
                        }
                        if (!ok && epoch == repo.currentProfileEpoch()) {
                            repo.addAlert(
                                severity = AlertSeverity.HIGH,
                                category = AlertCategory.DNS_TUNNEL,
                                title = "Cảnh báo bất thường DNS / DNS Hijack",
                                detail = note,
                                expectedEpoch = epoch
                            )
                        }
                    }
                    refreshNetworkJobRef.getAndSet(freshJob)?.cancel()
                }
                newProfile
            }
            postToast("Đã tạo Profile mới sạch trắng: ${created.name}")
        }
    }

    fun renameNetworkProfile(profileId: String, newName: String) {
        if (repo.renameProfile(profileId, newName)) {
            postToast("Đã đổi tên Profile thành '${newName.trim()}'")
        }
    }

    fun deleteNetworkProfile(profileId: String) {
        scope.launch {
            val deleted = profileMutationMutex.withLock {
                val snap = withContext(Dispatchers.IO) { readSnapshot() }
                val wasActive = repo.activeProfileId.value == profileId
                runLocalProfileMutation {
                    val deletedOk = repo.deleteProfile(profileId)
                    if (deletedOk && wasActive) {
                        val epoch = repo.currentProfileEpoch()
                        handleProfileTransition(snap, cancelRefreshJob = true, callerJob = currentCoroutineContext()[Job])
                        onInitDefaultSlaTargets?.invoke(snap, true, epoch)
                        scheduleAutonomyNetworkSwitchTrigger()
                    }
                    deletedOk
                }
            }
            if (deleted) {
                postToast("Đã xóa Profile Mạng khỏi bộ nhớ")
            }
        }
    }

    fun bindCurrentNetworkToProfile(profileId: String) {
        scope.launch {
            val bound = profileMutationMutex.withLock {
                val prevProfileId = repo.activeProfileId.value
                val prevEpoch = repo.currentProfileEpoch()
                runLocalProfileMutation {
                    val boundProfile = repo.bindCurrentNetworkToProfile(profileId)
                    if (boundProfile != null) {
                        val snap = repo.localNetwork.value
                        val epochNow = repo.currentProfileEpoch()
                        if (repo.activeProfileId.value != prevProfileId || epochNow != prevEpoch) {
                            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = currentCoroutineContext()[Job])
                            onInitDefaultSlaTargets?.invoke(snap, true, epochNow)
                            scheduleAutonomyNetworkSwitchTrigger()
                        }
                    }
                    boundProfile
                }
            }
            if (bound != null) {
                postToast("Đã gắn mạng hiện tại vào Profile '${bound.name}'")
            } else {
                postToast("Cần kết nối mạng trước khi gắn vào Profile")
            }
        }
    }

    fun setAutoProfileSwitch(enabled: Boolean) {
        repo.setAutoProfileSwitch(enabled)
        postToast(
            if (enabled) "Đã bật tự động chuyển Profile khi đổi mạng"
            else "Đã tắt tự động chuyển — giữ nguyên Profile bạn chọn"
        )
    }

    fun setAppExperienceMode(mode: AppExperienceMode) {
        repo.setAppMode(mode)
        postToast(
            if (mode == AppExperienceMode.SIMPLE) "Đã chuyển sang Giao diện Phổ thông (Đơn giản)"
            else "Đã mở Chế độ Kỹ sư IT (Đầy đủ 5 tab chuyên sâu)"
        )
    }

    fun resetCurrentNetworkWorkspace() {
        scope.launch {
            profileMutationMutex.withLock {
                val snap = withContext(Dispatchers.IO) { readSnapshot() }
                val epoch = runLocalProfileMutation {
                    repo.resetCurrentNetworkData()
                    val caller = currentCoroutineContext()[Job]
                    handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                    if (repo.updateLocalNetwork(snap)) {
                        handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                    }
                    repo.currentProfileEpoch()
                }
                onInitDefaultSlaTargets?.invoke(snap, true, epoch)
                onScanWifiSpectrum?.invoke()
                refreshNetworkAndWan(autoScanIfSwitched = false)
            }
            postToast("Đã làm sạch toàn bộ dữ liệu của Profile hiện tại — sẵn sàng quét mới!")
        }
    }

    suspend fun manageProfileByAi(
        rawSpec: String,
        epoch: Long,
        canMutate: Boolean,
        stampCmd: (AiAppCommand, Long) -> AiAppCommand
    ): Triple<Boolean, String, String> {
        val clean = rawSpec.trim()
        val up = clean.uppercase()
        if (up == "LIST" || clean.isBlank()) {
            val activeId = repo.activeProfileId.value
            val txt = buildString {
                appendLine("Danh sách Network Profile (${repo.networkProfiles.value.size}):")
                repo.networkProfiles.value.forEach { p ->
                    val marker = if (p.id == activeId) " [ĐANG DÙNG]" else ""
                    appendLine("- ${p.name} (id=${p.id})$marker | key=${p.networkKey.ifBlank { "-" }} | thiết bị=${p.devices.size} | cảnh báo=${p.alerts.size}")
                }
            }.trim()
            return Triple(true, txt, "")
        }
        if (up.startsWith("DELETE") || up.startsWith("RESET")) {
            val targetEnum = if (up.startsWith("DELETE")) AiAppCommandTarget.PROFILE_DELETE else AiAppCommandTarget.PROFILE_RESET_DATA
            val payloadArg = clean.substringAfter(":", "").trim()
            val queued = stampCmd(
                AiAppCommand(
                    id = "cmd-${UUID.randomUUID().toString().take(8)}",
                    target = targetEnum,
                    action = if (up.startsWith("DELETE")) "DELETE" else "RESET",
                    payload = payloadArg,
                    description = if (targetEnum == AiAppCommandTarget.PROFILE_DELETE) "Xóa Network Profile '$payloadArg'" else "Xóa sạch dữ liệu mạng của Profile hiện tại",
                    rollbackHint = "Không thể tự khôi phục sau khi xóa",
                    riskLevel = CommandRiskLevel.HIGH_IMPACT,
                    requiresExplicitConfirm = true,
                    safetyReason = "Thao tác xóa/reset Profile bắt buộc người dùng bấm xác nhận."
                ),
                epoch
            )
            repo.enqueuePendingHighRiskCommand(queued, expectedEpoch = epoch)
            return Triple(false, "Thao tác '${targetEnum.labelVi}' có rủi ro cao — đã đưa vào cổng chờ xác nhận!", "")
        }
        if (!canMutate) {
            return Triple(false, "Chế độ Chỉ tư vấn: không tự thay đổi Network Profile", "")
        }
        val caller = currentCoroutineContext()[Job]
        return profileMutationMutex.withLock {
            when {
                up.startsWith("SWITCH:") -> {
                    val query = clean.substringAfter(":").trim()
                    val target = repo.networkProfiles.value.firstOrNull {
                        it.id == query || it.name.equals(query, ignoreCase = true)
                    } ?: return@withLock Triple(false, "Không tìm thấy Profile '$query'", "")
                    val prevId = repo.activeProfileId.value
                    val snap = withContext(Dispatchers.IO) { readSnapshot() }
                    runLocalProfileMutation {
                        val switched = repo.switchToProfile(target.id)
                            ?: return@runLocalProfileMutation Triple(false, "Không thể chuyển sang Profile '$query'", "")
                        val nextEpoch = repo.currentProfileEpoch()
                        withContext(Dispatchers.Main.immediate) {
                            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                            onInitDefaultSlaTargets?.invoke(snap, true, nextEpoch)
                        }
                        Triple(true, "Đã chuyển sang Profile '${switched.name}' (${switched.devices.size} thiết bị).", if (prevId.isNotBlank()) "PROFILE_SWITCH:$prevId" else "")
                    }
                }
                up.startsWith("CREATE:") -> {
                    val name = clean.substringAfter(":").trim().ifBlank { "Profile AI mới" }
                    val prevId = repo.activeProfileId.value
                    val snap = withContext(Dispatchers.IO) { readSnapshot() }
                    runLocalProfileMutation {
                        val created = repo.createNewProfile(name, bindCurrentNetwork = true, liveSnapshot = snap)
                        val nextEpoch = repo.currentProfileEpoch()
                        withContext(Dispatchers.Main.immediate) {
                            handleProfileTransition(snap, cancelRefreshJob = true, callerJob = caller)
                            onInitDefaultSlaTargets?.invoke(snap, true, nextEpoch)
                        }
                        Triple(true, "Đã tạo Profile mới sạch trắng '${created.name}' (id=${created.id}).", if (prevId.isNotBlank()) "PROFILE_SWITCH:$prevId" else "")
                    }
                }
                up.startsWith("RENAME:") -> {
                    val arg = clean.substringAfter(":").trim()
                    val targetId = if (arg.contains("::")) arg.substringBefore("::").trim() else repo.activeProfileId.value
                    val newName = (if (arg.contains("::")) arg.substringAfter("::") else arg).trim()
                    val oldName = repo.networkProfiles.value.firstOrNull { it.id == targetId }?.name.orEmpty()
                    if (repo.renameProfile(targetId, newName)) {
                        val undo = if (oldName.isNotBlank()) "PROFILE_RENAME:$targetId::$oldName" else ""
                        Triple(true, "Đã đổi tên Profile thành '$newName'.", undo)
                    } else {
                        Triple(false, "Không thể đổi tên Profile '$targetId' thành '$newName'", "")
                    }
                }
                up.startsWith("BIND_CURRENT") -> {
                    val targetId = clean.substringAfter(":", "").trim().ifBlank { repo.activeProfileId.value }
                    val prevProfileId = repo.activeProfileId.value
                    val prevEpoch = repo.currentProfileEpoch()
                    runLocalProfileMutation {
                        val bound = repo.bindCurrentNetworkToProfile(targetId)
                        if (bound != null) {
                            val nextEpoch = repo.currentProfileEpoch()
                            if (repo.activeProfileId.value != prevProfileId || nextEpoch != prevEpoch) {
                                withContext(Dispatchers.Main.immediate) {
                                    handleProfileTransition(repo.localNetwork.value, cancelRefreshJob = true, callerJob = caller)
                                    onInitDefaultSlaTargets?.invoke(repo.localNetwork.value, true, nextEpoch)
                                }
                            }
                            Triple(true, "Đã gắn mạng hiện tại vào Profile '${bound.name}'.", "")
                        } else {
                            Triple(false, "Cần kết nối mạng và chọn Profile hợp lệ để gắn.", "")
                        }
                    }
                }
                else -> Triple(false, "Tham số APP_PROFILE_MANAGE: LIST, SWITCH:<id/tên>, CREATE:<tên>, RENAME:<tên>, BIND_CURRENT", "")
            }
        }
    }

    fun manageSiteByAi(rawSpec: String, canMutate: Boolean): Pair<Boolean, String> {
        val clean = rawSpec.trim()
        val up = clean.uppercase()
        if (up == "LIST" || clean.isBlank()) {
            val activeId = repo.activeSiteId.value
            val txt = buildString {
                appendLine("Danh sách Company Site (${repo.sites.value.size}):")
                repo.sites.value.forEach { s ->
                    val marker = if (s.id == activeId) " [ĐANG CHỌN]" else ""
                    appendLine("- ${s.name} (id=${s.id})$marker | SSID=${s.expectedSsid.ifBlank { "-" }} | GW=${s.expectedGatewayIp.ifBlank { "-" }}")
                }
            }.trim()
            return true to txt
        }
        if (!canMutate) return false to "Chế độ Chỉ tư vấn: không tự chỉnh sửa Company Site"
        return when {
            up.startsWith("CREATE:") -> {
                val body = clean.substringAfter(":")
                val parts = if (body.contains("::")) body.split("::") else body.split("|")
                val name = parts.getOrNull(0)?.trim().orEmpty()
                if (name.isBlank()) return false to "Thiếu tên Site công ty"
                val ssid = parts.getOrNull(1)?.trim().orEmpty().ifBlank { repo.localNetwork.value.wifiSsid }
                val gw = parts.getOrNull(2)?.trim().orEmpty().ifBlank { repo.localNetwork.value.gatewayIp }
                val curBssid = repo.localNetwork.value.wifiBssid.trim()
                val existing = repo.sites.value.firstOrNull { it.name.equals(name, ignoreCase = true) }
                val mergedBssids = (existing?.expectedBssids.orEmpty() + listOfNotNull(
                    existing?.expectedBssid?.trim()?.takeIf { it.isNotBlank() },
                    curBssid.takeIf { it.isNotBlank() }
                )).distinct()
                val site = CompanySiteProfile(
                    id = existing?.id.orEmpty(),
                    name = name,
                    expectedSsid = ssid,
                    expectedBssid = curBssid,
                    expectedGatewayIp = gw,
                    expectedSubnetCidr = repo.localNetwork.value.subnetCidr,
                    notes = existing?.notes.orEmpty(),
                    expectedBssids = mergedBssids
                )
                repo.saveCompanySite(site)
                true to "Đã tạo & kích hoạt Company Site '$name' (SSID=$ssid, GW=$gw)"
            }
            up.startsWith("SELECT:") -> {
                val query = clean.substringAfter(":").trim()
                val found = repo.sites.value.firstOrNull {
                    it.id == query || it.name.equals(query, ignoreCase = true)
                } ?: return false to "Không tìm thấy Company Site '$query'"
                repo.selectCompanySite(found.id)
                true to "Đã chọn Company Site '${found.name}'"
            }
            else -> false to "Cú pháp APP_SITE_MANAGE: LIST | CREATE:<tên>::<ssid>::<gw> | SELECT:<id_hoặc_tên>"
        }
    }

    suspend fun approveProfileDeleteOrReset(
        target: AiAppCommandTarget,
        payload: String,
        callerJob: Job?
    ): Pair<Boolean, String> = profileMutationMutex.withLock {
        if (target == AiAppCommandTarget.PROFILE_DELETE) {
            val query = payload.trim()
            val found = MainViewModel.resolveProfileDeleteTarget(repo.networkProfiles.value, query)
                ?: return@withLock false to "Không tìm thấy Profile '$query' để xóa"
            val snap = withContext(Dispatchers.IO) { readSnapshot() }
            val wasActive = repo.activeProfileId.value == found.id
            val deleted = runLocalProfileMutation {
                val didDelete = repo.deleteProfile(found.id)
                if (didDelete && wasActive) {
                    val nextEpoch = repo.currentProfileEpoch()
                    handleProfileTransition(snap, cancelRefreshJob = true, callerJob = callerJob)
                    onInitDefaultSlaTargets?.invoke(snap, true, nextEpoch)
                }
                didDelete
            }
            if (deleted) true to "Đã xóa vĩnh viễn Profile '${found.name}'"
            else false to "Không thể xóa Profile '${found.name}'"
        } else {
            val snap = withContext(Dispatchers.IO) { readSnapshot() }
            val nextEpoch = runLocalProfileMutation {
                repo.resetCurrentNetworkData()
                handleProfileTransition(snap, cancelRefreshJob = true, callerJob = callerJob)
                if (repo.updateLocalNetwork(snap)) {
                    handleProfileTransition(snap, cancelRefreshJob = true, callerJob = callerJob)
                }
                repo.currentProfileEpoch()
            }
            onInitDefaultSlaTargets?.invoke(snap, true, nextEpoch)
            true to "Đã xóa sạch dữ liệu mạng của Profile hiện tại"
        }
    }

    fun onCleared() {
        profileJob.cancel()
        refreshNetworkJobRef.getAndSet(null)?.cancel()
        networkChangeDebounceJobRef.getAndSet(null)?.cancel()
        autonomySwitchDebounceJobRef.getAndSet(null)?.cancel()
    }

    companion object {
        private const val AUTONOMY_NETWORK_SWITCH_DEBOUNCE_MS = 3_000L
    }
}
