package com.lanwan.sentinel.ui.coordinators

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.mgmt.*
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.isOrContainsJob
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.URI

/**
 * Unified Router/Gateway management controller across MikroTik REST HTTPS, Binary API,
 * SSHv2, UniFi, OpenWrt, ConfigDiff pre/post backups, and per-profile TOFU pin management.
 * Enforces **C6** (`no-defaults=no` on SSH/Binary/REST resets), **M16** (IPv6-safe host extraction),
 * and **Important #1** (strict `networkProfileId` TOFU isolation & connector-aware pin ports).
 */
class RouterOpsController(
    private val repo: SentinelRepository,
    private val scope: CoroutineScope,
    private val launchProfileJob: (CoroutineStart, suspend CoroutineScope.(Long) -> Unit) -> Job = { start, block ->
        scope.launch(start = start) { block(repo.currentProfileEpoch()) }
    },
    private val isValidIdentity: (String, String, Long) -> Boolean = { sid, pid, ep ->
        MainViewModel.isValidExecutionIdentity(sid, pid, ep, repo.sessionId, repo.activeProfileId.value, repo.currentProfileEpoch())
    },
    private val postToast: (String) -> Unit = {},
    private val setAiStatusNote: (String) -> Unit = {},
    private val sshExecutor: suspend (
        host: String, port: Int, user: String, pass: String, cmd: String, networkProfileId: String
    ) -> Result<String> = { h, p, u, pw, c, pid ->
        SshClientManager.executeCommand(h, p, u, pw, c, networkProfileId = pid)
    },
    private val binaryCommandExecutor: suspend (
        host: String, port: Int, user: String, pass: String,
        useTls: Boolean, words: List<String>, allowSelfSigned: Boolean, pinnedSha256: String, networkProfileId: String
    ) -> Result<String> = { h, p, u, pw, tls, words, ss, pin, pid ->
        MikroTikApiClient.executeRawApiCommand(
            host = h, port = p, username = u, password = pw, useTls = tls, words = words,
            allowSelfSignedLan = ss, pinnedCertSha256 = pin, networkProfileId = pid
        ).map { "OK (${it.size} câu)" }
    },
    private val binaryDashboardFetcher: suspend (
        host: String, port: Int, user: String, pass: String,
        useTls: Boolean, pinnedSha256: String, networkProfileId: String
    ) -> MikroTikResourceInfo = { ip, port, u, pw, tls, pin, pid ->
        MikroTikApiClient.fetchDashboard(
            host = ip, port = port, username = u, password = pw, useTls = tls,
            allowSelfSignedLan = true, pinnedCertSha256 = pin, networkProfileId = pid
        )
    },
    private val binaryBlockIpExecutor: suspend (
        routerIp: String, port: Int, user: String, pass: String,
        useTls: Boolean, ipToBlock: String, pinnedSha256: String, networkProfileId: String
    ) -> Result<String> = { routerIp, port, u, pw, tls, ipToBlock, pin, pid ->
        MikroTikApiClient.blockIpOnRouter(
            host = routerIp, port = port, username = u, password = pw, useTls = tls,
            targetIp = ipToBlock, allowSelfSignedLan = true, pinnedCertSha256 = pin, networkProfileId = pid
        )
    },
    private val restSnapshotFetcher: suspend (
        profile: RouterProfile, networkProfileId: String
    ) -> MikroTikRestSnapshot = { profile, pid ->
        MikroTikRestClient.fetchRouterSnapshot(
            baseUrl = profile.urlOrHost, username = profile.username, password = profile.password,
            allowSelfSignedLan = profile.allowSelfSignedLan, pinnedCertSha256 = profile.pinnedCertSha256,
            networkProfileId = pid
        )
    },
    private val restConfirmedActionExecutor: suspend (
        baseUrl: String, user: String, pass: String,
        target: AiAppCommandTarget, payload: String, allowSelfSigned: Boolean, pinnedSha256: String, networkProfileId: String
    ) -> Result<String> = { u, usr, pw, target, payload, ss, pin, pid ->
        MikroTikRestClient.executeConfirmedHighRiskAction(
            baseUrl = u, username = usr, password = pw, actionType = target, payload = payload,
            allowSelfSignedLan = ss, pinnedCertSha256 = pin, networkProfileId = pid
        )
    },
    private val unifiSnapshotFetcher: suspend (
        profile: RouterProfile, networkProfileId: String
    ) -> Pair<EnterpriseConnectorSnapshot, List<DhcpLeaseEntry>> = { profile, pid ->
        EnterpriseConnectors.fetchUniFiSnapshot(
            baseUrl = profile.urlOrHost, username = profile.username, password = profile.password,
            allowSelfSignedLan = profile.allowSelfSignedLan, pinnedCertSha256 = profile.pinnedCertSha256,
            networkProfileId = pid
        )
    },
    private val openWrtSnapshotFetcher: suspend (
        profile: RouterProfile, networkProfileId: String
    ) -> Pair<EnterpriseConnectorSnapshot, List<DhcpLeaseEntry>> = { profile, pid ->
        EnterpriseConnectors.fetchOpenWrtSnapshot(
            host = profile.urlOrHost, port = profile.port, username = profile.username, password = profile.password,
            networkProfileId = pid
        )
    },
    private val routerActionExecutor: suspend (
        AiRouterAction, RouterProfile?, (RuleType, String, String) -> Boolean
    ) -> Result<String> = { act, rtr, onDpi ->
        RouterAutomationEngine.executeAction(act, rtr, onApplyLocalDpiRuleChecked = onDpi)
    },
    private val navigateBrowser: (url: String, reply: String?) -> Unit = { _, _ -> }
) {
    private val _mikrotikState = MutableStateFlow<MikroTikResourceInfo?>(null)
    val mikrotikState: StateFlow<MikroTikResourceInfo?> = _mikrotikState.asStateFlow()

    private val _mikrotikBusy = MutableStateFlow(false)
    val mikrotikBusy: StateFlow<Boolean> = _mikrotikBusy.asStateFlow()

    private val _mikrotikRestState = MutableStateFlow<MikroTikRestSnapshot?>(null)
    val mikrotikRestState: StateFlow<MikroTikRestSnapshot?> = _mikrotikRestState.asStateFlow()

    private val _mikrotikRestBusy = MutableStateFlow(false)
    val mikrotikRestBusy: StateFlow<Boolean> = _mikrotikRestBusy.asStateFlow()

    private val _enterpriseConnectorState = MutableStateFlow<EnterpriseConnectorSnapshot?>(null)
    val enterpriseConnectorState: StateFlow<EnterpriseConnectorSnapshot?> = _enterpriseConnectorState.asStateFlow()

    private val _sshOutput = MutableStateFlow("Sẵn sàng kết nối SSHv2 (MikroTik / Cisco / OpenWrt / Linux)...")
    val sshOutput: StateFlow<String> = _sshOutput.asStateFlow()

    private val _sshBusy = MutableStateFlow(false)
    val sshBusy: StateFlow<Boolean> = _sshBusy.asStateFlow()

    private val _routerActionBusy = MutableStateFlow(false)
    val routerActionBusy: StateFlow<Boolean> = _routerActionBusy.asStateFlow()

    private val _lastConfigDiff = MutableStateFlow("")
    val lastConfigDiff: StateFlow<String> = _lastConfigDiff.asStateFlow()

    private val _latestConfigDiff = MutableStateFlow<ConfigDiffEngine.DiffSummary?>(null)
    val latestConfigDiff: StateFlow<ConfigDiffEngine.DiffSummary?> = _latestConfigDiff.asStateFlow()

    private val _pinsVersion = MutableStateFlow(0L)
    val pinsVersion: StateFlow<Long> = _pinsVersion.asStateFlow()

    private var mikrotikRestJob: Job? = null
    private var mikrotikBinaryJob: Job? = null
    private var sshJob: Job? = null
    private var routerActionJob: Job? = null

    internal fun awaitableRouterActionJob(): Job? = routerActionJob

    private fun effectiveProfileId(router: RouterProfile? = null): String =
        router?.networkProfileId?.takeIf { it.isNotBlank() }
            ?: repo.activeProfileId.value.takeIf { it.isNotBlank() }
            ?: "default"

    private fun launchBusyJob(
        busy: MutableStateFlow<Boolean>,
        guardAlreadyBusy: Boolean,
        getJob: () -> Job?,
        setJob: (Job?) -> Unit,
        block: suspend CoroutineScope.(epoch: Long) -> Unit
    ) {
        if (guardAlreadyBusy && busy.value) return
        lateinit var newJob: Job
        newJob = launchProfileJob(CoroutineStart.LAZY) { epoch ->
            busy.value = true
            try {
                block(epoch)
            } finally {
                if (getJob() === currentCoroutineContext()[Job]) busy.value = false
            }
        }
        getJob()?.cancel()
        setJob(newJob)
        newJob.start()
    }

    fun cancelForProfileTransition(callerJob: Job?) {
        if (!mikrotikRestJob.isOrContainsJob(callerJob)) { mikrotikRestJob?.cancel(); mikrotikRestJob = null; _mikrotikRestBusy.value = false }
        if (!mikrotikBinaryJob.isOrContainsJob(callerJob)) { mikrotikBinaryJob?.cancel(); mikrotikBinaryJob = null; _mikrotikBusy.value = false }
        if (!sshJob.isOrContainsJob(callerJob)) { sshJob?.cancel(); sshJob = null; _sshBusy.value = false }
        if (!routerActionJob.isOrContainsJob(callerJob)) { routerActionJob?.cancel(); routerActionJob = null; _routerActionBusy.value = false }
        _mikrotikRestState.value = null
        _mikrotikState.value = null
        _enterpriseConnectorState.value = null
        _sshOutput.value = "Sẵn sàng kết nối SSHv2 (MikroTik / Cisco / OpenWrt / Linux)..."
        _lastConfigDiff.value = ""
        _latestConfigDiff.value = null
    }

    fun prepareForDeviceDetail(ip: String) {
        _mikrotikState.value = null
        _sshOutput.value = "Sẵn sàng kết nối SSHv2 tới $ip (MikroTik / Cisco / OpenWrt / Linux)..."
        _lastConfigDiff.value = ""
        _latestConfigDiff.value = null
    }

    fun extractHost(router: RouterProfile): String = RouterAutomationEngine.extractHostFromUrlOrHost(router.urlOrHost)
    private fun resolveSshPort(router: RouterProfile): Int = Companion.resolveSshPort(router)

    private fun backupCommandFor(router: RouterProfile): String =
        if (router.connectorType == RouterConnectorType.OPENWRT_SSH) "uci export" else "/export terse"

    fun saveRouterProfileValidated(profile: RouterProfile): Boolean {
        val check = SecurityConfigValidator.validateRouterProfile(profile)
        if (!check.ok) { postToast(check.error); return false }
        val epoch = repo.currentProfileEpoch()
        val scoped = profile.copy(networkProfileId = profile.networkProfileId.ifBlank { repo.activeProfileId.value })
        if (!repo.saveRouterProfile(scoped, expectedEpoch = epoch)) {
            postToast("Lỗi lưu kho khóa Keystore: ${repo.vault.lastVaultError ?: "không thể mã hóa"}")
            return false
        }
        val profName = repo.activeProfile()?.name
        postToast(if (!profName.isNullOrBlank()) "Đã lưu mã hóa Router '${scoped.name}' cho Profile '$profName'" else "Đã lưu mã hóa Router '${scoped.name}' vào Keystore")
        return true
    }

    fun fetchMikroTikRest(profile: RouterProfile) = launchBusyJob(_mikrotikRestBusy, false, { mikrotikRestJob }, { mikrotikRestJob = it }) { epoch ->
        val profileId = effectiveProfileId(profile)
        val snap = restSnapshotFetcher(profile, profileId)
        if (epoch == repo.currentProfileEpoch()) {
            _mikrotikRestState.value = snap
            if (snap.error != null) postToast("RouterOS REST: ${snap.error}")
            else {
                repo.updateMikroTikRestSnapshot(snap, expectedEpoch = epoch)
                val fused = repo.fuseRouterLeases(snap.dhcpLeaseEntries, expectedEpoch = epoch)
                postToast("Đọc RouterOS ${snap.identity.ifBlank { snap.boardName }} OK • Gộp $fused MAC/Host • ${snap.enabledInsecureServices.size} dịch vụ rủi ro!")
            }
        }
    }

    fun fetchEnterpriseConnector(profile: RouterProfile) = launchBusyJob(_mikrotikRestBusy, false, { mikrotikRestJob }, { mikrotikRestJob = it }) { epoch ->
        val profileId = effectiveProfileId(profile)
        val (snap, leases) = when (profile.connectorType) {
            RouterConnectorType.UNIFI_REST_HTTPS -> unifiSnapshotFetcher(profile, profileId)
            RouterConnectorType.OPENWRT_SSH -> openWrtSnapshotFetcher(profile, profileId)
            else -> EnterpriseConnectorSnapshot(profile.vendor, profile.urlOrHost, "", error = "Hãy mở bảng điều khiển thiết bị") to emptyList()
        }
        if (epoch == repo.currentProfileEpoch()) {
            _enterpriseConnectorState.value = snap
            if (snap.error != null) postToast("${snap.vendorLabel}: ${snap.error}")
            else {
                repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                val fused = repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                postToast("${snap.vendorLabel} OK • Gộp $fused thiết bị/MAC vào LAN!")
            }
        }
    }

    suspend fun syncPrimaryRouterSnapshot(primaryRouter: RouterProfile, epoch: Long) {
        val profileId = effectiveProfileId(primaryRouter)
        try {
            when (primaryRouter.connectorType) {
                RouterConnectorType.MIKROTIK_REST_HTTPS -> {
                    val mk = restSnapshotFetcher(primaryRouter, profileId)
                    if (epoch == repo.currentProfileEpoch()) {
                        _mikrotikRestState.value = mk
                        if (mk.error == null) {
                            repo.updateMikroTikRestSnapshot(mk, expectedEpoch = epoch)
                            repo.fuseRouterLeases(mk.dhcpLeaseEntries, expectedEpoch = epoch)
                        }
                    }
                }
                RouterConnectorType.UNIFI_REST_HTTPS -> {
                    val (uSnap, leases) = unifiSnapshotFetcher(primaryRouter, profileId)
                    if (epoch == repo.currentProfileEpoch()) {
                        _enterpriseConnectorState.value = uSnap
                        if (uSnap.error == null) {
                            repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                            repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                        }
                    }
                }
                RouterConnectorType.OPENWRT_SSH -> {
                    val (owSnap, leases) = openWrtSnapshotFetcher(primaryRouter, profileId)
                    if (epoch == repo.currentProfileEpoch()) {
                        _enterpriseConnectorState.value = owSnap
                        if (owSnap.error == null) {
                            repo.markRouterDataAvailable(true, expectedEpoch = epoch)
                            repo.fuseRouterLeases(leases, expectedEpoch = epoch)
                        }
                    }
                }
                else -> Unit
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
        }
    }

    fun updateMikroTikRestSnapshotFromVerification(snap: MikroTikRestSnapshot) { _mikrotikRestState.value = snap }

    fun findPinnedCertSha256ForRouterHost(host: String): String {
        val cleanHost = RouterAutomationEngine.extractHostFromUrlOrHost(host).lowercase()
        if (cleanHost.isBlank()) return ""
        val activeProfId = repo.activeProfileId.value
        return repo.routers.value.firstOrNull { r ->
            r.pinnedCertSha256.isNotBlank() &&
                (activeProfId.isBlank() || r.networkProfileId.isBlank() || r.networkProfileId == activeProfId) &&
                extractHost(r).equals(cleanHost, ignoreCase = true)
        }?.pinnedCertSha256.orEmpty()
    }

    fun queryMikroTik(ip: String, port: Int, user: String, pass: String, useTls: Boolean) =
        launchBusyJob(_mikrotikBusy, true, { mikrotikBinaryJob }, { mikrotikBinaryJob = it }) { epoch ->
            val profileId = effectiveProfileId()
            repo.saveDeviceCredentials(repo.getDeviceCredentials(ip).copy(mikrotikApiPort = port, mikrotikUser = user, mikrotikPassword = pass, mikrotikUseTls = useTls), expectedEpoch = epoch)
            val mkRes = binaryDashboardFetcher(ip, port, user, pass, useTls, findPinnedCertSha256ForRouterHost(ip), profileId)
            if (epoch == repo.currentProfileEpoch()) {
                _mikrotikState.value = mkRes
                if (mkRes.error == null) repo.markRouterDataAvailable(true, expectedEpoch = epoch)
            }
        }

    fun blockIpOnMikroTik(routerIp: String, port: Int, user: String, pass: String, useTls: Boolean, ipToBlock: String) =
        launchBusyJob(_mikrotikBusy, true, { mikrotikBinaryJob }, { mikrotikBinaryJob = it }) { epoch ->
            val profileId = effectiveProfileId()
            val res = binaryBlockIpExecutor(routerIp, port, user, pass, useTls, ipToBlock, findPinnedCertSha256ForRouterHost(routerIp), profileId)
            if (epoch == repo.currentProfileEpoch()) postToast(res.fold({ it }, { "Lỗi MikroTik: ${it.message}" }))
        }

    fun runSshCommand(ip: String, port: Int, user: String, pass: String, command: String) =
        launchBusyJob(_sshBusy, true, { sshJob }, { sshJob = it }) { epoch ->
            val profileId = effectiveProfileId()
            repo.saveDeviceCredentials(repo.getDeviceCredentials(ip).copy(sshPort = port, sshUser = user, sshPassword = pass), expectedEpoch = epoch)
            _sshOutput.value = "$ $user@$ip> $command\nĐang thực thi qua SSHv2..."
            val res = sshExecutor(ip, port, user, pass, command, profileId)
            if (epoch == repo.currentProfileEpoch()) {
                _sshOutput.value = res.fold({ "$ $user@$ip> $command\n\n$it" }, { "Lỗi SSH ($ip:$port): ${it.message}" })
            }
        }

    fun backupDeviceConfigViaSsh(ip: String, deviceName: String, port: Int, user: String, pass: String, exportCmd: String) =
        launchBusyJob(_sshBusy, true, { sshJob }, { sshJob = it }) { epoch ->
            val profileId = effectiveProfileId()
            val res = sshExecutor(ip, port, user, pass, exportCmd, profileId)
            if (epoch != repo.currentProfileEpoch()) return@launchBusyJob
            res.fold(
                onSuccess = { cfg ->
                    repo.addConfigBackup(ip, deviceName, "SSH: $exportCmd", cfg, expectedEpoch = epoch)
                    _sshOutput.value = "=== ĐÃ SAO LƯU CẤU HÌNH (${cfg.lines().size} dòng) ===\n\n$cfg"
                    postToast("Đã sao lưu cấu hình $deviceName (${cfg.lines().size} dòng)")
                },
                onFailure = { err -> _sshOutput.value = "Lỗi sao lưu SSH: ${err.message}"; postToast("Lỗi sao lưu SSH: ${err.message}") }
            )
        }

    fun compareConfigBackups(older: ConfigBackupRecord, newer: ConfigBackupRecord) {
        launchProfileJob(CoroutineStart.DEFAULT) { epoch ->
            val summary = withContext(Dispatchers.Default) { ConfigDiffEngine.computeDiff(older.content, newer.content) }
            if (epoch == repo.currentProfileEpoch()) { _latestConfigDiff.value = summary; _lastConfigDiff.value = summary.toUnifiedText() }
        }
    }

    suspend fun captureAutoBackup(router: RouterProfile, note: String, epoch: Long): String? {
        if (!repo.aiAdvancedSettings.value.autoBackupBeforeRouterWrite) return null
        val hostOnly = extractHost(router)
        val profileId = effectiveProfileId(router)
        val content = MainViewModel.runSuspendCatching {
            sshExecutor(hostOnly, resolveSshPort(router), router.username, router.password, backupCommandFor(router), profileId).getOrNull()
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: return null
        repo.addConfigBackup(hostOnly, router.name, note, content, expectedEpoch = epoch)
        return content
    }

    private suspend fun recordPostMutationDiff(router: RouterProfile, oldContent: String?, note: String, epoch: Long) {
        if (oldContent.isNullOrBlank()) return
        val hostOnly = extractHost(router)
        val profileId = effectiveProfileId(router)
        val postContent = MainViewModel.runSuspendCatching {
            sshExecutor(hostOnly, resolveSshPort(router), router.username, router.password, backupCommandFor(router), profileId).getOrNull()
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: return
        repo.addConfigBackup(hostOnly, router.name, note, postContent, expectedEpoch = epoch)
        val diff = withContext(Dispatchers.Default) { ConfigDiffEngine.computeDiff(oldContent, postContent) }
        if (epoch == repo.currentProfileEpoch()) { _latestConfigDiff.value = diff; _lastConfigDiff.value = diff.toUnifiedText() }
    }

    fun executeAiRouterAction(action: AiRouterAction, routerId: String? = null) =
        launchBusyJob(_routerActionBusy, true, { routerActionJob }, { routerActionJob = it }) { epoch ->
            if (!isValidIdentity(action.sessionId, action.profileId, action.profileEpoch)) {
                val msg = "Lệnh Router không hợp lệ hoặc thuộc Profile/phiên khác — từ chối thực thi"
                repo.addRouterExecutionLog("Bảo vệ Profile/Phiên", "${action.target.labelVi}: ${action.description}", false, msg, action.rollbackHint, expectedEpoch = epoch)
                setAiStatusNote(msg); postToast(msg); return@launchBusyJob
            }
            val activeProfId = repo.activeProfileId.value
            val targetRouter = if (routerId != null) repo.routers.value.firstOrNull { it.id == routerId } else repo.findMatchingRouterForCurrentNetwork()
            if (action.target != RouterCommandTarget.LOCAL_DPI_RULE && targetRouter == null) {
                val msg = "Không có Router nào khớp với Profile '${repo.activeProfile()?.name ?: "hiện tại"}'."
                setAiStatusNote(msg); postToast(msg); return@launchBusyJob
            }
            if (action.target != RouterCommandTarget.LOCAL_DPI_RULE && targetRouter != null &&
                targetRouter.networkProfileId.isNotBlank() && targetRouter.networkProfileId != activeProfId
            ) {
                val msg = "Router '${targetRouter.name}' thuộc Profile khác — từ chối thực thi chéo Profile!"
                repo.addRouterExecutionLog(targetRouter.name, "${action.target.labelVi}: ${action.description}", false, msg, action.rollbackHint, expectedEpoch = epoch)
                setAiStatusNote(msg); postToast(msg); return@launchBusyJob
            }
            val routerLabel = if (action.target == RouterCommandTarget.LOCAL_DPI_RULE) "DPI Firewall cục bộ" else targetRouter?.name ?: "Chưa chọn Router"
            val preBackup = if (action.target != RouterCommandTarget.LOCAL_DPI_RULE && targetRouter != null) {
                captureAutoBackup(targetRouter, "Auto-Backup trước AI Action", epoch)
            } else null
            if (epoch != repo.currentProfileEpoch() || !isValidIdentity(action.sessionId, action.profileId, action.profileEpoch)) {
                val abortMsg = "Profile mạng đã thay đổi — hủy thực thi lệnh Router"
                setAiStatusNote(abortMsg); postToast(abortMsg); return@launchBusyJob
            }
            routerActionExecutor(action, targetRouter) { type, v, d -> repo.addFirewallRule(type, v, d, expectedEpoch = epoch) }.fold(
                onSuccess = { msg ->
                    repo.addRouterExecutionLog(routerLabel, "${action.target.labelVi}: ${action.description}", true, msg, action.rollbackHint, expectedEpoch = epoch)
                    if (targetRouter != null && action.target != RouterCommandTarget.LOCAL_DPI_RULE) {
                        recordPostMutationDiff(targetRouter, preBackup, "Auto-Backup sau AI Action", epoch)
                        if (targetRouter.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS) fetchMikroTikRest(targetRouter)
                    }
                    setAiStatusNote("Thực thi Router thành công: $msg"); postToast("Thành công ($routerLabel): $msg")
                },
                onFailure = { err ->
                    val errMsg = err.message ?: "Lỗi thực thi lệnh Router"
                    repo.addRouterExecutionLog(routerLabel, "${action.target.labelVi}: ${action.description}", false, errMsg, action.rollbackHint, expectedEpoch = epoch)
                    setAiStatusNote("Lỗi thực thi Router: $errMsg"); postToast("Lỗi thực thi ($routerLabel): $errMsg")
                }
            )
        }

    suspend fun executeConfirmedRouterHighRisk(cmd: AiAppCommand, epoch: Long): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        if (epoch != repo.currentProfileEpoch()) return@withContext false to "Profile mạng đã thay đổi — hủy thao tác Router"
        val activeProfId = repo.activeProfileId.value
        val gwIp = repo.localNetwork.value.gatewayIp.ifBlank { "192.168.1.1" }
        val gwUrl = ToolboxDiagnosticsController.probeGatewayDefaultUrl(gwIp)

        val router = when (val resolved = MainViewModel.resolveConfirmedHighRiskRouter(cmd, repo.routers.value, activeProfId)) {
            is MainViewModel.HighRiskRouterResolution.Rejected -> return@withContext false to resolved.reason
            is MainViewModel.HighRiskRouterResolution.BrowserGuidanceOnly -> {
                val label = repo.routers.value.firstOrNull { it.id == cmd.targetRouterId }?.name ?: "Modem/Router ($gwIp)"
                val reply = if (cmd.target == AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE) {
                    "Bạn đã xác nhận đổi mật khẩu Wi-Fi. Hãy mở mục Wireless/Wi-Fi trên trang Modem đang hiển thị để điền mật khẩu mới và Lưu."
                } else null
                navigateBrowser(gwUrl, reply)
                val note = "Đã mở trình duyệt quản trị để thao tác thủ công ($gwUrl)"
                repo.addRouterExecutionLog(label, "[CONFIRMED] ${cmd.target.labelVi}", false, note, cmd.rollbackHint, expectedEpoch = epoch)
                return@withContext false to note
            }
            is MainViewModel.HighRiskRouterResolution.DirectRouter -> resolved.router
        }
        val label = router.name; val hostOnly = extractHost(router); val profileId = effectiveProfileId(router)
        val preBackup = captureAutoBackup(router, "Auto-Backup trước ${cmd.target.name}", epoch)
        if (epoch != repo.currentProfileEpoch()) return@withContext false to "Profile mạng đã thay đổi — hủy thực thi lệnh Router"

        val result: Result<String> = when (cmd.target) {
            AiAppCommandTarget.ROUTER_REBOOT -> when (router.connectorType) {
                RouterConnectorType.MIKROTIK_REST_HTTPS -> restConfirmedActionExecutor(router.urlOrHost, router.username, router.password, AiAppCommandTarget.ROUTER_REBOOT, cmd.payload, router.allowSelfSignedLan, router.pinnedCertSha256, profileId)
                    .let { if (it.isSuccess) it else MainViewModel.runSuspendCatching { sshExecutor(hostOnly, 22, router.username, router.password, "/system reboot", profileId).getOrThrow() } }
                RouterConnectorType.MIKROTIK_BINARY_API -> binaryCommandExecutor(hostOnly, router.port, router.username, router.password, router.port == 8729, listOf("/system/reboot"), router.allowSelfSignedLan, router.pinnedCertSha256, profileId).map { "Đã gửi /system/reboot!" }
                RouterConnectorType.SSH_CLI -> sshExecutor(hostOnly, router.port, router.username, router.password, "/system reboot", profileId).map { "Đã gửi /system reboot qua SSH" }
                RouterConnectorType.OPENWRT_SSH -> sshExecutor(hostOnly, router.port, router.username, router.password, "reboot", profileId).map { "Đã gửi reboot qua OpenWrt SSH" }
                else -> Result.failure(IllegalStateException("Connector không hỗ trợ reboot"))
            }
            // C6: MikroTik factory reset MUST ALWAYS pass no-defaults=no (NEVER no-defaults=yes)
            AiAppCommandTarget.ROUTER_FACTORY_RESET -> when (router.connectorType) {
                RouterConnectorType.MIKROTIK_REST_HTTPS -> restConfirmedActionExecutor(router.urlOrHost, router.username, router.password, AiAppCommandTarget.ROUTER_FACTORY_RESET, cmd.payload, router.allowSelfSignedLan, router.pinnedCertSha256, profileId)
                RouterConnectorType.MIKROTIK_BINARY_API -> binaryCommandExecutor(hostOnly, router.port, router.username, router.password, router.port == 8729, listOf("/system/reset-configuration", "=no-defaults=no"), router.allowSelfSignedLan, router.pinnedCertSha256, profileId).map { "Đã gửi reset no-defaults=no qua Binary API!" }
                RouterConnectorType.SSH_CLI -> sshExecutor(hostOnly, router.port, router.username, router.password, "/system reset-configuration no-defaults=no", profileId).map { "Đã gửi reset no-defaults=no qua SSH trên ${router.name}" }
                RouterConnectorType.OPENWRT_SSH -> sshExecutor(hostOnly, router.port, router.username, router.password, "firstboot -y && reboot", profileId).map { "Đã gửi firstboot qua OpenWrt SSH" }
                else -> Result.failure(IllegalStateException("Connector không hỗ trợ factory reset"))
            }
            AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE -> {
                val hasScope = cmd.payload.contains("::"); val scopeName = if (hasScope) cmd.payload.substringBefore("::").trim() else ""
                val newPass = (if (hasScope) cmd.payload.substringAfter("::") else cmd.payload).trim()
                if (newPass.length !in 8..63 || newPass.any { it == '\r' || it == '\n' }) {
                    Result.failure(IllegalArgumentException("Mật khẩu Wi-Fi WPA2/WPA3 phải dài 8..63 ký tự"))
                } else when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS -> restConfirmedActionExecutor(router.urlOrHost, router.username, router.password, AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE, cmd.payload, router.allowSelfSignedLan, router.pinnedCertSha256, profileId)
                    RouterConnectorType.SSH_CLI -> MainViewModel.runSuspendCatching {
                        val safePass = RouterAutomationEngine.sanitizeQuotedCliValue(newPass, "wifiPassword")
                        val finder = if (scopeName.isNotBlank()) "name=${RouterAutomationEngine.sanitizeCliToken(scopeName, "securityProfile")}" else "default=yes"
                        sshExecutor(hostOnly, router.port, router.username, router.password, "/interface wireless security-profiles set [find $finder] wpa2-pre-shared-key=\"$safePass\"", profileId).getOrThrow()
                        "Đã đổi mật khẩu Wi-Fi trên ${router.name} qua SSH!"
                    }
                    RouterConnectorType.OPENWRT_SSH -> MainViewModel.runSuspendCatching {
                        val uciShowOut = MainViewModel.runSuspendCatching {
                            sshExecutor(hostOnly, router.port, router.username, router.password, "uci show wireless", profileId).getOrNull()
                        }.getOrNull().orEmpty()
                        val cmdText = buildOpenWrtWifiPasswordCommand(
                            newPassword = newPass,
                            scopeSectionOrSsid = scopeName,
                            uciShowWirelessOutput = uciShowOut
                        )
                        sshExecutor(hostOnly, router.port, router.username, router.password, cmdText, profileId).getOrThrow()
                        "Đã đổi mật khẩu Wi-Fi OpenWrt & reload Wi-Fi!"
                    }
                    else -> Result.failure(IllegalStateException("Không hỗ trợ đổi mật khẩu Wi-Fi trên connector này"))
                }
            }
            else -> Result.failure(IllegalArgumentException("Không hỗ trợ thao tác ${cmd.target.name}"))
        }
        result.fold(
            onSuccess = { out ->
                repo.addRouterExecutionLog(label, "[CONFIRMED] ${cmd.target.labelVi}", true, out, cmd.rollbackHint, expectedEpoch = epoch)
                if (cmd.target == AiAppCommandTarget.ROUTER_WIFI_PASSWORD_CHANGE) recordPostMutationDiff(router, preBackup, "Auto-Backup sau ${cmd.target.name}", epoch)
                true to out
            },
            onFailure = { err ->
                val errMsg = err.message ?: "Lỗi thực thi thao tác rủi ro cao trên Router"
                repo.addRouterExecutionLog(label, "[CONFIRMED] ${cmd.target.labelVi}", false, errMsg, cmd.rollbackHint, expectedEpoch = epoch)
                false to errMsg
            }
        )
    }

    suspend fun readOnlyRouterCommandByAi(rawCmd: String, epoch: Long): Pair<Boolean, String> {
        val rtr = repo.findMatchingRouterForCurrentNetwork() ?: return false to "Chưa lưu tài khoản Router khớp mạng hiện tại"
        val cmd = rawCmd.trim(); val profileId = effectiveProfileId(rtr)
        val blocked = RouterAutomationEngine.classifySafety(RouterCommandTarget.SSH_CLI, "EXEC", cmd).first == CommandRiskLevel.BLOCKED
        if (cmd.isBlank() || blocked || !MainViewModel.isSafeReadOnlyRouterCommand(cmd)) {
            repo.addRouterExecutionLog(rtr.name, "[AI ROUTER_READ BLOCKED] $cmd", false, "Từ chối lệnh không phải chỉ-đọc", expectedEpoch = epoch)
            return false to "Lệnh ROUTER_READ bị chặn: chỉ cho phép lệnh xem chỉ-đọc an toàn (không chứa ';', '|', '&&', chuyển hướng hay thao tác sửa cấu hình)"
        }
        return sshExecutor(extractHost(rtr), resolveSshPort(rtr), rtr.username, rtr.password, cmd, profileId).fold(
            onSuccess = { resTxt -> repo.addRouterExecutionLog(rtr.name, "[AI ROUTER_READ] $cmd", true, resTxt.take(300), expectedEpoch = epoch); true to resTxt.take(1200) },
            onFailure = { err -> repo.addRouterExecutionLog(rtr.name, "[AI ROUTER_READ] $cmd", false, err.message ?: "Lỗi SSH ROUTER_READ", expectedEpoch = epoch); false to (err.message ?: "Lỗi SSH ROUTER_READ") }
        )
    }

    fun listRouterPinsForActiveProfile(): Pair<List<SshKnownHostPin>, List<LanTlsCertPin>> =
        repo.vault.listPinsForProfile(repo.activeProfileId.value.ifBlank { "default" })

    fun clearRouterPin(targetKey: String, isSsh: Boolean) {
        val pid = repo.activeProfileId.value.ifBlank { "default" }
        if (isSsh) repo.vault.clearSshHostPin(pid, targetKey) else repo.vault.clearLanTlsPin(pid, targetKey)
        _pinsVersion.value += 1L
        postToast("Đã xóa pin TOFU ${if (isSsh) "SSH" else "TLS"} ($targetKey)")
    }

    fun saveLanTlsPin(pin: LanTlsCertPin) {
        repo.vault.saveLanTlsPin(pin)
        _pinsVersion.value += 1L
    }

    fun retrustRouterPin(routerId: String, newFingerprint: String, isSsh: Boolean = false): Boolean {
        val rtr = repo.routers.value.firstOrNull { it.id == routerId } ?: run { postToast("Không tìm thấy Router"); return false }
        val pid = effectiveProfileId(rtr)
        val cleanFp = if (isSsh) newFingerprint.trim() else LanTlsPinning.normalizeSha256(newFingerprint)
        if (cleanFp.length < 16) { postToast("Fingerprint SHA-256 không hợp lệ"); return false }
        val host = extractHost(rtr).lowercase()
        val effPort = resolvePinPort(rtr, isSsh)
        val targetKey = "$host:$effPort"
        val now = System.currentTimeMillis()
        if (isSsh) {
            repo.vault.saveSshHostPin(SshKnownHostPin(pid, targetKey, "", cleanFp, now, now))
        } else {
            repo.vault.saveLanTlsPin(LanTlsCertPin(pid, targetKey, cleanFp, firstSeenMs = now))
            repo.saveRouterProfile(rtr.copy(pinnedCertSha256 = cleanFp), expectedEpoch = repo.currentProfileEpoch())
        }
        _pinsVersion.value += 1L
        postToast("Đã cập nhật pin mới (${cleanFp.take(16)}...) cho '${rtr.name}'")
        return true
    }

    companion object {
        private val OPENWRT_SAFE_SECTION_REGEX = Regex("^[A-Za-z0-9_.@\\[\\]-]{1,64}$")

        /**
         * Parses `uci show wireless` output to extract AP `wifi-iface` section identifiers
         * (supporting OpenWrt 21.02–24.10 named sections such as `default_radio0`/`default_radio1`/
         * `wifinet0` as well as legacy indexed sections `@wifi-iface[0]`/`@wifi-iface[1]`).
         */
        internal fun extractOpenWrtWifiSections(
            uciShowWirelessOutput: String,
            scopeSectionOrSsid: String = ""
        ): List<String> {
            val sectionHeaderRegex = Regex("""^wireless\.([A-Za-z0-9_.@\[\]-]+)=wifi-iface\s*$""")
            val propRegex = Regex("""^wireless\.([A-Za-z0-9_.@\[\]-]+)\.(mode|ssid)=(.+)$""")
            val sections = LinkedHashSet<String>()
            val modes = HashMap<String, String>()
            val ssids = HashMap<String, String>()

            for (rawLine in uciShowWirelessOutput.lines()) {
                val line = rawLine.trim()
                if (line.isEmpty()) continue
                sectionHeaderRegex.matchEntire(line)?.let { m ->
                    val sec = m.groupValues[1]
                    if (OPENWRT_SAFE_SECTION_REGEX.matches(sec)) {
                        sections += sec
                    }
                    return@let
                }
                propRegex.matchEntire(line)?.let { m ->
                    val sec = m.groupValues[1]
                    val prop = m.groupValues[2]
                    val valClean = m.groupValues[3].trim().removeSurrounding("'").removeSurrounding("\"").trim()
                    if (prop == "mode") modes[sec] = valClean.lowercase()
                    else if (prop == "ssid") ssids[sec] = valClean
                }
            }

            val apSections = sections.filter { sec ->
                val mode = modes[sec]
                mode.isNullOrBlank() || mode == "ap"
            }
            val cleanScope = scopeSectionOrSsid.trim()
            if (cleanScope.isNotEmpty()) {
                val matched = apSections.filter { sec ->
                    sec.equals(cleanScope, ignoreCase = true) ||
                        ssids[sec]?.equals(cleanScope, ignoreCase = true) == true
                }
                if (matched.isNotEmpty()) return matched
            }
            return apSections
        }

        /**
         * Builds an OpenWrt SSH UCI command updating Wi-Fi PSK across all detected AP sections
         * (named `default_radio0`/`default_radio1` on OpenWrt 21.02–24.10 or legacy `@wifi-iface[0]`/`@wifi-iface[1]`),
         * with safe cross-version fallback probing both forms when `uci show wireless` output is empty.
         */
        internal fun buildOpenWrtWifiPasswordCommand(
            newPassword: String,
            scopeSectionOrSsid: String = "",
            uciShowWirelessOutput: String = ""
        ): String {
            val sqEscaped = RouterAutomationEngine.sanitizeQuotedCliValue(newPassword, "wifiPassword")
                .replace("'", "'\\''")
            val discovered = extractOpenWrtWifiSections(uciShowWirelessOutput, scopeSectionOrSsid)
            val setClauses = if (discovered.isNotEmpty()) {
                discovered.joinToString(" && ") { sec ->
                    "uci set wireless.$sec.key='$sqEscaped'"
                }
            } else {
                listOf("default_radio0", "default_radio1", "@wifi-iface[0]", "@wifi-iface[1]")
                    .joinToString(" && ") { sec ->
                        "(uci -q get wireless.$sec >/dev/null 2>&1 && uci set wireless.$sec.key='$sqEscaped' || true)"
                    }
            }
            return "$setClauses && uci commit wireless && wifi reload"
        }

        internal fun resolveSshPort(router: RouterProfile): Int =
            if (router.connectorType == RouterConnectorType.SSH_CLI || router.connectorType == RouterConnectorType.OPENWRT_SSH) {
                router.port.takeIf { it in 1..65535 } ?: 22
            } else 22

        internal fun resolvePinPort(router: RouterProfile, isSsh: Boolean): Int {
            if (isSsh) return resolveSshPort(router)
            val urlPort = runCatching {
                URI(if (router.urlOrHost.contains("://")) router.urlOrHost else "https://${router.urlOrHost}").port
            }.getOrDefault(-1)
            return when (router.connectorType) {
                RouterConnectorType.MIKROTIK_BINARY_API ->
                    urlPort.takeIf { it in 1..65535 && it != 8728 }
                        ?: router.port.takeIf { it in 1..65535 && it !in setOf(22, 80, 8728) }
                        ?: 8729
                RouterConnectorType.UNIFI_REST_HTTPS ->
                    if (urlPort in 1..65535) urlPort else router.port.takeIf { it in 1..65535 && it !in setOf(22, 80, 8728) } ?: 8443
                RouterConnectorType.MIKROTIK_REST_HTTPS,
                RouterConnectorType.WEB_ADMIN ->
                    if (urlPort in 1..65535) urlPort else router.port.takeIf { it in 1..65535 && it !in setOf(22, 80, 8728) } ?: 443
                RouterConnectorType.SSH_CLI,
                RouterConnectorType.OPENWRT_SSH ->
                    if (urlPort in 1..65535) urlPort else 443
            }
        }
    }
}
