package com.lanwan.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.components.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette

object RouterInputValidator {
    fun defaultPort(connector: RouterConnectorType): Int = when (connector) {
        RouterConnectorType.SSH_CLI, RouterConnectorType.OPENWRT_SSH -> 22
        RouterConnectorType.MIKROTIK_BINARY_API -> 8728
        RouterConnectorType.WEB_ADMIN -> 80
        RouterConnectorType.MIKROTIK_REST_HTTPS -> 443
        RouterConnectorType.UNIFI_REST_HTTPS -> 8443
    }

    fun isValidPort(portText: String): Boolean = parseStrictlyValidatedPort(portText) != null

    fun parseStrictlyValidatedPort(portText: String): Int? {
        val parsed = portText.trim().toIntOrNull() ?: return null
        return parsed.takeIf { it in 1..65535 }
    }

    fun parsePortOrDefault(portText: String, connector: RouterConnectorType): Int? {
        val trimmed = portText.trim()
        if (trimmed.isEmpty()) return defaultPort(connector)
        return parseStrictlyValidatedPort(trimmed)
    }

    fun isValidIpv4(raw: String): Boolean {
        val parts = raw.trim().split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it.isDigit() } &&
                (part.toIntOrNull()?.let { it in 0..255 } == true)
        }
    }

    fun isValidIpv4OrCidr(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return false
        val slashCount = trimmed.count { it == '/' }
        if (slashCount > 1) return false
        val ipPart: String
        val prefix: Int?
        if (slashCount == 1) {
            val split = trimmed.split('/')
            ipPart = split[0]
            val p = split[1].toIntOrNull() ?: return false
            if (p !in 8..32) return false
            prefix = p
        } else {
            ipPart = trimmed
            prefix = null
        }
        if (!isValidIpv4(ipPart)) return false
        if (ipPart == "0.0.0.0") return false
        return prefix == null || prefix in 8..32
    }
}

object RouterProfileFormHelper {
    fun defaultPortForConnector(connector: RouterConnectorType): Int =
        RouterInputValidator.defaultPort(connector)

    fun parseValidatedPort(portText: String, connector: RouterConnectorType): Int? =
        RouterInputValidator.parsePortOrDefault(portText, connector)

    fun isValidTcpUdpPort(portText: String): Boolean =
        RouterInputValidator.isValidPort(portText)
}

private enum class DeviceFilter(val label: String) {
    ALL("Tất cả"),
    ROGUE("Chưa cấp phép"),
    ROUTER("Router / Modem"),
    MESH("Node Mesh"),
    SMART_TV("Smart TV / Media"),
    CAMERA("Camera / NVR"),
    PC_SERVER("PC / Server"),
    SWITCH("Switch / AP"),
    OTHER("IoT / Máy in / Khác")
}

@Composable
fun DevicesScreen(
    vm: MainViewModel,
    onSelectDevice: (String) -> Unit
) {
    var subTab by rememberSaveable { mutableIntStateOf(0) }

    Column(modifier = Modifier.fillMaxSize()) {
        Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            HyperSinglePillTabs(
                tabs = listOf("Tài sản LAN", "Router & Site", "Mesh & Wi-Fi"),
                selectedIndex = subTab,
                onSelect = { subTab = it }
            )
        }

        when (subTab) {
            0 -> LanAssetsTab(vm = vm, onSelectDevice = onSelectDevice)
            1 -> RoutersAndSitesTab(vm = vm, onOpenDevice = onSelectDevice)
            2 -> WifiSpectrumTab(vm = vm, onSelectDevice = onSelectDevice)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LanAssetsTab(
    vm: MainViewModel,
    onSelectDevice: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val isScanning by vm.isScanningLan.collectAsStateWithLifecycle()
    val scanProgress by vm.scanProgress.collectAsStateWithLifecycle()
    val scanStatus by vm.scanStatus.collectAsStateWithLifecycle()

    var selectedFilter by remember(activeProfileId) { mutableStateOf(DeviceFilter.ALL) }
    var searchQuery by remember(activeProfileId) { mutableStateOf("") }
    var showAddDialog by remember { mutableStateOf(false) }
    var confirmResetWorkspace by remember { mutableStateOf(false) }

    val filtered = remember(devices, selectedFilter, searchQuery) {
        devices.filter { d ->
            val matchFilter = when (selectedFilter) {
                DeviceFilter.ALL -> true
                DeviceFilter.ROGUE -> !d.isTrusted
                DeviceFilter.ROUTER -> d.category == DeviceCategory.ROUTER || d.category == DeviceCategory.MODEM || d.isGateway
                DeviceFilter.MESH -> d.category == DeviceCategory.MESH_NODE
                DeviceFilter.SMART_TV -> d.category == DeviceCategory.SMART_TV_MEDIA
                DeviceFilter.CAMERA -> d.category == DeviceCategory.CAMERA_NVR
                DeviceFilter.PC_SERVER -> d.category == DeviceCategory.PC_WORKSTATION || d.category == DeviceCategory.SERVER_NAS
                DeviceFilter.SWITCH -> d.category == DeviceCategory.SWITCH_AP
                DeviceFilter.OTHER -> d.category in setOf(DeviceCategory.PRINTER, DeviceCategory.MOBILE, DeviceCategory.IOT, DeviceCategory.UNKNOWN)
            }
            val q = searchQuery.trim().lowercase()
            val matchQuery = q.isEmpty() ||
                d.ip.lowercase().contains(q) ||
                d.mac.lowercase().contains(q) ||
                d.displayName.lowercase().contains(q) ||
                d.vendor.lowercase().contains(q)
            matchFilter && matchQuery
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item(key = "lan_search_bar", contentType = "search_bar") {
            val fontScale = LocalDensity.current.fontScale
            BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
                val useCompactBar = maxWidth < 380.dp || fontScale >= 1.25f
                if (useCompactBar) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            modifier = Modifier.fillMaxWidth(),
                            placeholder = { Text("Tìm IP, MAC, hãng, tên thiết bị...", fontSize = 13.sp) },
                            leadingIcon = { Icon(Icons.Rounded.Search, null, modifier = Modifier.size(18.dp)) },
                            singleLine = true,
                            shape = RoundedCornerShape(18.dp)
                        )
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            LanAssetBarActions(
                                isScanning = isScanning,
                                onScan = { vm.startLanDiscovery() },
                                onAdd = { showAddDialog = true },
                                onReset = { confirmResetWorkspace = true }
                            )
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            modifier = Modifier.weight(1f),
                            placeholder = { Text("Tìm IP, MAC, hãng, tên thiết bị...", fontSize = 13.sp) },
                            leadingIcon = { Icon(Icons.Rounded.Search, null, modifier = Modifier.size(18.dp)) },
                            singleLine = true,
                            shape = RoundedCornerShape(18.dp)
                        )
                        LanAssetBarActions(
                            isScanning = isScanning,
                            onScan = { vm.startLanDiscovery() },
                            onAdd = { showAddDialog = true },
                            onReset = { confirmResetWorkspace = true }
                        )
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                DeviceFilter.entries.forEach { f ->
                    val selected = f == selectedFilter
                    FilterChip(
                        selected = selected,
                        onClick = { selectedFilter = f },
                        label = {
                            val countText = if (f == DeviceFilter.ROGUE) {
                                val c = devices.count { !it.isTrusted }
                                if (c > 0) "${f.label} ($c)" else f.label
                            } else f.label
                            Text(countText, fontSize = 12.sp)
                        },
                        shape = RoundedCornerShape(50)
                    )
                }
            }
        }

        if (isScanning) {
            item {
                HyperCard(padding = 12.dp) {
                    Text(scanStatus, color = p.textPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { scanProgress.coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(50)),
                        color = HyperColors.HyperBlue,
                        trackColor = p.surfaceSubtle
                    )
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                HyperCard(padding = 24.dp) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(Icons.Rounded.DevicesOther, null, tint = p.textMuted, modifier = Modifier.size(38.dp))
                        Text("Chưa có thiết bị nào khớp bộ lọc", color = p.textPrimary, fontWeight = FontWeight.SemiBold)
                        Text("Bấm nút Radar để quét toàn bộ thiết bị LAN (ARP, TCP, NetBIOS, SSDP, ONVIF Camera) hoặc bấm '+' để thêm IP WAN/VLAN.", color = p.textSecondary, fontSize = 12.sp)
                        HyperPrimaryButton(
                            text = "Quét toàn bộ mạng LAN ngay",
                            icon = Icons.Rounded.Radar,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { vm.startLanDiscovery() }
                        )
                    }
                }
            }
        } else {
            items(filtered, key = { "${it.uniqueKey}_${it.ip}" }, contentType = { "lan_device" }) { device ->
                DeviceListCard(device = device, onClick = { onSelectDevice(device.ip) })
            }
        }
    }

    if (showAddDialog) {
        AddManualDeviceDialog(
            onDismiss = { showAddDialog = false },
            onAdd = { ip, label, cat ->
                vm.addManualDevice(ip, label, cat)
                showAddDialog = false
            }
        )
    }

    if (confirmResetWorkspace) {
        AlertDialog(
            onDismissRequest = { confirmResetWorkspace = false },
            title = { Text("Dọn sạch dữ liệu mạng hiện tại?") },
            text = {
                Text("Thao tác này sẽ xóa danh sách thiết bị, cảnh báo và kết quả đo trong Profile mạng hiện tại rồi quét mới lại từ đầu. Dữ liệu các Profile mạng khác vẫn được giữ nguyên.")
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa & Quét lại",
                    accentColor = HyperColors.HyperAmber,
                    compact = true,
                    onClick = {
                        confirmResetWorkspace = false
                        vm.resetCurrentNetworkWorkspace()
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { confirmResetWorkspace = false }) { Text("Hủy") }
            }
        )
    }
}

@Composable
private fun RoutersAndSitesTab(
    vm: MainViewModel,
    onOpenDevice: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val routers by vm.repo.routers.collectAsStateWithLifecycle()
    val sites by vm.repo.sites.collectAsStateWithLifecycle()
    val activeSiteId by vm.repo.activeSiteId.collectAsStateWithLifecycle()
    val networkProfiles by vm.repo.networkProfiles.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val mtRest by vm.mikrotikRestState.collectAsStateWithLifecycle()
    val mtRestBusy by vm.mikrotikRestBusy.collectAsStateWithLifecycle()
    val entSnap by vm.enterpriseConnectorState.collectAsStateWithLifecycle()

    val sortedRouters = remember(routers, activeProfileId) {
        routers.sortedByDescending { it.networkProfileId == activeProfileId && activeProfileId.isNotBlank() }
    }

    val (sshPins, tlsPins) = vm.activeProfileRouterPins.collectAsStateWithLifecycle().value
    var retrustTarget by remember { mutableStateOf<Pair<Boolean, String>?>(null) } // isSsh to targetKey

    var showAddRouter by remember { mutableStateOf(false) }
    var showAddSite by remember { mutableStateOf(false) }
    var routerPendingDelete by remember { mutableStateOf<RouterProfile?>(null) }
    var sitePendingDelete by remember { mutableStateOf<CompanySiteProfile?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Multi-Company Site Profiles
        item {
            HyperSectionTitle(
                title = "Hồ sơ Công ty / Chi nhánh (${sites.size})",
                actionText = "+ Lưu mạng này",
                onAction = { showAddSite = true }
            )
        }

        if (sites.isEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text(
                        "Tạo hồ sơ cho từng công ty / văn phòng theo SSID, BSSID, Gateway và Subnet. Khi bạn đến chi nhánh nào, app sẽ tự nhận diện hồ sơ mạng tương ứng.",
                        color = p.textSecondary,
                        fontSize = 12.sp
                    )
                }
            }
        } else {
            item {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    sites.forEach { site ->
                        val active = site.id == activeSiteId
                        FilterChip(
                            selected = active,
                            onClick = { vm.repo.selectCompanySite(site.id) },
                            label = {
                                Text(
                                    "${site.name} (${site.expectedGatewayIp.ifBlank { site.expectedSsid.ifBlank { "Site" } }})",
                                    fontSize = 11.5.sp
                                )
                            },
                            trailingIcon = {
                                IconButton(
                                    onClick = { sitePendingDelete = site },
                                    modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                ) {
                                    Icon(Icons.Rounded.Close, "Xóa site", modifier = Modifier.size(14.dp))
                                }
                            }
                        )
                    }
                }
            }
        }

        // Saved Encrypted Routers
        item {
            HyperSectionTitle(
                title = "Router quản trị (Keystore)",
                actionText = "+ Thêm Router",
                onAction = { showAddRouter = true }
            )
        }

        if (routers.isEmpty()) {
            item {
                HyperCard(padding = 16.dp) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Chưa có Router nào trong Kho Mã hóa", color = p.textPrimary, fontWeight = FontWeight.Bold)
                        Text(
                            "Thêm Router MikroTik REST HTTPS, MikroTik Binary API (8728/8729), Cisco/OpenWrt SSH hoặc Web Admin. Mật khẩu được mã hóa bằng Android Keystore (routers.enc) và tự chống trùng MAC.",
                            color = p.textSecondary,
                            fontSize = 12.sp
                        )
                        HyperPrimaryButton(
                            text = "Thêm Router đầu tiên",
                            icon = Icons.Rounded.Add,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { showAddRouter = true }
                        )
                    }
                }
            }
        } else {
            items(sortedRouters, key = { it.id }, contentType = { "router_profile" }) { rtr ->
                val boundProfile = networkProfiles.firstOrNull { it.id == rtr.networkProfileId }
                val isCurrentProfileRouter = activeProfileId.isNotBlank() && rtr.networkProfileId == activeProfileId
                HyperCard(padding = 14.dp, cornerRadius = 20.dp) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(rtr.name, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp, modifier = Modifier.weight(1f, fill = false), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                HyperBadge(
                                    text = when {
                                        isCurrentProfileRouter -> "Profile này"
                                        boundProfile != null -> boundProfile.name
                                        else -> "Chưa gắn"
                                    },
                                    color = when {
                                        isCurrentProfileRouter -> HyperColors.HyperEmerald
                                        boundProfile != null -> HyperColors.HyperAmber
                                        else -> p.textMuted
                                    }
                                )
                            }
                            Text(rtr.urlOrHost, color = HyperColors.HyperBlue, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                            Text(
                                text = "${rtr.connectorType.labelVi} • MAC: ${rtr.mac.ifBlank { "Chưa nhập" }}",
                                color = p.textSecondary,
                                fontSize = 11.5.sp
                            )
                        }
                        if (!isCurrentProfileRouter && activeProfileId.isNotBlank()) {
                            IconButton(
                                modifier = Modifier.size(48.dp),
                                onClick = {
                                    vm.saveRouterProfileValidated(rtr.copy(networkProfileId = activeProfileId))
                                }
                            ) {
                                Icon(Icons.Rounded.Link, "Gắn vào Profile này", tint = HyperColors.HyperBlue)
                            }
                        }
                        IconButton(
                            modifier = Modifier.size(48.dp),
                            onClick = { routerPendingDelete = rtr }
                        ) {
                            Icon(Icons.Rounded.DeleteOutline, "Xóa router", tint = p.textMuted)
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        when (rtr.connectorType) {
                            RouterConnectorType.MIKROTIK_REST_HTTPS -> {
                                HyperPrimaryButton(
                                    text = if (mtRestBusy) "Đang đọc REST..." else "Đọc RouterOS + Gộp MAC",
                                    icon = Icons.Rounded.Sync,
                                    enabled = !mtRestBusy,
                                    modifier = Modifier.weight(1f),
                                    onClick = { vm.fetchMikroTikRest(rtr) }
                                )
                            }
                            RouterConnectorType.UNIFI_REST_HTTPS, RouterConnectorType.OPENWRT_SSH -> {
                                HyperPrimaryButton(
                                    text = if (mtRestBusy) "Đang kết nối..." else "Đọc ${rtr.connectorType.labelVi.substringBefore(" ")} + Gộp MAC",
                                    icon = Icons.Rounded.Sync,
                                    enabled = !mtRestBusy,
                                    modifier = Modifier.weight(1f),
                                    onClick = { vm.fetchEnterpriseConnector(rtr) }
                                )
                            }
                            else -> {
                                val hostOnly = NetworkContextManager.extractHost(rtr.urlOrHost)
                                HyperPrimaryButton(
                                    text = "Mở bảng điều khiển",
                                    icon = Icons.Rounded.SettingsEthernet,
                                    enabled = hostOnly.isNotBlank(),
                                    modifier = Modifier.weight(1f),
                                    onClick = {
                                        if (hostOnly.isBlank()) {
                                            vm.postToast("Địa chỉ Router không hợp lệ")
                                            return@HyperPrimaryButton
                                        }
                                        if (vm.repo.devices.value.none { it.ip == hostOnly }) {
                                            vm.addManualDevice(hostOnly, rtr.name, DeviceCategory.ROUTER)
                                        }
                                        onOpenDevice(hostOnly)
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }

        // Live UniFi / OpenWrt Connector Output Card
        entSnap?.let { snap ->
            item {
                HyperCard {
                    Text("${snap.vendorLabel} Connector (${snap.host})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                    Spacer(Modifier.height(6.dp))
                    if (snap.error != null) {
                        Text("Lỗi: ${snap.error}", color = HyperColors.HyperCrimson, fontSize = 12.sp)
                    } else {
                        Text(snap.summary, color = HyperColors.HyperBlue, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                        Spacer(Modifier.height(6.dp))
                        snap.devicesOrClients.take(20).forEach { line ->
                            Text("• $line", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                        }
                        if (snap.rawOutput.isNotBlank()) {
                            Spacer(Modifier.height(6.dp))
                            Text(snap.rawOutput.take(1500), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                        }
                    }
                }
            }
        }

        // Live MikroTik REST HTTPS Output Card
        mtRest?.let { snap ->
            item {
                HyperCard {
                    Text("Trạng thái MikroTik REST HTTPS (${snap.url})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.5.sp)
                    Spacer(Modifier.height(6.dp))
                    if (snap.error != null) {
                        Text("Lỗi: ${snap.error}", color = HyperColors.HyperCrimson, fontSize = 12.sp)
                    } else {
                        Text("${snap.identity.ifBlank { snap.boardName }} • RouterOS ${snap.version}", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                        Text("Uptime: ${snap.uptime} • CPU: ${snap.cpuLoad}% • RAM: ${snap.freeMemory}/${snap.totalMemory} • Filter: ${snap.firewallFilterCount}", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                        if (snap.enabledInsecureServices.isNotEmpty()) {
                            Spacer(Modifier.height(5.dp))
                            HyperBadge("CẢNH BÁO Dịch vụ cleartext đang bật: ${snap.enabledInsecureServices.joinToString()}", HyperColors.HyperCrimson)
                        }
                        if (snap.ipServicesSummary.isNotEmpty()) {
                            Spacer(Modifier.height(6.dp))
                            Text("IP Services:", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            snap.ipServicesSummary.take(8).forEach { line ->
                                Text("• $line", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        Text("Interfaces (${snap.interfacesCount}):", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                        snap.interfacesSummary.take(8).forEach { line ->
                            Text("• $line", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                        }
                        if (snap.dhcpLeasesSummary.isNotEmpty()) {
                            Spacer(Modifier.height(6.dp))
                            Text("DHCP Leases (${snap.dhcpLeasesCount}):", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            snap.dhcpLeasesSummary.take(10).forEach { line ->
                                Text("• $line", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                            }
                        }
                        if (snap.recentLogs.isNotEmpty()) {
                            Spacer(Modifier.height(6.dp))
                            Text("Log RouterOS mới nhất (AI có thể phân tích trực tiếp):", color = p.textPrimary, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            snap.recentLogs.take(12).forEach { line ->
                                Text(line, color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                            }
                        }
                    }
                }
            }
        }

        // Router TLS / SSH TOFU Pin Manager
        item(key = "router_tofu_pins", contentType = "router_tofu_pins") {
            HyperCard(padding = 14.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Pin Bảo mật Router (TLS & SSH TOFU)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(
                            "Quản lý dấu vân tay chứng chỉ TLS & khóa SSH đã ghim theo Profile mạng này.",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    HyperBadge("${sshPins.size + tlsPins.size} pin", p.blueInk)
                }
                if (sshPins.isEmpty() && tlsPins.isEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Chưa có TLS/SSH fingerprint nào được ghim trong hồ sơ hiện tại.",
                        color = p.textMuted,
                        fontSize = 11.5.sp
                    )
                } else {
                    Spacer(Modifier.height(8.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        tlsPins.forEach { pin ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = p.surfaceSubtle,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text("TLS • ${pin.targetKey}", style = HyperType.codeMono, color = p.textPrimary, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                                        HyperBadge("SHA-256", HyperColors.HyperBlue)
                                    }
                                    Text(pin.sha256Fingerprint, style = HyperType.codeMono, fontSize = 10.sp, color = p.textSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        HyperOutlineButton(
                                            text = "Tin cậy lại",
                                            compact = true,
                                            accentColor = HyperColors.HyperAmber,
                                            modifier = Modifier.weight(1f),
                                            onClick = { retrustTarget = false to pin.targetKey }
                                        )
                                        HyperOutlineButton(
                                            text = "Xóa pin",
                                            compact = true,
                                            accentColor = HyperColors.HyperCrimson,
                                            modifier = Modifier.weight(1f),
                                            onClick = {
                                                vm.clearRouterPin(pin.targetKey, isSsh = false)
                                            }
                                        )
                                    }
                                }
                            }
                        }
                        sshPins.forEach { pin ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = p.surfaceSubtle,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Text("SSH • ${pin.targetKey}", style = HyperType.codeMono, color = p.textPrimary, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                                        HyperBadge(pin.keyType.ifBlank { "ED25519/RSA" }, HyperColors.HyperIndigo)
                                    }
                                    Text(pin.sha256Fingerprint, style = HyperType.codeMono, fontSize = 10.sp, color = p.textSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        HyperOutlineButton(
                                            text = "Tin cậy lại",
                                            compact = true,
                                            accentColor = HyperColors.HyperAmber,
                                            modifier = Modifier.weight(1f),
                                            onClick = { retrustTarget = true to pin.targetKey }
                                        )
                                        HyperOutlineButton(
                                            text = "Xóa pin",
                                            compact = true,
                                            accentColor = HyperColors.HyperCrimson,
                                            modifier = Modifier.weight(1f),
                                            onClick = {
                                                vm.clearRouterPin(pin.targetKey, isSsh = true)
                                            }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    retrustTarget?.let { (isSsh, targetKey) ->
        val matchingRouters = remember(routers, targetKey) {
            val targetHost = targetKey.substringBeforeLast(":").lowercase()
            val filtered = routers.filter { NetworkContextManager.extractHost(it.urlOrHost).lowercase() == targetHost }
            filtered.ifEmpty { routers }
        }
        var selectedRouterId by remember(matchingRouters) { mutableStateOf(matchingRouters.firstOrNull()?.id.orEmpty()) }
        var newFp by remember(targetKey) { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { retrustTarget = null },
            title = { Text("Tin cậy lại ${if (isSsh) "SSH" else "TLS"} Pin", fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text("Đích: $targetKey", style = HyperType.codeMono, color = p.blueInk)
                    if (matchingRouters.isNotEmpty()) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            matchingRouters.forEach { rtr ->
                                FilterChip(
                                    selected = selectedRouterId == rtr.id,
                                    onClick = { selectedRouterId = rtr.id },
                                    label = { Text(rtr.name, fontSize = 11.sp) }
                                )
                            }
                        }
                    }
                    OutlinedTextField(
                        value = newFp,
                        onValueChange = { newFp = it },
                        label = { Text("SHA-256 Fingerprint mới (>=16 ký tự)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Lưu Pin mới",
                    compact = true,
                    enabled = selectedRouterId.isNotBlank() && newFp.trim().length >= 16,
                    onClick = {
                        if (vm.retrustRouterPin(selectedRouterId, newFp, isSsh = isSsh)) {
                            retrustTarget = null
                        }
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { retrustTarget = null }) { Text("Hủy") }
            }
        )
    }

    if (showAddRouter) {
        AddRouterProfileDialog(
            defaultGateway = localNet.gatewayIp.ifBlank { "192.168.88.1" },
            defaultGatewayMac = localNet.gatewayMac,
            onDismiss = { showAddRouter = false },
            onSave = { prof ->
                if (vm.saveRouterProfileValidated(prof)) showAddRouter = false
            }
        )
    }

    if (showAddSite) {
        var siteName by remember { mutableStateOf(localNet.wifiSsid.ifBlank { "Văn phòng Chính" }) }
        var notes by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showAddSite = false },
            title = { Text("Lưu Hồ sơ Công ty / Site hiện tại") },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(value = siteName, onValueChange = { siteName = it }, label = { Text("Tên Công ty / Chi nhánh") }, singleLine = true)
                    Text(
                        "Tự nhận diện qua:\n• SSID: ${localNet.wifiSsid.ifBlank { "—" }}\n• BSSID: ${localNet.wifiBssid.ifBlank { "—" }}\n• Gateway: ${localNet.gatewayIp}\n• Subnet: ${localNet.subnetCidr}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp
                    )
                    OutlinedTextField(value = notes, onValueChange = { notes = it }, label = { Text("Ghi chú hạ tầng") })
                }
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Lưu Site",
                    compact = true,
                    enabled = siteName.isNotBlank(),
                    onClick = {
                        if (siteName.isNotBlank()) {
                            vm.repo.saveCompanySite(
                                CompanySiteProfile(
                                    id = "",
                                    name = siteName.trim(),
                                    expectedSsid = localNet.wifiSsid,
                                    expectedBssid = localNet.wifiBssid,
                                    expectedGatewayIp = localNet.gatewayIp,
                                    expectedSubnetCidr = localNet.subnetCidr,
                                    notes = notes.trim()
                                )
                            )
                            vm.postToast("Đã lưu hồ sơ công ty '$siteName'")
                            showAddSite = false
                        }
                    }
                )
            },
            dismissButton = { TextButton(onClick = { showAddSite = false }) { Text("Hủy") } }
        )
    }

    routerPendingDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { routerPendingDelete = null },
            title = { Text("Xóa Router khỏi Kho Mã hóa?") },
            text = {
                Text("Bạn có chắc muốn xóa tài khoản Router '${target.name}' (${target.urlOrHost}) khỏi Android Keystore không?")
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa Router",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        vm.repo.deleteRouterProfile(target.id)
                        vm.postToast("Đã xóa Router '${target.name}'")
                        routerPendingDelete = null
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { routerPendingDelete = null }) { Text("Hủy") }
            }
        )
    }

    sitePendingDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { sitePendingDelete = null },
            title = { Text("Xóa Hồ sơ Công ty / Site?") },
            text = {
                Text("Bạn có chắc muốn xóa hồ sơ '${target.name}' (${target.expectedGatewayIp.ifBlank { target.expectedSsid.ifBlank { "Site" } }}) không?")
            },
            confirmButton = {
                HyperPrimaryButton(
                    text = "Xóa Site",
                    accentColor = HyperColors.HyperCrimson,
                    compact = true,
                    onClick = {
                        vm.repo.deleteCompanySite(target.id)
                        vm.postToast("Đã xóa hồ sơ '${target.name}'")
                        sitePendingDelete = null
                    }
                )
            },
            dismissButton = {
                TextButton(onClick = { sitePendingDelete = null }) { Text("Hủy") }
            }
        )
    }
}

@Composable
private fun WifiSpectrumTab(
    vm: MainViewModel,
    onSelectDevice: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val scan by vm.repo.wifiScan.collectAsStateWithLifecycle()
    val scanning by vm.wifiScanning.collectAsStateWithLifecycle()
    val meshReport by vm.repo.lastMeshReport.collectAsStateWithLifecycle()
    val meshBusy by vm.meshBusy.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val roamingHistory by vm.repo.roamingHistory.collectAsStateWithLifecycle()
    var selectedBand by rememberSaveable { mutableStateOf("2.4 GHz") }
    val uniqueAps = remember(scan.accessPoints) {
        scan.accessPoints.distinctBy { "${it.bssid}_${it.frequencyMhz}" }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 0. Enterprise Wi-Fi Mesh Topology, Backhaul & Roaming Inspector Card
        item {
            HyperCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Kiểm toán Hệ thống Wi-Fi Mesh & Roaming", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(
                            text = meshReport?.fastRoamingSummary?.ifBlank { null }
                                ?: "Phát hiện Node Chính/Vệ tinh, tương quan IP LAN, Sticky Client, trùng kênh Backhaul & 802.11r/k/v",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    HyperPrimaryButton(
                        text = if (meshBusy || scanning) "Đang dò..." else "Quét Mesh",
                        icon = Icons.Rounded.WifiTethering,
                        accentColor = HyperColors.HyperIndigo,
                        compact = true,
                        enabled = !meshBusy && !scanning,
                        onClick = { vm.runStandaloneMeshAudit() }
                    )
                }

                val mr = meshReport
                if (mr != null && mr.analyzedAtMs > 0L) {
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        HyperBadge(
                            if (mr.isMeshDetected) "MESH ${mr.nodeCount} NODE (${mr.radioCount} Radio)" else "1 AP ĐƠN (${mr.radioCount} Radio)",
                            if (mr.isMeshDetected) HyperColors.HyperIndigo else HyperColors.HyperBlue
                        )
                        HyperBadge(
                            "Mesh ${mr.meshHealthScore}/100",
                            if (mr.meshHealthScore >= 80) HyperColors.HyperEmerald else if (mr.meshHealthScore >= 60) HyperColors.HyperAmber else HyperColors.HyperCrimson
                        )
                        HyperBadge("Roaming ${mr.roamingScore}/100", HyperColors.HyperBlue)
                        if (mr.stickyClientDetected) HyperBadge("Sticky Client +${mr.stickyClientDeltaDbm}dB!", HyperColors.HyperAmber)
                        if (mr.backhaulOverlapCount > 0) HyperBadge("Trùng kênh (${mr.backhaulOverlapCount})", HyperColors.HyperAmber)
                        if (mr.rogueMeshCount > 0) HyperBadge("Rogue Mesh (${mr.rogueMeshCount})!", HyperColors.HyperCrimson)
                    }

                    if (mr.nodes.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            mr.nodes.forEach { node ->
                                val nodeColor = when {
                                    node.suspectedRogue -> HyperColors.HyperCrimson
                                    node.isCurrentConnected -> HyperColors.HyperEmerald
                                    node.role.startsWith("Node Chính") -> HyperColors.HyperBlue
                                    else -> HyperColors.HyperIndigo
                                }
                                Surface(
                                    shape = RoundedCornerShape(16.dp),
                                    color = p.surfaceSubtle,
                                    border = androidx.compose.foundation.BorderStroke(1.dp, nodeColor.copy(alpha = 0.30f)),
                                    modifier = Modifier.fillMaxWidth(),
                                    enabled = node.matchedLanIp.isNotBlank(),
                                    onClick = { if (node.matchedLanIp.isNotBlank()) onSelectDevice(node.matchedLanIp) }
                                ) {
                                    Column(modifier = Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                                                HyperBadge(node.role, nodeColor)
                                                if (node.isCurrentConnected) HyperBadge("Đang bám", HyperColors.HyperEmerald)
                                            }
                                            Text(
                                                "${node.bestRssiDbm} dBm",
                                                color = if (node.bestRssiDbm >= -67) HyperColors.HyperEmerald else if (node.bestRssiDbm >= -77) HyperColors.HyperAmber else HyperColors.HyperCrimson,
                                                fontFamily = FontFamily.Monospace,
                                                fontWeight = FontWeight.Bold,
                                                fontSize = 12.sp
                                            )
                                        }
                                        Text(node.label, color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                        Text(
                                            text = "BSSID ${node.primaryBssid} • ${if (node.matchedLanIp.isNotBlank()) "LAN ${node.matchedLanIp}" else "Chưa khớp IP LAN"} • ${node.wifiStandardLabel}",
                                            color = p.textSecondary,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.5.sp
                                        )
                                        Text(
                                            text = "Băng tần: ${node.bands.joinToString(", ")} • Kênh: ${node.channels.joinToString(", ")} • " +
                                                "802.11r=${if (node.supports80211r) "BẬT" else "—"} k=${if (node.supports80211k) "BẬT" else "—"} v=${if (node.supports80211v) "BẬT" else "—"}",
                                            color = p.textMuted,
                                            fontSize = 11.sp
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (mr.issues.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        mr.issues.forEach { iss ->
                            Text("⚠ $iss", color = HyperColors.HyperCrimson, fontSize = 11.5.sp, modifier = Modifier.padding(vertical = 2.dp))
                        }
                    }
                    if (mr.recommendations.isNotEmpty()) {
                        Spacer(Modifier.height(4.dp))
                        mr.recommendations.take(2).forEach { rec ->
                            Text("→ $rec", color = HyperColors.HyperBlue, fontSize = 11.5.sp, modifier = Modifier.padding(vertical = 1.dp))
                        }
                    }
                }
            }
        }

        item {
            HyperCard {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Phân tích Phổ Wi-Fi & Chồng kênh RF", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Text(
                            text = if (localNet.wifiSsid.isNotBlank()) "Đang kết nối: ${localNet.wifiSsid} • ${localNet.rssiDbm}dBm • ${localNet.linkSpeedMbps}Mbps" else "Chưa đọc được SSID hiện tại",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    HyperTonalButton(
                        text = if (scanning) "Đang quét..." else "Quét AP",
                        icon = Icons.Rounded.WifiFind,
                        compact = true,
                        enabled = !scanning,
                        onClick = { vm.scanWifiSpectrum() }
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = scan.statusNote,
                    color = if (!scan.permissionGranted || scan.isStaleWarning) HyperColors.HyperAmber else HyperColors.HyperEmerald,
                    fontSize = 11.5.sp
                )
                if (scan.accessPoints.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        HyperBadge("Khuyên dùng 2.4G: Kênh ${scan.recommended24Channel}", HyperColors.HyperEmerald)
                        HyperBadge("Khuyên dùng 5G: Kênh ${scan.recommended5Channel}", HyperColors.HyperBlue)
                    }
                }
            }
        }

        item {
            WifiSpectrumCanvas(
                snapshot = scan,
                selectedBand = selectedBand,
                onBandChange = { selectedBand = it }
            )
        }

        if (scan.congestion.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Mức độ Chồng kênh (Channel Overlap)", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    Spacer(Modifier.height(6.dp))
                    scan.congestion.forEach { c ->
                        val loadColor = when {
                            c.apCount + c.overlappingCount >= 5 -> HyperColors.HyperCrimson
                            c.apCount + c.overlappingCount >= 2 -> HyperColors.HyperAmber
                            else -> HyperColors.HyperEmerald
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${c.band} • CH ${c.channel}",
                                color = p.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.5.sp,
                                maxLines = 1,
                                softWrap = false
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = "${c.apCount} trùng • ${c.overlappingCount} lấn • ${c.strongestRssi}dBm",
                                color = loadColor,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }

        if (roamingHistory.isNotEmpty()) {
            item {
                HyperCard(padding = 14.dp) {
                    Text("Lịch sử Chuyển vùng Wi-Fi (Roaming History • ${roamingHistory.size})", color = p.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.5.sp)
                    Spacer(Modifier.height(6.dp))
                    roamingHistory.take(8).forEach { r ->
                        Text(
                            text = "${formatTimestamp(r.timestampMs)}  ${r.ssid}: ${r.fromBssid.takeLast(8)} -> ${r.toBssid.takeLast(8)} (${r.rssiDbm}dBm, ${r.linkSpeedMbps}Mbps)",
                            color = p.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp
                        )
                    }
                }
            }
        }

        items(uniqueAps, key = { "${it.bssid}_${it.frequencyMhz}" }, contentType = { "wifi_ap" }) { ap ->
            val rssiColor = when {
                ap.rssiDbm >= -60 -> HyperColors.HyperEmerald
                ap.rssiDbm >= -75 -> HyperColors.HyperBlue
                else -> HyperColors.HyperAmber
            }
            HyperCard(padding = 12.dp, cornerRadius = 18.dp) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = ap.ssid.ifBlank { "<Hidden SSID>" },
                                color = p.textPrimary,
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (ap.isCurrentAp) HyperBadge("Đang nối", HyperColors.HyperBlue)
                        }
                        Text("${ap.bssid} • ${ap.vendor}", color = p.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                    HyperBadge("${ap.rssiDbm} dBm", rssiColor)
                }
                Spacer(Modifier.height(5.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    HyperBadge("${ap.band} CH${ap.channel} (${ap.channelWidthMhz}MHz)", HyperColors.HyperCyan)
                    HyperBadge(ap.securitySummary, if (ap.isInsecure) HyperColors.HyperCrimson else HyperColors.HyperEmerald)
                }
            }
        }
    }
}

@Composable
private fun AddRouterProfileDialog(
    defaultGateway: String,
    defaultGatewayMac: String,
    onDismiss: () -> Unit,
    onSave: (RouterProfile) -> Unit
) {
    var name by remember { mutableStateOf("MikroTik Chính") }
    var connector by remember { mutableStateOf(RouterConnectorType.MIKROTIK_REST_HTTPS) }
    var urlOrHost by remember { mutableStateOf("https://$defaultGateway") }
    var portText by remember { mutableStateOf("443") }
    var mac by remember { mutableStateOf(defaultGatewayMac) }
    var username by remember { mutableStateOf("admin") }
    var password by remember { mutableStateOf("") }
    var allowSelfSigned by remember { mutableStateOf(false) }
    val validatedPort = remember(portText, connector) {
        RouterProfileFormHelper.parseValidatedPort(portText, connector)
    }
    val portError = portText.isNotBlank() && validatedPort == null

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Thêm Router vào Keystore Vault", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(7.dp)
            ) {
                OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Tên Router") }, singleLine = true)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    RouterConnectorType.entries.forEach { t ->
                        FilterChip(
                            selected = connector == t,
                            onClick = {
                                connector = t
                                val currentHost = NetworkContextManager.extractHost(urlOrHost).ifBlank { defaultGateway }
                                val defaultPort = RouterInputValidator.defaultPort(t)
                                portText = defaultPort.toString()
                                when (t) {
                                    RouterConnectorType.MIKROTIK_REST_HTTPS -> {
                                        urlOrHost = "https://$currentHost"
                                    }
                                    RouterConnectorType.UNIFI_REST_HTTPS -> {
                                        urlOrHost = "https://$currentHost:$defaultPort"
                                    }
                                    RouterConnectorType.MIKROTIK_BINARY_API -> {
                                        urlOrHost = currentHost
                                    }
                                    RouterConnectorType.SSH_CLI, RouterConnectorType.OPENWRT_SSH -> {
                                        urlOrHost = currentHost
                                        if (t == RouterConnectorType.OPENWRT_SSH && username == "admin") username = "root"
                                    }
                                    else -> {
                                        urlOrHost = "http://$currentHost"
                                    }
                                }
                            },
                            label = { Text(t.labelVi, fontSize = 10.5.sp) }
                        )
                    }
                }
                OutlinedTextField(
                    value = urlOrHost,
                    onValueChange = { urlOrHost = it },
                    label = { Text(if (connector == RouterConnectorType.MIKROTIK_REST_HTTPS) "URL HTTPS (VD: https://192.168.88.1)" else "IP / Hostname") },
                    singleLine = true
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("User") }, modifier = Modifier.weight(0.62f), singleLine = true)
                    OutlinedTextField(
                        value = portText,
                        onValueChange = { portText = it },
                        label = { Text("Port") },
                        isError = portError,
                        modifier = Modifier.weight(0.38f),
                        singleLine = true
                    )
                }
                if (portError) {
                    Text(
                        text = "Cổng không hợp lệ — nhập số trong khoảng 1–65535 (hoặc để trống để dùng mặc định ${RouterProfileFormHelper.defaultPortForConnector(connector)})",
                        color = HyperColors.HyperCrimson,
                        fontSize = 11.sp
                    )
                }
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Password (Mã hóa AES-256-GCM)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
                OutlinedTextField(
                    value = mac,
                    onValueChange = { mac = it },
                    label = { Text("MAC Router (tùy chọn — chống trùng)") },
                    singleLine = true
                )
                if (connector == RouterConnectorType.MIKROTIK_REST_HTTPS ||
                    connector == RouterConnectorType.UNIFI_REST_HTTPS ||
                    connector == RouterConnectorType.MIKROTIK_BINARY_API
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = allowSelfSigned, onCheckedChange = { allowSelfSigned = it })
                        Text("Chấp nhận chứng chỉ tự ký nội bộ (LAN)", fontSize = 11.5.sp)
                    }
                }
            }
        },
        confirmButton = {
            HyperPrimaryButton(
                text = "Lưu mã hóa",
                compact = true,
                enabled = name.isNotBlank() && urlOrHost.isNotBlank() && validatedPort != null,
                onClick = {
                    val effectivePort = validatedPort ?: return@HyperPrimaryButton
                    onSave(
                        RouterProfile(
                            id = "",
                            name = name.trim(),
                            connectorType = connector,
                            urlOrHost = urlOrHost.trim(),
                            port = effectivePort,
                            mac = mac.trim(),
                            username = username.trim(),
                            password = password,
                            allowSelfSignedLan = allowSelfSigned
                        )
                    )
                }
            )
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Hủy") } }
    )
}

@Composable
private fun DeviceListCard(device: NetworkDevice, onClick: () -> Unit) {
    val p = LocalHyperPalette.current
    val accent = when {
        !device.isTrusted -> HyperColors.HyperCrimson
        device.isGateway -> HyperColors.HyperBlue
        device.category == DeviceCategory.CAMERA_NVR -> HyperColors.HyperIndigo
        else -> HyperColors.HyperEmerald
    }

    HyperCard(padding = 14.dp, cornerRadius = 22.dp, onClick = onClick) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(46.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(accent.copy(alpha = 0.13f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(categoryIcon(device.category), null, tint = accent, modifier = Modifier.size(24.dp))
            }

            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = device.displayName,
                        color = p.textPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(6.dp))
                    Box(
                        modifier = Modifier
                            .size(9.dp)
                            .clip(CircleShape)
                            .background(if (device.isOnline) HyperColors.HyperEmerald else p.textMuted.copy(alpha = 0.4f))
                    )
                }

                Text(
                    text = "${device.ip}  •  ${device.mac.ifBlank { "MAC chưa xác định từ Android" }}" +
                        if (device.rttMs >= 0) "  •  ${device.rttMs}ms" else "",
                    color = p.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )

                val identitySub = listOf(device.modelName, device.osHint)
                    .filter { it.isNotBlank() && !it.equals(device.displayName, ignoreCase = true) }
                    .distinct()
                    .joinToString(" • ")
                if (identitySub.isNotBlank()) {
                    Text(
                        text = identitySub,
                        color = HyperColors.HyperBlue,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Row(
                    modifier = Modifier
                        .padding(top = 4.dp)
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    HyperBadge(device.category.labelVi, accent)
                    if (device.detectedFaults.isNotEmpty()) {
                        HyperBadge("${device.detectedFaults.size} lỗi", HyperColors.HyperCrimson)
                    }
                    if (!device.isTrusted) {
                        HyperBadge("THIẾT BỊ LẠ", HyperColors.HyperCrimson)
                    }
                    if (device.openPorts.isNotEmpty()) {
                        HyperBadge("${device.openPorts.size} cổng mở", riskColor(device.riskLevel))
                    }
                    if (device.fingerprintSource.isNotBlank()) {
                        HyperBadge(device.fingerprintSource, HyperColors.HyperCyan)
                    }
                }
            }
            Icon(Icons.Rounded.ChevronRight, null, tint = p.textMuted)
        }
    }
}

@Composable
private fun AddManualDeviceDialog(
    onDismiss: () -> Unit,
    onAdd: (String, String, DeviceCategory) -> Unit
) {
    var ip by remember { mutableStateOf("") }
    var label by remember { mutableStateOf("") }
    var category by remember { mutableStateOf(DeviceCategory.ROUTER) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Thêm Thiết bị LAN / VLAN / WAN", fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = ip,
                    onValueChange = { ip = it },
                    label = { Text("Địa chỉ IP hoặc Hostname") },
                    placeholder = { Text("VD: 192.168.1.1 hoặc 10.0.20.50") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Tên quản trị") },
                    placeholder = { Text("VD: Router MikroTik Chính / NVR Kho") },
                    singleLine = true
                )
                Text("Phân loại thiết bị:", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        DeviceCategory.ROUTER,
                        DeviceCategory.MODEM,
                        DeviceCategory.CAMERA_NVR,
                        DeviceCategory.SWITCH_AP,
                        DeviceCategory.SERVER_NAS,
                        DeviceCategory.PC_WORKSTATION
                    ).forEach { cat ->
                        FilterChip(
                            selected = category == cat,
                            onClick = { category = cat },
                            label = { Text(cat.labelVi, fontSize = 11.sp) }
                        )
                    }
                }
            }
        },
        confirmButton = {
            HyperPrimaryButton(
                text = "Thêm & Giám sát",
                compact = true,
                enabled = ip.isNotBlank(),
                onClick = { if (ip.isNotBlank()) onAdd(ip, label, category) }
            )
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Hủy") }
        }
    )
}

@Composable
private fun LanAssetBarActions(
    isScanning: Boolean,
    onScan: () -> Unit,
    onAdd: () -> Unit,
    onReset: () -> Unit
) {
    FilledTonalIconButton(
        onClick = onScan,
        enabled = !isScanning,
        modifier = Modifier.size(48.dp)
    ) {
        HyperAnimatedScanIcon(
            scanning = isScanning,
            icon = Icons.Rounded.Radar,
            tint = HyperColors.HyperBlue,
            contentDescription = "Quét LAN"
        )
    }
    FilledTonalIconButton(
        onClick = onAdd,
        modifier = Modifier.size(48.dp)
    ) {
        Icon(Icons.Rounded.Add, contentDescription = "Thêm IP LAN/WAN", tint = HyperColors.HyperEmerald)
    }
    FilledTonalIconButton(
        onClick = onReset,
        modifier = Modifier.size(48.dp)
    ) {
        Icon(Icons.Rounded.CleaningServices, contentDescription = "Xóa dữ liệu mạng cũ", tint = HyperColors.HyperAmber)
    }
}
