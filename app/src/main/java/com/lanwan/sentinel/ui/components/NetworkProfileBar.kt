package com.lanwan.sentinel.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.model.NetworkProfile
import com.lanwan.sentinel.ui.MainViewModel
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette

/**
 * Compact global Network Profile Switcher bar placed directly below HyperIslandHeader.
 * Visible on ALL tabs so the user always sees which isolated Network Profile is active
 * and can switch, create a clean blank profile, rename, or delete in 1 tap.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NetworkProfileStrip(
    vm: MainViewModel,
    onSwitchToSimpleMode: (() -> Unit)? = null
) {
    val p = LocalHyperPalette.current
    val profiles by vm.repo.networkProfiles.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val devices by vm.repo.devices.collectAsStateWithLifecycle()
    val forensics by vm.repo.lastForensicsReport.collectAsStateWithLifecycle()

    var showManager by remember { mutableStateOf(false) }
    var showCreateDialog by remember { mutableStateOf(false) }

    val activeProfile = remember(profiles, activeProfileId) {
        profiles.firstOrNull { it.id == activeProfileId }
    }
    val displayName = activeProfile?.name?.ifBlank { null }
        ?: NetworkContextManager.describeNetworkLabel(localNet)
    val subLine = remember(activeProfile, localNet, wan, devices.size, profiles.size) {
        buildList {
            if (localNet.isConnected) {
                if (localNet.transportType.equals("CELLULAR", ignoreCase = true)) {
                    add("4G/5G")
                } else {
                    if (localNet.subnetCidr.isNotBlank()) add(localNet.subnetCidr)
                    else if (localNet.gatewayIp.isNotBlank()) add("GW ${localNet.gatewayIp}")
                }
                if (activeProfile?.gatewayModel?.isNotBlank() == true) {
                    add(activeProfile.gatewayModel.take(18))
                } else if (NetworkContextManager.isValidPublicWanIp(wan.publicIp)) {
                    add("WAN ${wan.publicIp}")
                }
            } else {
                add("Ngoại tuyến")
            }
            add("${devices.size} máy")
            if (profiles.size > 1) add("${profiles.size} Profile")
        }.joinToString(" • ")
    }

    val transportIcon = profileTransportIcon(activeProfile?.transportType ?: localNet.transportType, localNet.isConnected)
    val accent = when {
        !localNet.isConnected -> p.textMuted
        localNet.transportType.equals("CELLULAR", ignoreCase = true) -> HyperColors.HyperAmber
        else -> HyperColors.HyperBlue
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp)
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(18.dp))
            .clickable { showManager = true },
        shape = RoundedCornerShape(18.dp),
        color = p.surface,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.28f)),
        shadowElevation = if (p.isDark) 0.dp else 1.5.dp
    ) {
        val fontScale = LocalDensity.current.fontScale
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 7.dp)
        ) {
            val useStackedLayout = maxWidth < 380.dp || fontScale >= 1.3f
            if (useStackedLayout) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        ProfileStripIdentity(
                            transportIcon = transportIcon,
                            accent = accent,
                            displayName = displayName,
                            subLine = subLine,
                            isConnected = localNet.isConnected,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.End),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        ProfileStripActions(
                            onSwitchToSimpleMode = onSwitchToSimpleMode,
                            onOpenManager = { showManager = true },
                            onOpenCreate = { showCreateDialog = true }
                        )
                    }
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ProfileStripIdentity(
                        transportIcon = transportIcon,
                        accent = accent,
                        displayName = displayName,
                        subLine = subLine,
                        isConnected = localNet.isConnected,
                        modifier = Modifier.weight(1f)
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        ProfileStripActions(
                            onSwitchToSimpleMode = onSwitchToSimpleMode,
                            onOpenManager = { showManager = true },
                            onOpenCreate = { showCreateDialog = true }
                        )
                    }
                }
            }
        }
    }

    if (showManager) {
        NetworkProfileManagerDialog(
            vm = vm,
            onDismiss = { showManager = false },
            onRequestCreateNew = {
                showManager = false
                showCreateDialog = true
            }
        )
    }

    if (showCreateDialog) {
        val lastGwSig = forensics?.gatewaySig
        CreateNetworkProfileDialog(
            suggestedName = NetworkContextManager.suggestProfileName(localNet, wan, lastGwSig),
            liveSummary = NetworkContextManager.describeNetworkLabel(localNet),
            isConnected = localNet.isConnected,
            onDismiss = { showCreateDialog = false },
            onCreate = { name, bindCurrent ->
                vm.createFreshNetworkProfile(name, bindCurrent)
                showCreateDialog = false
            }
        )
    }
}

@Composable
internal fun NetworkProfileManagerDialog(
    vm: MainViewModel,
    onDismiss: () -> Unit,
    onRequestCreateNew: () -> Unit
) {
    val p = LocalHyperPalette.current
    val profiles by vm.repo.networkProfiles.collectAsStateWithLifecycle()
    val activeProfileId by vm.repo.activeProfileId.collectAsStateWithLifecycle()
    val autoSwitch by vm.repo.autoProfileSwitchEnabled.collectAsStateWithLifecycle()
    val localNet by vm.repo.localNetwork.collectAsStateWithLifecycle()
    val wan by vm.repo.wanTelemetry.collectAsStateWithLifecycle()
    val routers by vm.repo.routers.collectAsStateWithLifecycle()

    var renamingProfile by remember { mutableStateOf<NetworkProfile?>(null) }
    var deletingProfile by remember { mutableStateOf<NetworkProfile?>(null) }
    var confirmCleanProfile by remember { mutableStateOf(false) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .systemBarsPadding()
                .imePadding()
                .fillMaxWidth(0.94f)
                .heightIn(max = 650.dp),
            shape = RoundedCornerShape(26.dp),
            color = p.background,
            border = BorderStroke(1.dp, p.border),
            shadowElevation = 12.dp
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = "Profile Mạng riêng biệt (${profiles.size})",
                            color = p.textPrimary,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 17.sp
                        )
                        Text(
                            text = "Mỗi Profile tách riêng 100% thiết bị, cảnh báo, chat AI, Router & luật LAN.",
                            color = p.textSecondary,
                            fontSize = 11.5.sp
                        )
                    }
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Rounded.Close, contentDescription = "Đóng", tint = p.textSecondary)
                    }
                }

                // Current live network telemetry box + auto-switch toggle
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = p.surface,
                    border = BorderStroke(1.dp, p.border)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Mạng thực tế đang kết nối",
                                color = HyperColors.HyperBlue,
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.sp
                            )
                            HyperBadge(
                                if (localNet.isConnected) localNet.transportType else "OFFLINE",
                                if (localNet.isConnected) HyperColors.HyperEmerald else p.textMuted
                            )
                        }
                        Text(
                            text = buildString {
                                if (!localNet.isConnected) {
                                    append("Chưa có kết nối mạng")
                                } else {
                                    if (localNet.transportType.equals("WI-FI", ignoreCase = true)) {
                                        append("SSID: ${localNet.wifiSsid.ifBlank { "Ẩn (bật GPS để hiện tên Wi-Fi)" }}")
                                    } else {
                                        append("Kết nối: ${localNet.transportType}")
                                    }
                                    if (localNet.subnetCidr.isNotBlank()) append(" • Subnet: ${localNet.subnetCidr}")
                                    if (localNet.gatewayIp.isNotBlank()) append(" • GW: ${localNet.gatewayIp}")
                                    if (NetworkContextManager.isValidPublicWanIp(wan.publicIp)) {
                                        append("\nWAN: ${wan.publicIp}")
                                        if (wan.isp.isNotBlank() && wan.isp != "—") append(" (${wan.isp})")
                                    }
                                }
                            },
                            color = p.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp,
                            lineHeight = 14.sp
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Tự đổi Profile khi qua mạng mới",
                                color = p.textPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.weight(1f)
                            )
                            Switch(
                                checked = autoSwitch,
                                onCheckedChange = { vm.setAutoProfileSwitch(it) }
                            )
                        }
                    }
                }

                // Primary Create Fresh Profile button
                HyperPrimaryButton(
                    text = "Tạo Profile mới cho mạng này (Trắng sạch)",
                    icon = Icons.Rounded.AddCircleOutline,
                    accentColor = HyperColors.HyperEmerald,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = onRequestCreateNew
                )

                // List of all profiles
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(profiles, key = { it.id }, contentType = { "network_profile" }) { prof ->
                        val isActive = prof.id == activeProfileId
                        val boundRoutersCount = routers.count { it.networkProfileId == prof.id }
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(18.dp))
                                .clickable {
                                    if (!isActive) {
                                        vm.switchNetworkProfile(prof.id)
                                        onDismiss()
                                    }
                                },
                            shape = RoundedCornerShape(18.dp),
                            color = p.surface,
                            border = BorderStroke(
                                width = if (isActive) 1.6.dp else 1.dp,
                                color = if (isActive) HyperColors.HyperBlue else p.border
                            )
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Icon(
                                            imageVector = profileTransportIcon(prof.transportType, true),
                                            contentDescription = null,
                                            tint = if (isActive) HyperColors.HyperBlue else p.textSecondary,
                                            modifier = Modifier.size(18.dp)
                                        )
                                        Column(Modifier.weight(1f)) {
                                            Text(
                                                text = prof.name,
                                                color = p.textPrimary,
                                                fontWeight = FontWeight.Bold,
                                                fontSize = 13.5.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            val fpLine = buildList {
                                                if (prof.gatewayModel.isNotBlank()) add(prof.gatewayModel)
                                                if (prof.ispName.isNotBlank()) add(prof.ispName.split(" ", ",").take(2).joinToString(" "))
                                                if (prof.ssid.isNotBlank()) add(prof.ssid)
                                                if (prof.subnetCidr.isNotBlank()) add(prof.subnetCidr)
                                                else if (prof.gatewayIp.isNotBlank()) add("GW ${prof.gatewayIp}")
                                                if (prof.gatewayMac.isNotBlank()) add("MAC ${prof.gatewayMac.takeLast(8)}")
                                                else if (prof.lastPublicIp.isNotBlank()) add("WAN ${prof.lastPublicIp}")
                                            }.joinToString(" • ").ifBlank { "Hồ sơ thủ công" }
                                            Text(
                                                text = fpLine,
                                                color = p.textMuted,
                                                fontFamily = FontFamily.Monospace,
                                                fontSize = 10.sp,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                    if (isActive) {
                                        HyperBadge("Đang dùng", HyperColors.HyperEmerald)
                                    } else if (!prof.autoMatched) {
                                        HyperBadge("Lưu trữ", p.textMuted)
                                    }
                                }

                                // Counters row
                                Row(
                                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    HyperBadge("${prof.devices.size} thiết bị", HyperColors.HyperBlue)
                                    HyperBadge("${prof.alerts.size} cảnh báo", if (prof.alerts.isNotEmpty()) HyperColors.HyperAmber else p.textMuted)
                                    HyperBadge("${prof.aiMessages.size} chat AI", HyperColors.HyperIndigo)
                                    if (boundRoutersCount > 0) {
                                        HyperBadge("$boundRoutersCount Router", HyperColors.HyperEmerald)
                                    }
                                }

                                // Actions row
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    if (!isActive) {
                                        HyperPrimaryButton(
                                            text = "Chuyển sang",
                                            icon = Icons.Rounded.SwapHoriz,
                                            compact = true,
                                            modifier = Modifier.weight(1f),
                                            onClick = {
                                                vm.switchNetworkProfile(prof.id)
                                                onDismiss()
                                            }
                                        )
                                        if (localNet.isConnected) {
                                            HyperTonalButton(
                                                text = "Gắn mạng này",
                                                compact = true,
                                                onClick = {
                                                    vm.bindCurrentNetworkToProfile(prof.id)
                                                    onDismiss()
                                                }
                                            )
                                        }
                                    } else {
                                        HyperTonalButton(
                                            text = "Làm sạch Profile này",
                                            icon = Icons.Rounded.CleaningServices,
                                            compact = true,
                                            accentColor = HyperColors.HyperAmber,
                                            modifier = Modifier.weight(1f),
                                            onClick = {
                                                confirmCleanProfile = true
                                            }
                                        )
                                    }
                                    IconButton(
                                        onClick = { renamingProfile = prof },
                                        modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                                    ) {
                                        Icon(Icons.Rounded.Edit, contentDescription = "Đổi tên", tint = p.textSecondary, modifier = Modifier.size(18.dp))
                                    }
                                    IconButton(
                                        onClick = { deletingProfile = prof },
                                        modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                                    ) {
                                        Icon(Icons.Rounded.DeleteOutline, contentDescription = "Xóa Profile", tint = HyperColors.HyperCrimson, modifier = Modifier.size(18.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    renamingProfile?.let { target ->
        var draftName by remember(target.id) { mutableStateOf(target.name) }
        AlertDialog(
            onDismissRequest = { renamingProfile = null },
            title = { Text("Đổi tên Profile Mạng") },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    OutlinedTextField(
                        value = draftName,
                        onValueChange = { draftName = it },
                        label = { Text("Tên gợi nhớ (VD: Nhà riêng, Văn phòng Q1)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        vm.renameNetworkProfile(target.id, draftName)
                        renamingProfile = null
                    },
                    enabled = draftName.isNotBlank()
                ) { Text("Lưu tên") }
            },
            dismissButton = {
                TextButton(onClick = { renamingProfile = null }) { Text("Hủy") }
            }
        )
    }

    deletingProfile?.let { target ->
        AlertDialog(
            onDismissRequest = { deletingProfile = null },
            title = { Text("Xóa Profile Mạng?", fontWeight = FontWeight.Bold) },
            text = {
                Text("Xóa vĩnh viễn Profile '${target.name}' cùng toàn bộ ${target.devices.size} thiết bị, ${target.alerts.size} cảnh báo và ${target.aiMessages.size} tin nhắn AI đã lưu trong hồ sơ này?")
            },
            confirmButton = {
                Button(
                    onClick = {
                        vm.deleteNetworkProfile(target.id)
                        deletingProfile = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = HyperColors.HyperCrimson)
                ) { Text("Xóa Profile") }
            },
            dismissButton = {
                TextButton(onClick = { deletingProfile = null }) { Text("Hủy") }
            }
        )
    }

    if (confirmCleanProfile) {
        AlertDialog(
            onDismissRequest = { confirmCleanProfile = false },
            title = { Text("Làm sạch Profile hiện tại?", fontWeight = FontWeight.Bold) },
            text = {
                Text("Toàn bộ danh sách thiết bị, cảnh báo, lịch sử chat AI và báo cáo trong Profile đang dùng sẽ được xóa trắng để quét mới lại từ đầu. Các Profile khác vẫn được giữ nguyên.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmCleanProfile = false
                        vm.resetCurrentNetworkWorkspace()
                        onDismiss()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = HyperColors.HyperAmber)
                ) { Text("Làm sạch ngay") }
            },
            dismissButton = {
                TextButton(onClick = { confirmCleanProfile = false }) { Text("Hủy") }
            }
        )
    }
}

@Composable
internal fun CreateNetworkProfileDialog(
    suggestedName: String,
    liveSummary: String,
    isConnected: Boolean,
    onDismiss: () -> Unit,
    onCreate: (name: String, bindCurrentNetwork: Boolean) -> Unit
) {
    // Initialize ONCE when dialog opens so background WAN/forensics refreshes never clobber user typing
    var profileName by remember { mutableStateOf(suggestedName) }
    var bindCurrent by remember { mutableStateOf(isConnected) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Tạo Profile Mạng mới") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Profile mới sẽ hoàn toàn trống sạch (0 thiết bị cũ, 0 cảnh báo cũ, 0 chat AI cũ) để bạn quản lý riêng mạng này.",
                    fontSize = 12.sp
                )
                OutlinedTextField(
                    value = profileName,
                    onValueChange = { profileName = it },
                    label = { Text("Tên Profile (VD: Nhà riêng, Quán Cafe, Công ty)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (isConnected) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("Gắn mạng đang kết nối", fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
                            Text(liveSummary, fontFamily = FontFamily.Monospace, fontSize = 10.5.sp)
                        }
                        Switch(checked = bindCurrent, onCheckedChange = { bindCurrent = it })
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onCreate(profileName.trim(), bindCurrent) },
                enabled = profileName.isNotBlank()
            ) { Text("Tạo & Chuyển ngay") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Hủy") }
        }
    )
}

@Composable
private fun ProfileStripIdentity(
    transportIcon: ImageVector,
    accent: Color,
    displayName: String,
    subLine: String,
    isConnected: Boolean,
    modifier: Modifier = Modifier
) {
    val p = LocalHyperPalette.current
    Box(
        modifier = Modifier
            .size(28.dp)
            .clip(CircleShape)
            .background(accent.copy(alpha = 0.14f)),
        contentAlignment = Alignment.Center
    ) {
        Icon(transportIcon, contentDescription = null, tint = accent, modifier = Modifier.size(15.dp))
    }

    Column(modifier = modifier) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                text = displayName,
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 12.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false)
            )
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(if (isConnected) HyperColors.HyperEmerald else p.textMuted)
            )
        }
        Text(
            text = subLine,
            color = p.textSecondary,
            fontSize = 10.5.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun ProfileStripActions(
    onSwitchToSimpleMode: (() -> Unit)?,
    onOpenManager: () -> Unit,
    onOpenCreate: () -> Unit
) {
    val p = LocalHyperPalette.current
    if (onSwitchToSimpleMode != null) {
        Surface(
            shape = RoundedCornerShape(50),
            color = HyperColors.HyperEmerald.copy(alpha = if (p.isDark) 0.22f else 0.12f),
            modifier = Modifier
                .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                .clip(RoundedCornerShape(50))
                .clickable(onClick = onSwitchToSimpleMode)
        ) {
            Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp)) {
                Text(
                    text = "Phổ thông",
                    color = HyperColors.HyperEmerald,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    softWrap = false
                )
            }
        }
    }

    Surface(
        shape = RoundedCornerShape(50),
        color = HyperColors.HyperBlue.copy(alpha = if (p.isDark) 0.22f else 0.11f),
        modifier = Modifier
            .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
            .clip(RoundedCornerShape(50))
            .clickable(onClick = onOpenManager)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Icon(Icons.Rounded.SwapHoriz, contentDescription = "Đổi Profile", tint = HyperColors.HyperBlue, modifier = Modifier.size(14.dp))
            Text(
                "Profile",
                color = HyperColors.HyperBlue,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                softWrap = false
            )
        }
    }

    IconButton(
        onClick = onOpenCreate,
        modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
    ) {
        Box(
            modifier = Modifier
                .size(28.dp)
                .clip(CircleShape)
                .background(HyperColors.HyperEmerald.copy(alpha = if (p.isDark) 0.22f else 0.12f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(Icons.Rounded.Add, contentDescription = "Tạo Profile mới", tint = HyperColors.HyperEmerald, modifier = Modifier.size(16.dp))
        }
    }
}

private fun profileTransportIcon(transportType: String, connected: Boolean): ImageVector {
    if (!connected) return Icons.Rounded.CloudOff
    return when (transportType.uppercase()) {
        "WI-FI" -> Icons.Rounded.Wifi
        "CELLULAR" -> Icons.Rounded.CellTower
        "ETHERNET" -> Icons.Rounded.SettingsEthernet
        else -> Icons.Rounded.FolderShared
    }
}
