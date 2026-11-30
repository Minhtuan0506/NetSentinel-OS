package com.lanwan.sentinel.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.model.*
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun HyperCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 24.dp,
    padding: Dp = 16.dp,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val p = LocalHyperPalette.current
    val shape = RoundedCornerShape(cornerRadius)
    Surface(
        modifier = modifier
            .clip(shape)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
        shape = shape,
        color = p.surface,
        border = BorderStroke(1.dp, p.border),
        shadowElevation = if (p.isDark) 0.dp else 1.5.dp
    ) {
        Column(
            modifier = Modifier.padding(padding),
            content = content
        )
    }
}

/**
 * Iconic HyperOS 4 Control Center Big Squircle Toggle Tile.
 */
@Composable
fun HyperControlTile(
    title: String,
    subtitle: String,
    icon: ImageVector,
    active: Boolean,
    accentColor: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val p = LocalHyperPalette.current
    val bgColor by animateColorAsState(
        targetValue = if (active) accentColor else p.surface,
        animationSpec = tween(220),
        label = "tileBg"
    )
    val contentColor by animateColorAsState(
        targetValue = if (active) Color.White else p.textPrimary,
        animationSpec = tween(220),
        label = "tileFg"
    )
    val subColor by animateColorAsState(
        targetValue = if (active) Color.White.copy(alpha = 0.84f) else p.textSecondary,
        animationSpec = tween(220),
        label = "tileSub"
    )
    val shape = RoundedCornerShape(24.dp)

    Surface(
        modifier = modifier
            .height(106.dp)
            .clip(shape)
            .clickable(onClick = onClick),
        shape = shape,
        color = bgColor,
        border = if (active) null else BorderStroke(1.dp, p.border),
        shadowElevation = if (active) 4.dp else if (p.isDark) 0.dp else 1.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(14.dp),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(
                            if (active) Color.White.copy(alpha = 0.22f)
                            else accentColor.copy(alpha = 0.13f)
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = title,
                        tint = if (active) Color.White else accentColor,
                        modifier = Modifier.size(21.dp)
                    )
                }
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (active) Color.White else p.textMuted.copy(alpha = 0.35f))
                )
            }
            Column {
                Text(
                    text = title,
                    color = contentColor,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 14.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitle,
                    color = subColor,
                    fontSize = 11.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

/**
 * HyperOS 4 Dynamic Island-style Status Header Pill.
 */
@Composable
fun HyperIslandHeader(
    title: String,
    subtitle: String,
    vpnActive: Boolean,
    collectorActive: Boolean,
    rxBytesSec: Long,
    txBytesSec: Long,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit
) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 22.sp,
                letterSpacing = (-0.5).sp
            )
            Text(
                text = subtitle,
                color = p.textSecondary,
                fontSize = 12.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Live status pill
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(p.surface)
                    .border(1.dp, p.border, RoundedCornerShape(50))
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(
                            when {
                                vpnActive && collectorActive -> HyperColors.HyperEmerald
                                vpnActive || collectorActive -> HyperColors.HyperBlue
                                else -> p.textMuted.copy(alpha = 0.4f)
                            }
                        )
                )
                Text(
                    text = if (vpnActive) "↓${formatSpeed(rxBytesSec)} ↑${formatSpeed(txBytesSec)}"
                    else if (collectorActive) "SOC LIVE"
                    else "STANDBY",
                    color = p.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }

            IconButton(
                onClick = onToggleTheme,
                modifier = Modifier
                    .size(36.dp)
                    .clip(CircleShape)
                    .background(p.surface)
                    .border(1.dp, p.border, CircleShape)
            ) {
                Icon(
                    imageVector = if (darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                    contentDescription = "Đổi giao diện Sáng/Tối",
                    tint = p.textPrimary,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@Composable
fun HyperTrafficSparkline(
    samples: List<TrafficSample>,
    modifier: Modifier = Modifier
) {
    val p = LocalHyperPalette.current
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas

        // Subtle horizontal gridlines
        for (i in 1..3) {
            val y = h * (i / 4f)
            drawLine(
                color = p.border.copy(alpha = 0.7f),
                start = Offset(0f, y),
                end = Offset(w, y),
                strokeWidth = 1f
            )
        }

        if (samples.size < 2) return@Canvas
        val maxVal = samples.maxOf { maxOf(it.rxBytesPerSec, it.txBytesPerSec) }.coerceAtLeast(1024L).toFloat()
        val stepX = w / (samples.size - 1).coerceAtLeast(1)

        fun drawSeries(values: List<Float>, strokeColor: Color) {
            val linePath = Path()
            val fillPath = Path()
            values.forEachIndexed { idx, v ->
                val x = idx * stepX
                val y = h - (v / maxVal).coerceIn(0f, 1f) * (h - 8f) - 4f
                if (idx == 0) {
                    linePath.moveTo(x, y)
                    fillPath.moveTo(x, h)
                    fillPath.lineTo(x, y)
                } else {
                    linePath.lineTo(x, y)
                    fillPath.lineTo(x, y)
                }
            }
            fillPath.lineTo(w, h)
            fillPath.close()

            drawPath(
                path = fillPath,
                brush = Brush.verticalGradient(
                    colors = listOf(strokeColor.copy(alpha = 0.22f), Color.Transparent)
                )
            )
            drawPath(
                path = linePath,
                color = strokeColor,
                style = Stroke(width = 3.5f, cap = StrokeCap.Round)
            )
        }

        drawSeries(samples.map { it.rxBytesPerSec.toFloat() }, HyperColors.HyperEmerald)
        drawSeries(samples.map { it.txBytesPerSec.toFloat() }, HyperColors.HyperBlue)
    }
}

@Composable
fun HyperBadge(
    text: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 9.dp, vertical = 3.dp)
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1
        )
    }
}

@Composable
fun HyperSectionTitle(
    title: String,
    actionText: String? = null,
    onAction: (() -> Unit)? = null
) {
    val p = LocalHyperPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = title,
            color = p.textPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 15.5.sp
        )
        if (actionText != null && onAction != null) {
            Text(
                text = actionText,
                color = HyperColors.HyperBlue,
                fontWeight = FontWeight.SemiBold,
                fontSize = 13.sp,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(onClick = onAction)
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }
    }
}

@Composable
fun HyperSegmentedTabs(
    tabs: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val p = LocalHyperPalette.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(p.surfaceSubtle)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        tabs.forEachIndexed { idx, label ->
            val selected = idx == selectedIndex
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (selected) p.surface else Color.Transparent)
                    .clickable { onSelect(idx) }
                    .padding(vertical = 8.dp, horizontal = 4.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    color = if (selected) HyperColors.HyperBlue else p.textSecondary,
                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

enum class MainNavTab(val label: String, val icon: ImageVector) {
    DASHBOARD("Tổng quan", Icons.Rounded.Dashboard),
    DEVICES("Thiết bị", Icons.Rounded.Devices),
    PACKETS("Gói tin", Icons.Rounded.Shield),
    AI_SOC("AI SOC", Icons.Rounded.AutoAwesome),
    WAN_TOOLS("WAN / IT", Icons.Rounded.Terminal)
}

@Composable
fun HyperCapsuleBottomBar(
    selectedTab: MainNavTab,
    unackedAlerts: Int,
    onSelect: (MainNavTab) -> Unit
) {
    val p = LocalHyperPalette.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(30.dp),
            color = p.navCapsule,
            border = BorderStroke(1.dp, p.border),
            shadowElevation = if (p.isDark) 6.dp else 10.dp
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                MainNavTab.entries.forEach { tab ->
                    val selected = tab == selectedTab
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(22.dp))
                            .background(if (selected) HyperColors.HyperBlue.copy(alpha = 0.14f) else Color.Transparent)
                            .clickable { onSelect(tab) }
                            .padding(vertical = 7.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Box {
                                Icon(
                                    imageVector = tab.icon,
                                    contentDescription = tab.label,
                                    tint = if (selected) HyperColors.HyperBlue else p.textMuted,
                                    modifier = Modifier.size(22.dp)
                                )
                                if (tab == MainNavTab.PACKETS && unackedAlerts > 0) {
                                    Box(
                                        modifier = Modifier
                                            .align(Alignment.TopEnd)
                                            .offset(x = 4.dp, y = (-2).dp)
                                            .size(8.dp)
                                            .clip(CircleShape)
                                            .background(HyperColors.HyperCrimson)
                                    )
                                }
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = tab.label,
                                color = if (selected) HyperColors.HyperBlue else p.textMuted,
                                fontSize = 10.sp,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                maxLines = 1
                            )
                        }
                    }
                }
            }
        }
    }
}

fun categoryIcon(cat: DeviceCategory): ImageVector = when (cat) {
    DeviceCategory.ROUTER -> Icons.Rounded.Router
    DeviceCategory.MODEM -> Icons.Rounded.SettingsInputAntenna
    DeviceCategory.SWITCH_AP -> Icons.Rounded.Hub
    DeviceCategory.CAMERA_NVR -> Icons.Rounded.Videocam
    DeviceCategory.PC_WORKSTATION -> Icons.Rounded.Computer
    DeviceCategory.SERVER_NAS -> Icons.Rounded.Dns
    DeviceCategory.PRINTER -> Icons.Rounded.Print
    DeviceCategory.MOBILE -> Icons.Rounded.Smartphone
    DeviceCategory.IOT -> Icons.Rounded.Memory
    DeviceCategory.UNKNOWN -> Icons.Rounded.DeviceUnknown
}

fun riskColor(risk: RiskLevel): Color = when (risk) {
    RiskLevel.SAFE -> HyperColors.HyperEmerald
    RiskLevel.LOW -> HyperColors.HyperBlue
    RiskLevel.MEDIUM -> HyperColors.HyperAmber
    RiskLevel.HIGH -> Color(0xFFFF6B00)
    RiskLevel.CRITICAL -> HyperColors.HyperCrimson
}

fun severityColor(sev: AlertSeverity): Color = when (sev) {
    AlertSeverity.INFO -> HyperColors.HyperBlue
    AlertSeverity.WARNING -> HyperColors.HyperAmber
    AlertSeverity.HIGH -> Color(0xFFFF6B00)
    AlertSeverity.CRITICAL -> HyperColors.HyperCrimson
}

fun formatBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
    bytes >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> "$bytes B"
}

fun formatSpeed(bytesPerSec: Long): String = when {
    bytesPerSec >= 1024L * 1024L -> String.format(Locale.US, "%.1fM/s", bytesPerSec / (1024.0 * 1024.0))
    bytesPerSec >= 1024L -> String.format(Locale.US, "%.0fK/s", bytesPerSec / 1024.0)
    else -> "${bytesPerSec}B/s"
}

fun formatTimestamp(ms: Long): String =
    SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(ms))
