package com.lanwan.sentinel.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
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
    val haptic = LocalHapticFeedback.current
    val shape = RoundedCornerShape(cornerRadius)
    Surface(
        modifier = modifier
            .clip(shape)
            .then(
                if (onClick != null) {
                    Modifier.clickable {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onClick()
                    }
                } else Modifier
            ),
        shape = shape,
        color = p.surface,
        border = BorderStroke(1.dp, p.border),
        shadowElevation = if (p.isDark) 0.dp else 2.dp
    ) {
        Column(
            modifier = Modifier.padding(padding),
            content = content
        )
    }
}

/**
 * Standardized HyperOS 4 Primary Pill Button:
 * Consistent height, crisp text (supports optional multi-line wrapping for dynamic CTAs),
 * spring press scale & haptic feedback.
 */
@Composable
fun HyperPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    accentColor: Color = HyperColors.HyperBlue,
    compact: Boolean = false,
    maxLines: Int = 1
) {
    val haptic = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.96f else 1f,
        animationSpec = spring(stiffness = 600f),
        label = "btnScale"
    )
    val baseHeight = if (compact) 40.dp else 46.dp
    val multiLine = maxLines > 1

    Button(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            onClick()
        },
        enabled = enabled,
        interactionSource = interaction,
        modifier = modifier
            .then(if (multiLine) Modifier.heightIn(min = baseHeight) else Modifier.height(baseHeight))
            .scale(scale),
        shape = RoundedCornerShape(if (compact) 14.dp else 16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = accentColor,
            contentColor = Color.White,
            disabledContainerColor = accentColor.copy(alpha = 0.35f),
            disabledContentColor = Color.White.copy(alpha = 0.7f)
        ),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = if (multiLine) 7.dp else 0.dp),
        elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp, pressedElevation = 0.dp)
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(if (compact) 16.dp else 18.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            fontWeight = FontWeight.SemiBold,
            fontSize = if (compact) 12.sp else 13.sp,
            lineHeight = if (compact) 16.sp else 18.sp,
            maxLines = maxLines,
            softWrap = multiLine,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Standardized HyperOS 4 Tonal Soft Button for secondary actions.
 */
@Composable
fun HyperTonalButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    accentColor: Color = HyperColors.HyperBlue,
    compact: Boolean = false,
    maxLines: Int = 1
) {
    val p = LocalHyperPalette.current
    val haptic = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.96f else 1f,
        animationSpec = spring(stiffness = 600f),
        label = "tonalScale"
    )
    val baseHeight = if (compact) 40.dp else 46.dp
    val multiLine = maxLines > 1

    Button(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        enabled = enabled,
        interactionSource = interaction,
        modifier = modifier
            .then(if (multiLine) Modifier.heightIn(min = baseHeight) else Modifier.height(baseHeight))
            .scale(scale),
        shape = RoundedCornerShape(if (compact) 14.dp else 16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = accentColor.copy(alpha = if (p.isDark) 0.20f else 0.12f),
            contentColor = accentColor,
            disabledContainerColor = p.surfaceSubtle,
            disabledContentColor = p.textMuted
        ),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = if (multiLine) 7.dp else 0.dp),
        elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp, pressedElevation = 0.dp)
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(if (compact) 16.dp else 18.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            fontWeight = FontWeight.SemiBold,
            fontSize = if (compact) 12.sp else 13.sp,
            lineHeight = if (compact) 16.sp else 18.sp,
            maxLines = maxLines,
            softWrap = multiLine,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun HyperOutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    accentColor: Color? = null,
    compact: Boolean = false
) {
    val p = LocalHyperPalette.current
    val fg = accentColor ?: p.textPrimary
    val borderColor = accentColor?.copy(alpha = 0.45f) ?: p.border
    val haptic = LocalHapticFeedback.current

    OutlinedButton(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        enabled = enabled,
        modifier = modifier.height(if (compact) 40.dp else 46.dp),
        shape = RoundedCornerShape(if (compact) 14.dp else 16.dp),
        border = BorderStroke(1.dp, borderColor),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = fg),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp)
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(if (compact) 16.dp else 18.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            fontWeight = FontWeight.SemiBold,
            fontSize = if (compact) 12.sp else 13.sp,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Iconic HyperOS 4 Control Center Tactile Squircle Tile with spring press & state badge.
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
    val haptic = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.96f else 1f,
        animationSpec = spring(stiffness = 600f),
        label = "tileScale"
    )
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
        targetValue = if (active) Color.White.copy(alpha = 0.86f) else p.textSecondary,
        animationSpec = tween(220),
        label = "tileSub"
    )
    val shape = RoundedCornerShape(24.dp)

    Surface(
        modifier = modifier
            .heightIn(min = 114.dp)
            .scale(scale)
            .clip(shape)
            .clickable(interactionSource = interaction, indication = null) {
                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                onClick()
            },
        shape = shape,
        color = bgColor,
        border = if (active) null else BorderStroke(1.dp, p.border),
        shadowElevation = if (active) 5.dp else if (p.isDark) 0.dp else 1.5.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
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
                        modifier = Modifier.size(19.dp)
                    )
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(
                            if (active) Color.White.copy(alpha = 0.22f)
                            else p.surfaceSubtle
                        )
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = if (active) "BẬT" else "TẮT",
                        color = if (active) Color.White else p.textMuted,
                        fontSize = 9.5.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
            Column {
                Text(
                    text = title,
                    color = contentColor,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitle,
                    color = subColor,
                    fontSize = 11.sp,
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
    aiAutoActive: Boolean = false,
    rxBytesSec: Long,
    txBytesSec: Long,
    darkTheme: Boolean,
    onToggleTheme: () -> Unit
) {
    val p = LocalHyperPalette.current
    val haptic = LocalHapticFeedback.current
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
                fontWeight = FontWeight.ExtraBold,
                fontSize = 21.sp,
                letterSpacing = (-0.5).sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitle,
                color = p.textSecondary,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Spacer(Modifier.width(8.dp))

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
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
                                vpnActive -> HyperColors.HyperEmerald
                                aiAutoActive -> HyperColors.HyperIndigo
                                collectorActive -> HyperColors.HyperBlue
                                else -> p.textMuted.copy(alpha = 0.4f)
                            }
                        )
                )
                Text(
                    text = when {
                        vpnActive -> "↓${formatSpeed(rxBytesSec)} ↑${formatSpeed(txBytesSec)}"
                        aiAutoActive -> "AI GUARD"
                        collectorActive -> "SOC LIVE"
                        else -> "STANDBY"
                    },
                    color = p.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1
                )
            }

            IconButton(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onToggleTheme()
                },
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
    val linePath = remember { Path() }
    val fillPath = remember { Path() }
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas

        for (i in 1..3) {
            val y = h * (i / 4f)
            drawLine(
                color = p.border.copy(alpha = 0.65f),
                start = Offset(0f, y),
                end = Offset(w, y),
                strokeWidth = 1f
            )
        }

        if (samples.size < 2) return@Canvas
        val maxVal = samples.maxOf { maxOf(it.rxBytesPerSec, it.txBytesPerSec) }.coerceAtLeast(1024L).toFloat()
        val stepX = w / (samples.size - 1).coerceAtLeast(1)

        fun drawSeries(values: List<Float>, strokeColor: Color) {
            linePath.reset()
            fillPath.reset()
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
                    colors = listOf(strokeColor.copy(alpha = 0.24f), Color.Transparent)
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
    modifier: Modifier = Modifier,
    onDarkSurface: Boolean = false
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(if (onDarkSurface) Color.White.copy(alpha = 0.20f) else color.copy(alpha = 0.14f))
            .padding(horizontal = 9.dp, vertical = 3.5.dp)
    ) {
        Text(
            text = text,
            color = if (onDarkSurface) Color.White else color,
            fontSize = 10.5.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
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
            fontSize = 15.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (actionText != null && onAction != null) {
            Spacer(Modifier.width(8.dp))
            Text(
                text = actionText,
                color = HyperColors.HyperBlue,
                fontWeight = FontWeight.Bold,
                fontSize = 12.5.sp,
                maxLines = 1,
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(HyperColors.HyperBlue.copy(alpha = 0.10f))
                    .clickable(onClick = onAction)
                    .padding(horizontal = 10.dp, vertical = 4.dp)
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
    val haptic = LocalHapticFeedback.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(44.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(p.surfaceSubtle)
            .border(1.dp, p.border, RoundedCornerShape(16.dp))
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        tabs.forEachIndexed { idx, label ->
            val selected = idx == selectedIndex
            Surface(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(13.dp))
                    .clickable {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSelect(idx)
                    },
                shape = RoundedCornerShape(13.dp),
                color = if (selected) p.surface else Color.Transparent,
                shadowElevation = if (selected && !p.isDark) 1.5.dp else 0.dp
            ) {
                Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 4.dp)) {
                    Text(
                        text = label,
                        color = if (selected) HyperColors.HyperBlue else p.textSecondary,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        fontSize = 12.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

enum class MainNavTab(val label: String, val icon: ImageVector) {
    AI_SOC("Trợ lý AI", Icons.Rounded.AutoAwesome),
    BROWSER("Trình duyệt", Icons.Rounded.Language),
    DEVICES("Thiết bị", Icons.Rounded.Devices),
    DASHBOARD("Giám sát", Icons.Rounded.Shield),
    WAN_TOOLS("Cài đặt", Icons.Rounded.Tune)
}

@Composable
fun HyperCapsuleBottomBar(
    selectedTab: MainNavTab,
    unackedAlerts: Int,
    onSelect: (MainNavTab) -> Unit
) {
    val p = LocalHyperPalette.current
    val haptic = LocalHapticFeedback.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        Color.Transparent,
                        p.background.copy(alpha = 0.88f),
                        p.background.copy(alpha = 0.98f)
                    )
                )
            )
            .navigationBarsPadding()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(30.dp),
            color = p.surface.copy(alpha = 0.98f),
            border = BorderStroke(1.dp, p.border),
            shadowElevation = if (p.isDark) 8.dp else 12.dp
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
                            .clickable {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSelect(tab)
                            }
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
                                if (tab == MainNavTab.DASHBOARD && unackedAlerts > 0) {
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
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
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
    DeviceCategory.MESH_NODE -> Icons.Rounded.WifiTethering
    DeviceCategory.SWITCH_AP -> Icons.Rounded.Hub
    DeviceCategory.SMART_TV_MEDIA -> Icons.Rounded.Tv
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

private val timestampFormatter = object : ThreadLocal<SimpleDateFormat>() {
    override fun initialValue(): SimpleDateFormat = SimpleDateFormat("HH:mm:ss", Locale.US)
}

fun formatTimestamp(ms: Long): String =
    timestampFormatter.get()?.format(Date(ms)) ?: SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(ms))

/**
 * Shared explicit confirmation gate for HIGH_IMPACT AiRouterAction operations
 * across Consumer, Simple AI, IT Pro AI SOC, Dashboard, and Admin Browser screens.
 */
@Composable
fun AiRouterActionHighImpactDialog(
    action: AiRouterAction,
    targetRouterLabel: String,
    displaySummary: String = action.description,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val p = LocalHyperPalette.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = Color(0xFFFF6B00))
                Text("Xác nhận thao tác Router tác động cao", fontSize = 16.sp, fontWeight = FontWeight.Bold)
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Thiết bị đích: ${targetRouterLabel.ifBlank { action.target.labelVi }}",
                    color = HyperColors.HyperBlue,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp
                )
                Text(
                    text = displaySummary.ifBlank { action.description },
                    color = p.textPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 13.sp
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = Color(0xFF0C111B),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "${action.action} -> ${action.payload}",
                        color = Color(0xFFFCA5A5),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(9.dp)
                    )
                }
                Text(
                    text = "⚠ Cảnh báo ảnh hưởng: ${action.safetyReason.ifBlank { "Thao tác tác động cao có thể thay đổi cấu hình mạng/bảo mật hoặc gây gián đoạn kết nối tạm thời." }}",
                    color = HyperColors.HyperCrimson,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Text(
                    text = "Hoàn tác (Rollback): ${action.rollbackHint.ifBlank { "Đảm bảo bạn đã sao lưu cấu hình Router trước khi thực hiện để khôi phục nếu cần." }}",
                    color = p.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
            }
        },
        confirmButton = {
            HyperPrimaryButton(
                text = "Xác nhận chạy lệnh",
                icon = Icons.Rounded.CheckCircle,
                accentColor = Color(0xFFFF6B00),
                compact = true,
                maxLines = 2,
                onClick = onConfirm
            )
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Hủy") }
        }
    )
}
