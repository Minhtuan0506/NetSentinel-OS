package com.lanwan.sentinel.ui.components

import android.provider.Settings
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.DeviceUnknown
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Print
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.SettingsInputAntenna
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Tv
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.WifiTethering
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.model.AiRouterAction
import com.lanwan.sentinel.model.AlertSeverity
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.TrafficSample
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import com.lanwan.sentinel.ui.theme.WcagContrast
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun rememberReducedMotion(): Boolean {
    val ctx = LocalContext.current
    return remember(ctx) {
        runCatching {
            Settings.Global.getFloat(ctx.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
        }.getOrDefault(false)
    }
}

@Composable
fun HyperAdaptiveContainer(
    modifier: Modifier = Modifier,
    maxContentWidth: Dp = 840.dp,
    content: @Composable BoxScope.() -> Unit
) {
    BoxWithConstraints(
        modifier = modifier.fillMaxWidth(),
        contentAlignment = Alignment.TopCenter
    ) {
        val innerModifier = if (maxWidth >= 600.dp) {
            Modifier.fillMaxWidth().widthIn(max = maxContentWidth)
        } else {
            Modifier.fillMaxWidth()
        }
        Box(modifier = innerModifier, content = content)
    }
}

/**
 * Render-layer spring press feedback (`graphicsLayer` only — zero layout-phase invalidations).
 */
@Composable
fun Modifier.hyperSpringPress(
    interactionSource: MutableInteractionSource,
    enabled: Boolean = true,
    pressedScale: Float = 0.96f
): Modifier {
    val reducedMotion = rememberReducedMotion()
    if (reducedMotion || !enabled) return this
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) pressedScale else 1f,
        animationSpec = spring(
            dampingRatio = 0.78f,
            stiffness = 600f
        ),
        label = "hyperSpringScale"
    )
    return this.graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}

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
    val interaction = remember { MutableInteractionSource() }
    val cardModifier = if (onClick != null) {
        modifier
            .hyperSpringPress(interactionSource = interaction, pressedScale = 0.985f)
            .clip(shape)
            .clickable(interactionSource = interaction, indication = null) {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
    } else {
        modifier.clip(shape)
    }

    Surface(
        modifier = cardModifier,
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
 * Enforces >= 48dp touch targets, spring press via `graphicsLayer`, and haptic feedback.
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
    val baseHeight = if (compact) 48.dp else 50.dp
    val multiLine = maxLines > 1
    val (containerBg, contentFg) = remember(accentColor) {
        WcagContrast.resolvePrimaryButtonColors(accentColor)
    }

    Button(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            onClick()
        },
        enabled = enabled,
        interactionSource = interaction,
        modifier = modifier
            .heightIn(min = baseHeight)
            .hyperSpringPress(interactionSource = interaction, enabled = enabled),
        shape = RoundedCornerShape(if (compact) 14.dp else 16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = containerBg,
            contentColor = contentFg,
            disabledContainerColor = containerBg.copy(alpha = 0.35f),
            disabledContentColor = contentFg.copy(alpha = 0.7f)
        ),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = if (multiLine) 8.dp else 4.dp),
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
 * Standardized HyperOS 4 Tonal Soft Button with AA ink/container mapping and >= 48dp touch target.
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
    val baseHeight = if (compact) 48.dp else 50.dp
    val multiLine = maxLines > 1
    val fg = p.accessibleInk(accentColor)
    val bg = p.containerForInk(accentColor)

    Button(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        enabled = enabled,
        interactionSource = interaction,
        modifier = modifier
            .heightIn(min = baseHeight)
            .hyperSpringPress(interactionSource = interaction, enabled = enabled),
        shape = RoundedCornerShape(if (compact) 14.dp else 16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = bg,
            contentColor = fg,
            disabledContainerColor = p.surfaceSubtle,
            disabledContentColor = p.textMuted
        ),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = if (multiLine) 8.dp else 4.dp),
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
    val fg = accentColor?.let { p.accessibleInk(it) } ?: p.textPrimary
    val borderColor = accentColor?.copy(alpha = 0.45f) ?: p.border
    val haptic = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }

    OutlinedButton(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        enabled = enabled,
        interactionSource = interaction,
        modifier = modifier
            .heightIn(min = if (compact) 48.dp else 50.dp)
            .hyperSpringPress(interactionSource = interaction, enabled = enabled),
        shape = RoundedCornerShape(if (compact) 14.dp else 16.dp),
        border = BorderStroke(1.dp, borderColor),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = fg),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 4.dp)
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
 * Animated rotating & pulsing scan indicator rendered on the graphicsLayer (zero layout churn).
 */
@Composable
fun HyperAnimatedScanIcon(
    scanning: Boolean,
    modifier: Modifier = Modifier,
    icon: ImageVector = Icons.Rounded.Radar,
    tint: Color = LocalHyperPalette.current.blueInk,
    size: Dp = 20.dp,
    contentDescription: String? = null
) {
    if (scanning) {
        val transition = rememberInfiniteTransition(label = "scanIconAnim")
        val angle by transition.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1350, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "scanRotate"
        )
        val pulse by transition.animateFloat(
            initialValue = 0.92f,
            targetValue = 1.12f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 680, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "scanPulse"
        )
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = tint,
            modifier = modifier
                .size(size)
                .graphicsLayer {
                    rotationZ = angle
                    scaleX = pulse
                    scaleY = pulse
                }
        )
    } else {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = tint,
            modifier = modifier.size(size)
        )
    }
}

/**
 * Clean one-shot Action Tile with directional chevron (replaces misleading "BẬT"/"TẮT" badges
 * on actions such as LAN Scan or VPS Sync).
 */
@Composable
fun HyperActionTile(
    title: String,
    subtitle: String,
    icon: ImageVector,
    accentColor: Color,
    modifier: Modifier = Modifier,
    busy: Boolean = false,
    badgeText: String? = null,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val p = LocalHyperPalette.current
    val haptic = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }
    val shape = RoundedCornerShape(24.dp)
    val ink = p.accessibleInk(accentColor)
    val container = p.containerForInk(accentColor)

    Surface(
        modifier = modifier
            .heightIn(min = 114.dp)
            .hyperSpringPress(interactionSource = interaction, enabled = enabled)
            .clip(shape)
            .clickable(
                enabled = enabled,
                interactionSource = interaction,
                indication = null
            ) {
                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                onClick()
            },
        shape = shape,
        color = p.surfaceElevated,
        border = BorderStroke(1.dp, if (busy) ink.copy(alpha = 0.55f) else p.border),
        shadowElevation = if (p.isDark) 0.dp else 1.5.dp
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
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(container),
                    contentAlignment = Alignment.Center
                ) {
                    HyperAnimatedScanIcon(
                        scanning = busy,
                        icon = icon,
                        tint = ink,
                        size = 19.dp,
                        contentDescription = title
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    if (!badgeText.isNullOrBlank()) {
                        HyperBadge(text = badgeText, color = ink)
                    }
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = null,
                        tint = p.textSecondary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
            Column {
                Text(
                    text = title,
                    color = p.textPrimary,
                    style = HyperType.cardTitle,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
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
        }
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
        targetValue = if (active) Color.White.copy(alpha = 0.88f) else p.textSecondary,
        animationSpec = tween(220),
        label = "tileSub"
    )
    val shape = RoundedCornerShape(24.dp)
    val inactiveInk = p.accessibleInk(accentColor)
    val inactiveContainer = p.containerForInk(accentColor)

    Surface(
        modifier = modifier
            .heightIn(min = 114.dp)
            .hyperSpringPress(interactionSource = interaction)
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
                            else inactiveContainer
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = title,
                        tint = if (active) Color.White else inactiveInk,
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
 * HyperOS 4 Dynamic Island-style Status Header Pill with >= 48dp theme button & `tnum` metrics.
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
            .padding(horizontal = 16.dp, vertical = 8.dp),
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
                    .heightIn(min = 38.dp)
                    .clip(RoundedCornerShape(50))
                    .background(p.surfaceElevated)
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
                                vpnActive -> p.emeraldInk
                                aiAutoActive -> HyperColors.HyperIndigo
                                collectorActive -> p.blueInk
                                else -> p.textMuted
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
                    style = HyperType.codeMono,
                    color = p.textPrimary,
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
                    .size(48.dp)
                    .clip(CircleShape)
                    .background(p.surfaceElevated)
                    .border(1.dp, p.border, CircleShape)
            ) {
                Icon(
                    imageVector = if (darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                    contentDescription = "Đổi giao diện Sáng/Tối",
                    tint = p.textPrimary,
                    modifier = Modifier.size(19.dp)
                )
            }
        }
    }
}

/**
 * Upgraded to delegate directly to zero-allocation [BezierTrafficSparkline].
 */
@Composable
fun HyperTrafficSparkline(
    samples: List<TrafficSample>,
    modifier: Modifier = Modifier
) {
    BezierTrafficSparkline(samples = samples, modifier = modifier)
}

@Composable
fun HyperBadge(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
    onDarkSurface: Boolean = false
) {
    val p = LocalHyperPalette.current
    val fg = if (onDarkSurface) Color.White else p.accessibleInk(color)
    val bg = if (onDarkSurface) Color.White.copy(alpha = 0.22f) else p.containerForInk(color)
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .padding(horizontal = 9.dp, vertical = 3.5.dp)
    ) {
        Text(
            text = text,
            style = HyperType.labelBadge,
            color = fg,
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
            style = HyperType.sectionTitle,
            color = p.textPrimary,
            fontWeight = FontWeight.Bold,
            fontSize = 15.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (actionText != null && onAction != null) {
            Spacer(Modifier.width(8.dp))
            Box(
                modifier = Modifier
                    .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(onClick = onAction),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = actionText,
                    color = p.blueInk,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.5.sp,
                    maxLines = 1,
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(p.blueContainer)
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                )
            }
        }
    }
}

/**
 * Single-level compact pill strip with >= 48dp interactive touch targets and spring press feedback.
 */
@Composable
fun HyperSinglePillTabs(
    tabs: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    scrollable: Boolean = tabs.size > 3
) {
    val p = LocalHyperPalette.current
    val haptic = LocalHapticFeedback.current
    val rowModifier = if (scrollable) {
        modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
    } else {
        modifier.fillMaxWidth()
    }

    Row(
        modifier = rowModifier,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        tabs.forEachIndexed { idx, label ->
            val selected = idx == selectedIndex
            val interaction = remember { MutableInteractionSource() }
            val bg by animateColorAsState(
                targetValue = if (selected) p.blueContainer else p.surfaceSubtle,
                animationSpec = tween(180),
                label = "pillBg"
            )
            val fg by animateColorAsState(
                targetValue = if (selected) p.blueInk else p.textSecondary,
                animationSpec = tween(180),
                label = "pillFg"
            )
            val pillModifier = Modifier
                .then(if (scrollable) Modifier.defaultMinSize(minWidth = 64.dp, minHeight = 48.dp) else Modifier.weight(1f).heightIn(min = 48.dp))
                .hyperSpringPress(interactionSource = interaction)
                .clip(RoundedCornerShape(16.dp))
                .clickable(interactionSource = interaction, indication = null) {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelect(idx)
                }

            Surface(
                modifier = pillModifier,
                shape = RoundedCornerShape(16.dp),
                color = bg,
                border = BorderStroke(
                    1.dp,
                    if (selected) p.blueInk.copy(alpha = 0.45f) else p.border
                )
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)
                ) {
                    Text(
                        text = label,
                        color = fg,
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
            .height(IntrinsicSize.Min)
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(p.surfaceSubtle)
            .border(1.dp, p.border, RoundedCornerShape(16.dp))
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        tabs.forEachIndexed { idx, label ->
            val selected = idx == selectedIndex
            val interaction = remember { MutableInteractionSource() }
            Surface(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight()
                    .hyperSpringPress(interactionSource = interaction, pressedScale = 0.97f)
                    .clip(RoundedCornerShape(13.dp))
                    .clickable(interactionSource = interaction, indication = null) {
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
                        color = if (selected) p.blueInk else p.textSecondary,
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
    val bottomFadeBrush = remember(p.background) {
        Brush.verticalGradient(
            colors = listOf(
                Color.Transparent,
                p.background.copy(alpha = 0.88f),
                p.background.copy(alpha = 0.98f)
            )
        )
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(bottomFadeBrush)
            .navigationBarsPadding()
            .padding(horizontal = 14.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(30.dp),
            color = p.navCapsule,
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
                    val interaction = remember { MutableInteractionSource() }
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                            .hyperSpringPress(interactionSource = interaction, pressedScale = 0.94f)
                            .clip(RoundedCornerShape(22.dp))
                            .background(if (selected) p.blueContainer else Color.Transparent)
                            .clickable(interactionSource = interaction, indication = null) {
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
                                    tint = if (selected) p.blueInk else p.textMuted,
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
                                color = if (selected) p.blueInk else p.textMuted,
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
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Thiết bị đích: ${targetRouterLabel.ifBlank { action.target.labelVi }}",
                    color = p.blueInk,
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
                        style = HyperType.codeMono,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(9.dp)
                    )
                }
                Text(
                    text = "⚠ Cảnh báo ảnh hưởng: ${action.safetyReason.ifBlank { "Thao tác tác động cao có thể thay đổi cấu hình mạng/bảo mật hoặc gây gián đoạn kết nối tạm thời." }}",
                    color = p.crimsonInk,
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
