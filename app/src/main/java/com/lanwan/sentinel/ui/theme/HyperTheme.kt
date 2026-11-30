package com.lanwan.sentinel.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * HyperOS 4 Flagship Design System (Xiaomi Security / Control Center inspired):
 * - Tactile Ceramic Mist Light & Obsidian Glass Dark canvases
 * - Crisp gradient hero surfaces, soft elevated squircles, zero visual noise
 */
object HyperColors {
    val HyperBlue = Color(0xFF0A84FF)
    val HyperBlueDeep = Color(0xFF0055D4)
    val HyperIndigo = Color(0xFF5E5CE6)
    val HyperCyan = Color(0xFF00B4D8)
    val HyperEmerald = Color(0xFF00C07F)
    val HyperAmber = Color(0xFFFF9F0A)
    val HyperCrimson = Color(0xFFFF3B30)
    val HyperCrimsonDeep = Color(0xFFC81E1E)

    fun heroGradient(score: Int): Brush = when {
        score >= 85 -> Brush.linearGradient(listOf(Color(0xFF0A84FF), Color(0xFF3B5BFF), Color(0xFF00B4D8)))
        score >= 60 -> Brush.linearGradient(listOf(Color(0xFFF59E0B), Color(0xFFEA580C)))
        else -> Brush.linearGradient(listOf(Color(0xFFEF4444), Color(0xFFB91C1C), Color(0xFF7F1D1D)))
    }
}

data class HyperPalette(
    val isDark: Boolean,
    val background: Color,
    val surface: Color,
    val surfaceElevated: Color,
    val surfaceSubtle: Color,
    val border: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val navCapsule: Color
)

private val LightHyperPalette = HyperPalette(
    isDark = false,
    background = Color(0xFFF4F6FA),
    surface = Color(0xFFFFFFFF),
    surfaceElevated = Color(0xFFFFFFFF),
    surfaceSubtle = Color(0xFFEDF1F7),
    border = Color(0xFFE3E9F2),
    textPrimary = Color(0xFF0F172A),
    textSecondary = Color(0xFF475569),
    textMuted = Color(0xFF64748B),
    navCapsule = Color(0xFAFFFFFF)
)

private val DarkHyperPalette = HyperPalette(
    isDark = true,
    background = Color(0xFF090C12),
    surface = Color(0xFF131923),
    surfaceElevated = Color(0xFF1A2230),
    surfaceSubtle = Color(0xFF1D2636),
    border = Color(0xFF253044),
    textPrimary = Color(0xFFF8FAFC),
    textSecondary = Color(0xFF94A3B8),
    textMuted = Color(0xFF64748B),
    navCapsule = Color(0xFA141B26)
)

val LocalHyperPalette = staticCompositionLocalOf { LightHyperPalette }

private val HyperLightColorScheme = lightColorScheme(
    primary = HyperColors.HyperBlue,
    onPrimary = Color.White,
    secondary = HyperColors.HyperIndigo,
    onSecondary = Color.White,
    tertiary = HyperColors.HyperEmerald,
    background = Color(0xFFF4F6FA),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFEDF1F7),
    onSurfaceVariant = Color(0xFF475569),
    error = HyperColors.HyperCrimson,
    outline = Color(0xFFD5DFEC)
)

private val HyperDarkColorScheme = darkColorScheme(
    primary = HyperColors.HyperBlue,
    onPrimary = Color.White,
    secondary = HyperColors.HyperIndigo,
    onSecondary = Color.White,
    tertiary = HyperColors.HyperEmerald,
    background = Color(0xFF090C12),
    onBackground = Color(0xFFF8FAFC),
    surface = Color(0xFF131923),
    onSurface = Color(0xFFF8FAFC),
    surfaceVariant = Color(0xFF1D2636),
    onSurfaceVariant = Color(0xFF94A3B8),
    error = HyperColors.HyperCrimson,
    outline = Color(0xFF2B374D)
)

val HyperTypography = Typography(
    headlineLarge = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.6).sp
    ),
    headlineSmall = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 19.sp,
        lineHeight = 25.sp,
        letterSpacing = (-0.3).sp
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        lineHeight = 19.sp
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 15.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp
    )
)

@Composable
fun NetSentinelTheme(
    darkTheme: Boolean,
    content: @Composable () -> Unit
) {
    val palette = if (darkTheme) DarkHyperPalette else LightHyperPalette
    val colorScheme = if (darkTheme) HyperDarkColorScheme else HyperLightColorScheme

    CompositionLocalProvider(LocalHyperPalette provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = HyperTypography,
            content = content
        )
    }
}
