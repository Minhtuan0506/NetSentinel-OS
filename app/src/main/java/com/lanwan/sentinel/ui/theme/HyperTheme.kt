package com.lanwan.sentinel.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * HyperOS 4 Design System Tokens:
 * Crisp Ceramic Mist Light + Obsidian Midnight Dark surfaces, squircle geometry,
 * vivid system control center accents, and clean tabular monospace telemetry type.
 */
object HyperColors {
    val HyperBlue = Color(0xFF0D84FF)
    val HyperBlueSoft = Color(0xFFE7F2FF)
    val HyperBlueDarkSoft = Color(0xFF132C4D)

    val HyperIndigo = Color(0xFF5E5CE6)
    val HyperCyan = Color(0xFF00A8E8)
    val HyperEmerald = Color(0xFF00B884)
    val HyperAmber = Color(0xFFFF9500)
    val HyperCrimson = Color(0xFFFF3B30)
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
    background = Color(0xFFF2F4F8),
    surface = Color(0xFFFFFFFF),
    surfaceElevated = Color(0xFFFFFFFF),
    surfaceSubtle = Color(0xFFEEF2F7),
    border = Color(0xFFE4EAF3),
    textPrimary = Color(0xFF101828),
    textSecondary = Color(0xFF475467),
    textMuted = Color(0xFF667085),
    navCapsule = Color(0xF7FFFFFF)
)

private val DarkHyperPalette = HyperPalette(
    isDark = true,
    background = Color(0xFF0A0D13),
    surface = Color(0xFF141A24),
    surfaceElevated = Color(0xFF1B2331),
    surfaceSubtle = Color(0xFF1F2838),
    border = Color(0xFF263144),
    textPrimary = Color(0xFFF5F7FB),
    textSecondary = Color(0xFFA7B4C8),
    textMuted = Color(0xFF77859B),
    navCapsule = Color(0xF5161D29)
)

val LocalHyperPalette = staticCompositionLocalOf { LightHyperPalette }

private val HyperLightColorScheme = lightColorScheme(
    primary = HyperColors.HyperBlue,
    onPrimary = Color.White,
    secondary = HyperColors.HyperIndigo,
    onSecondary = Color.White,
    tertiary = HyperColors.HyperEmerald,
    background = Color(0xFFF2F4F8),
    onBackground = Color(0xFF101828),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF101828),
    surfaceVariant = Color(0xFFEEF2F7),
    onSurfaceVariant = Color(0xFF475467),
    error = HyperColors.HyperCrimson,
    outline = Color(0xFFDCE3EE)
)

private val HyperDarkColorScheme = darkColorScheme(
    primary = HyperColors.HyperBlue,
    onPrimary = Color.White,
    secondary = HyperColors.HyperIndigo,
    onSecondary = Color.White,
    tertiary = HyperColors.HyperEmerald,
    background = Color(0xFF0A0D13),
    onBackground = Color(0xFFF5F7FB),
    surface = Color(0xFF141A24),
    onSurface = Color(0xFFF5F7FB),
    surfaceVariant = Color(0xFF1F2838),
    onSurfaceVariant = Color(0xFFA7B4C8),
    error = HyperColors.HyperCrimson,
    outline = Color(0xFF283347)
)

val HyperTypography = Typography(
    headlineLarge = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.5).sp
    ),
    headlineSmall = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.3).sp
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 21.sp
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        lineHeight = 19.sp
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 11.5.sp,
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
