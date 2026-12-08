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
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import kotlin.math.pow

/**
 * Pure-Kotlin WCAG 2.1 sRGB Relative Luminance & Contrast Calculator.
 * Verified on JVM without Android framework dependencies.
 */
object WcagContrast {
    fun srgbChannelToLinear(channel8Bit: Int): Double {
        val c = (channel8Bit and 0xFF) / 255.0
        return if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
    }

    fun relativeLuminance(argb: Long): Double {
        val r = srgbChannelToLinear(((argb ushr 16) and 0xFFL).toInt())
        val g = srgbChannelToLinear(((argb ushr 8) and 0xFFL).toInt())
        val b = srgbChannelToLinear((argb and 0xFFL).toInt())
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    fun compositeOver(fgArgb: Long, bgArgb: Long): Long {
        val fgA = ((fgArgb ushr 24) and 0xFFL).toInt()
        if (fgA >= 255) return fgArgb
        if (fgA <= 0) return bgArgb
        val alpha = fgA / 255.0
        val inv = 1.0 - alpha
        val r = (alpha * ((fgArgb ushr 16) and 0xFFL) + inv * ((bgArgb ushr 16) and 0xFFL) + 0.5)
            .toInt().coerceIn(0, 255)
        val g = (alpha * ((fgArgb ushr 8) and 0xFFL) + inv * ((bgArgb ushr 8) and 0xFFL) + 0.5)
            .toInt().coerceIn(0, 255)
        val b = (alpha * (fgArgb and 0xFFL) + inv * (bgArgb and 0xFFL) + 0.5)
            .toInt().coerceIn(0, 255)
        return (0xFFL shl 24) or (r.toLong() shl 16) or (g.toLong() shl 8) or b.toLong()
    }

    fun contrastRatio(fgArgb: Long, bgArgb: Long): Double {
        val effBg = if (((bgArgb ushr 24) and 0xFFL) < 255L) compositeOver(bgArgb, 0xFF000000L) else bgArgb
        val effFg = compositeOver(fgArgb, effBg)
        val l1 = relativeLuminance(effFg)
        val l2 = relativeLuminance(effBg)
        val lighter = maxOf(l1, l2)
        val darker = minOf(l1, l2)
        return (lighter + 0.05) / (darker + 0.05)
    }

    fun contrastRatio(fg: Color, bg: Color): Double =
        contrastRatio(fg.toArgb().toLong() and 0xFFFFFFFFL, bg.toArgb().toLong() and 0xFFFFFFFFL)

    /**
     * Resolves an AA-compliant `(containerColor, contentColor)` pair (>= 4.5:1) for [HyperPrimaryButton].
     * Uses rich high-contrast fills for bright brand accents with crisp white text, preserves warning
     * amber/orange fills with deep ink `#0A0F1A`, and guarantees >= 4.5:1 for any custom accent color.
     */
    fun resolvePrimaryButtonColors(accent: Color): Pair<Color, Color> {
        val deepInk = Color(0xFF0A0F1A)
        val initialFill = when (accent) {
            HyperColors.HyperBlue -> HyperColors.HyperBlueDeep
            HyperColors.HyperEmerald -> Color(0xFF047857)
            HyperColors.HyperCrimson -> HyperColors.HyperCrimsonDeep
            HyperColors.HyperCyan -> Color(0xFF0E7490)
            else -> accent
        }
        val whiteRatio = contrastRatio(Color.White, initialFill)
        val darkRatio = contrastRatio(deepInk, initialFill)
        if (whiteRatio >= 4.5 || darkRatio >= 4.5) {
            val fg = if (whiteRatio >= darkRatio) Color.White else deepInk
            return initialFill to fg
        }
        var adjusted = initialFill
        repeat(16) {
            adjusted = Color(
                red = (adjusted.red * 0.84f).coerceIn(0f, 1f),
                green = (adjusted.green * 0.84f).coerceIn(0f, 1f),
                blue = (adjusted.blue * 0.84f).coerceIn(0f, 1f),
                alpha = 1f
            )
            if (contrastRatio(Color.White, adjusted) >= 4.5) {
                return adjusted to Color.White
            }
        }
        return adjusted to deepInk
    }
}

/**
 * HyperOS 4 / 2027 Flagship Design System:
 * - Ceramic Mist Light & Obsidian Glass Dark multi-depth surfaces
 * - Guaranteed WCAG 2.1 AA (>= 4.5:1) semantic ink/container & muted text pairs
 * - 8-role typography with tabular numerals (`tnum`) for live metrics & telemetry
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
        score >= 60 -> Brush.linearGradient(listOf(Color(0xFFD97706), Color(0xFFEA580C)))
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
    val navCapsule: Color,
    val emeraldInk: Color = if (isDark) Color(0xFF34E5A8) else Color(0xFF046C4E),
    val emeraldContainer: Color = if (isDark) Color(0xFF0C2B24) else Color(0xFFE3F7EE),
    val amberInk: Color = if (isDark) Color(0xFFFBBF24) else Color(0xFF92400E),
    val amberContainer: Color = if (isDark) Color(0xFF2B200B) else Color(0xFFFEF3C7),
    val cyanInk: Color = if (isDark) Color(0xFF38D4F5) else Color(0xFF0E6481),
    val cyanContainer: Color = if (isDark) Color(0xFF0B2736) else Color(0xFFE0F4FA),
    val crimsonInk: Color = if (isDark) Color(0xFFFF7A74) else Color(0xFFB4171A),
    val crimsonContainer: Color = if (isDark) Color(0xFF311218) else Color(0xFFFEE8E7),
    val blueInk: Color = if (isDark) Color(0xFF5CAEFF) else Color(0xFF0055C4),
    val blueContainer: Color = if (isDark) Color(0xFF0E2340) else Color(0xFFE4F0FF)
) {
    fun containerForInk(accent: Color): Color = when (accent) {
        HyperColors.HyperEmerald, emeraldInk -> emeraldContainer
        HyperColors.HyperAmber, amberInk -> amberContainer
        HyperColors.HyperCyan, cyanInk -> cyanContainer
        HyperColors.HyperCrimson, HyperColors.HyperCrimsonDeep, crimsonInk -> crimsonContainer
        HyperColors.HyperBlue, HyperColors.HyperBlueDeep, blueInk -> blueContainer
        else -> if (isDark) accent.copy(alpha = 0.22f) else accent.copy(alpha = 0.14f)
    }

    fun accessibleInk(accent: Color): Color = when (accent) {
        HyperColors.HyperEmerald, emeraldInk -> emeraldInk
        HyperColors.HyperAmber, amberInk -> amberInk
        HyperColors.HyperCyan, cyanInk -> cyanInk
        HyperColors.HyperCrimson, HyperColors.HyperCrimsonDeep, crimsonInk -> crimsonInk
        HyperColors.HyperBlue, HyperColors.HyperBlueDeep, blueInk -> blueInk
        else -> {
            val container = containerForInk(accent)
            val effBg = Color(
                WcagContrast.compositeOver(
                    container.toArgb().toLong() and 0xFFFFFFFFL,
                    surface.toArgb().toLong() and 0xFFFFFFFFL
                )
            )
            if (WcagContrast.contrastRatio(accent, effBg) >= 4.5 &&
                WcagContrast.contrastRatio(accent, surface) >= 4.5
            ) accent else textPrimary
        }
    }
}

val LightHyperPalette = HyperPalette(
    isDark = false,
    background = Color(0xFFF2F5FA),
    surface = Color(0xFFFFFFFF),
    surfaceElevated = Color(0xFFF7FAFF),
    surfaceSubtle = Color(0xFFEBF0F7),
    border = Color(0xFFDCE4F0),
    textPrimary = Color(0xFF0B1324),
    textSecondary = Color(0xFF42526B),
    textMuted = Color(0xFF52627A),
    navCapsule = Color(0xFAFFFFFF),
    emeraldInk = Color(0xFF046C4E),
    emeraldContainer = Color(0xFFE3F7EE),
    amberInk = Color(0xFF92400E),
    amberContainer = Color(0xFFFEF3C7),
    cyanInk = Color(0xFF0E6481),
    cyanContainer = Color(0xFFE0F4FA),
    crimsonInk = Color(0xFFB4171A),
    crimsonContainer = Color(0xFFFEE8E7),
    blueInk = Color(0xFF0055C4),
    blueContainer = Color(0xFFE4F0FF)
)

val DarkHyperPalette = HyperPalette(
    isDark = true,
    background = Color(0xFF070B12),
    surface = Color(0xFF101723),
    surfaceElevated = Color(0xFF182233),
    surfaceSubtle = Color(0xFF141D2C),
    border = Color(0xFF263349),
    textPrimary = Color(0xFFF8FAFC),
    textSecondary = Color(0xFF9FB0C7),
    textMuted = Color(0xFF8CA0BC),
    navCapsule = Color(0xFA121926),
    emeraldInk = Color(0xFF34E5A8),
    emeraldContainer = Color(0xFF0C2B24),
    amberInk = Color(0xFFFBBF24),
    amberContainer = Color(0xFF2B200B),
    cyanInk = Color(0xFF38D4F5),
    cyanContainer = Color(0xFF0B2736),
    crimsonInk = Color(0xFFFF7A74),
    crimsonContainer = Color(0xFF311218),
    blueInk = Color(0xFF5CAEFF),
    blueContainer = Color(0xFF0E2340)
)

val LocalHyperPalette = staticCompositionLocalOf { LightHyperPalette }

/**
 * 8-Role 2027 Flagship Typography System.
 * Applies tabular numerals (`tnum`) to all numeric & live-telemetry roles.
 */
object HyperType {
    val displayScore = TextStyle(
        fontWeight = FontWeight.ExtraBold,
        fontSize = 44.sp,
        lineHeight = 48.sp,
        letterSpacing = (-1.2).sp,
        fontFeatureSettings = "tnum"
    )
    val metricHero = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.6).sp,
        fontFeatureSettings = "tnum"
    )
    val metricCompact = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        fontFeatureSettings = "tnum"
    )
    val sectionTitle = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 17.sp,
        lineHeight = 22.sp,
        letterSpacing = (-0.3).sp
    )
    val cardTitle = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp
    )
    val bodyDefault = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        lineHeight = 19.sp
    )
    val labelBadge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 11.sp,
        lineHeight = 14.sp
    )
    val codeMono = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Medium,
        fontSize = 11.5.sp,
        lineHeight = 16.sp,
        fontFeatureSettings = "tnum"
    )
}

private val HyperLightColorScheme = lightColorScheme(
    primary = HyperColors.HyperBlue,
    onPrimary = Color.White,
    secondary = HyperColors.HyperIndigo,
    onSecondary = Color.White,
    tertiary = HyperColors.HyperEmerald,
    background = LightHyperPalette.background,
    onBackground = LightHyperPalette.textPrimary,
    surface = LightHyperPalette.surface,
    onSurface = LightHyperPalette.textPrimary,
    surfaceVariant = LightHyperPalette.surfaceSubtle,
    onSurfaceVariant = LightHyperPalette.textSecondary,
    error = HyperColors.HyperCrimson,
    outline = LightHyperPalette.border
)

private val HyperDarkColorScheme = darkColorScheme(
    primary = HyperColors.HyperBlue,
    onPrimary = Color.White,
    secondary = HyperColors.HyperIndigo,
    onSecondary = Color.White,
    tertiary = HyperColors.HyperEmerald,
    background = DarkHyperPalette.background,
    onBackground = DarkHyperPalette.textPrimary,
    surface = DarkHyperPalette.surface,
    onSurface = DarkHyperPalette.textPrimary,
    surfaceVariant = DarkHyperPalette.surfaceSubtle,
    onSurfaceVariant = DarkHyperPalette.textSecondary,
    error = HyperColors.HyperCrimson,
    outline = DarkHyperPalette.border
)

val HyperTypography = Typography(
    displayMedium = HyperType.displayScore,
    headlineLarge = HyperType.metricHero,
    headlineSmall = HyperType.sectionTitle,
    titleMedium = HyperType.cardTitle,
    bodyMedium = HyperType.bodyDefault,
    labelMedium = HyperType.labelBadge,
    labelSmall = HyperType.codeMono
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
