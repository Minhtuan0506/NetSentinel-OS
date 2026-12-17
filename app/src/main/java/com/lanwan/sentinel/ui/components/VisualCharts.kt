package com.lanwan.sentinel.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.CompareArrows
import androidx.compose.material.icons.rounded.ArrowDropDown
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.FilterList
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.engine.lan.WifiSpectrumAnalyzer
import com.lanwan.sentinel.engine.mgmt.ConfigDiffEngine
import com.lanwan.sentinel.model.ConfigBackupRecord
import com.lanwan.sentinel.model.TrafficSample
import com.lanwan.sentinel.model.WifiApRecord
import com.lanwan.sentinel.model.WifiScanSnapshot
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import java.util.Locale
import kotlin.math.abs
import kotlin.math.roundToInt

// ==================== 1. BEZIER TRAFFIC SPARKLINE ====================

data class TrafficAxisScale(
    val maxBytesPerSec: Long,
    val topLabel: String,
    val midLabel: String,
    val zeroLabel: String = "0"
)

object TrafficChartMath {
    fun formatThroughputBits(bytesPerSec: Long): String {
        val bitsPerSec = bytesPerSec.coerceAtLeast(0L) * 8.0
        return when {
            bitsPerSec >= 1_000_000_000.0 -> String.format(Locale.US, "%.1f Gbps", bitsPerSec / 1_000_000_000.0)
            bitsPerSec >= 1_000_000.0 -> String.format(Locale.US, "%.1f Mbps", bitsPerSec / 1_000_000.0)
            bitsPerSec >= 1_000.0 -> String.format(Locale.US, "%.0f Kbps", bitsPerSec / 1_000.0)
            else -> String.format(Locale.US, "%.0f bps", bitsPerSec)
        }
    }

    fun computeAxisScale(samples: List<TrafficSample>): TrafficAxisScale {
        val peak = samples.maxOfOrNull { maxOf(it.rxBytesPerSec, it.txBytesPerSec) }
            ?.coerceAtLeast(1024L)
            ?: 1024L
        return TrafficAxisScale(
            maxBytesPerSec = peak,
            topLabel = formatThroughputBits(peak),
            midLabel = formatThroughputBits(peak / 2L)
        )
    }

    fun scrubIndexForX(x: Float, width: Float, sampleCount: Int): Int {
        if (sampleCount <= 0) return -1
        if (sampleCount == 1 || width <= 0f) return 0
        val ratio = (x / width).coerceIn(0f, 1f)
        return (ratio * (sampleCount - 1)).roundToInt().coerceIn(0, sampleCount - 1)
    }
}

private class PrecomputedTrafficGeometry(
    val xs: FloatArray,
    val rxYs: FloatArray,
    val txYs: FloatArray,
    val rxLinePath: Path,
    val rxFillPath: Path,
    val txLinePath: Path,
    val txFillPath: Path
)

private fun buildCubicBezierSeries(
    xs: FloatArray,
    ys: FloatArray,
    linePath: Path,
    fillPath: Path,
    baselineY: Float
) {
    linePath.reset()
    fillPath.reset()
    val count = xs.size
    if (count < 2) return
    linePath.moveTo(xs[0], ys[0])
    fillPath.moveTo(xs[0], baselineY)
    fillPath.lineTo(xs[0], ys[0])
    for (i in 1 until count) {
        val prevX = xs[i - 1]
        val prevY = ys[i - 1]
        val currX = xs[i]
        val currY = ys[i]
        val midX = (prevX + currX) * 0.5f
        linePath.cubicTo(midX, prevY, midX, currY, currX, currY)
        fillPath.cubicTo(midX, prevY, midX, currY, currX, currY)
    }
    fillPath.lineTo(xs[count - 1], baselineY)
    fillPath.close()
}

/**
 * Interactive 120fps Cubic Bezier RX/TX Throughput Sparkline.
 * Features dynamic Y-axis scale ticks (Kbps/Mbps), matched legend, touch/drag scrub tooltip,
 * and zero per-frame allocations inside Canvas `onDraw`.
 */
@Composable
fun BezierTrafficSparkline(
    samples: List<TrafficSample>,
    modifier: Modifier = Modifier
) {
    val p = LocalHyperPalette.current
    val rxColor = p.emeraldInk
    val txColor = p.blueInk
    val axisScale = remember(samples) { TrafficChartMath.computeAxisScale(samples) }
    var scrubIndex by remember(samples.size) { mutableIntStateOf(-1) }
    var canvasSize by remember { mutableStateOf(IntSize.Zero) }

    val rxStroke = remember { Stroke(width = 3.5f, cap = StrokeCap.Round) }
    val txStroke = remember { Stroke(width = 3.0f, cap = StrokeCap.Round) }
    val crosshairDash = remember { PathEffect.dashPathEffect(floatArrayOf(8f, 6f), 0f) }

    val geometry = remember(samples, canvasSize) {
        val w = canvasSize.width.toFloat()
        val h = canvasSize.height.toFloat()
        val n = samples.size
        val xs = FloatArray(n)
        val rxYs = FloatArray(n)
        val txYs = FloatArray(n)
        val rxLine = Path()
        val rxFill = Path()
        val txLine = Path()
        val txFill = Path()
        if (w > 0f && h > 0f && n >= 2) {
            val topPad = 6f
            val bottomPad = 6f
            val usableH = (h - topPad - bottomPad).coerceAtLeast(1f)
            val maxVal = axisScale.maxBytesPerSec.toFloat().coerceAtLeast(1f)
            val stepX = w / (n - 1).coerceAtLeast(1)
            for (i in 0 until n) {
                val s = samples[i]
                xs[i] = i * stepX
                rxYs[i] = topPad + usableH * (1f - (s.rxBytesPerSec.toFloat() / maxVal).coerceIn(0f, 1f))
                txYs[i] = topPad + usableH * (1f - (s.txBytesPerSec.toFloat() / maxVal).coerceIn(0f, 1f))
            }
            val baselineY = h - bottomPad
            buildCubicBezierSeries(xs, rxYs, rxLine, rxFill, baselineY)
            buildCubicBezierSeries(xs, txYs, txLine, txFill, baselineY)
        }
        PrecomputedTrafficGeometry(xs, rxYs, txYs, rxLine, rxFill, txLine, txFill)
    }

    val rxBrush = remember(canvasSize.height, rxColor) {
        val endY = canvasSize.height.toFloat().coerceAtLeast(1f)
        Brush.verticalGradient(
            colors = listOf(rxColor.copy(alpha = 0.26f), Color.Transparent),
            startY = 0f,
            endY = endY
        )
    }
    val txBrush = remember(canvasSize.height, txColor) {
        val endY = canvasSize.height.toFloat().coerceAtLeast(1f)
        Brush.verticalGradient(
            colors = listOf(txColor.copy(alpha = 0.18f), Color.Transparent),
            startY = 0f,
            endY = endY
        )
    }

    val activeSample = if (scrubIndex in samples.indices) samples[scrubIndex] else samples.lastOrNull()

    Column(modifier = modifier) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                LegendDotLabel("↓ RX", rxColor, p.textSecondary)
                LegendDotLabel("↑ TX", txColor, p.textSecondary)
            }
            if (activeSample != null) {
                val timePrefix = if (scrubIndex in samples.indices) "${formatTimestamp(activeSample.timestampMs)} • " else ""
                Text(
                    text = "${timePrefix}↓${TrafficChartMath.formatThroughputBits(activeSample.rxBytesPerSec)} ↑${TrafficChartMath.formatThroughputBits(activeSample.txBytesPerSec)}",
                    style = HyperType.codeMono,
                    fontSize = 10.5.sp,
                    color = if (scrubIndex in samples.indices) p.textPrimary else p.textMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        Spacer(Modifier.height(4.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .heightIn(min = 72.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier
                    .widthIn(min = 56.dp)
                    .heightIn(min = 72.dp),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                Text(axisScale.topLabel, style = HyperType.codeMono, fontSize = 9.5.sp, color = p.textMuted, maxLines = 1)
                Text(axisScale.midLabel, style = HyperType.codeMono, fontSize = 9.5.sp, color = p.textMuted, maxLines = 1)
                Text(axisScale.zeroLabel, style = HyperType.codeMono, fontSize = 9.5.sp, color = p.textMuted, maxLines = 1)
            }

            Box(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 72.dp)
            ) {
                Canvas(
                    modifier = Modifier
                        .fillMaxSize()
                        .onSizeChanged { canvasSize = it }
                        .pointerInput(samples.size, canvasSize.width) {
                            detectTapGestures { offset ->
                                val next = TrafficChartMath.scrubIndexForX(offset.x, size.width.toFloat(), samples.size)
                                scrubIndex = if (scrubIndex == next) -1 else next
                            }
                        }
                        .pointerInput(samples.size, canvasSize.width) {
                            detectHorizontalDragGestures(
                                onDragEnd = { scrubIndex = -1 },
                                onDragCancel = { scrubIndex = -1 },
                                onHorizontalDrag = { change, _ ->
                                    change.consume()
                                    scrubIndex = TrafficChartMath.scrubIndexForX(
                                        change.position.x,
                                        size.width.toFloat(),
                                        samples.size
                                    )
                                }
                            )
                        }
                ) {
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

                    if (samples.size < 2 || geometry.xs.size < 2) return@Canvas

                    drawPath(path = geometry.rxFillPath, brush = rxBrush)
                    drawPath(path = geometry.txFillPath, brush = txBrush)
                    drawPath(path = geometry.rxLinePath, color = rxColor, style = rxStroke)
                    drawPath(path = geometry.txLinePath, color = txColor, style = txStroke)

                    val idx = scrubIndex
                    if (idx in geometry.xs.indices) {
                        val sx = geometry.xs[idx]
                        val rxY = geometry.rxYs[idx]
                        val txY = geometry.txYs[idx]
                        drawLine(
                            color = p.textMuted.copy(alpha = 0.7f),
                            start = Offset(sx, 0f),
                            end = Offset(sx, h),
                            strokeWidth = 1.5f,
                            pathEffect = crosshairDash
                        )
                        drawCircle(color = p.surface, radius = 6.5f, center = Offset(sx, rxY))
                        drawCircle(color = rxColor, radius = 4.5f, center = Offset(sx, rxY))
                        drawCircle(color = p.surface, radius = 6.5f, center = Offset(sx, txY))
                        drawCircle(color = txColor, radius = 4.5f, center = Offset(sx, txY))
                    }
                }

                if (samples.size < 2) {
                    Text(
                        text = "Chờ dữ liệu lưu lượng...",
                        style = HyperType.labelBadge,
                        color = p.textMuted,
                        modifier = Modifier.align(Alignment.Center)
                    )
                }
            }
        }
    }
}

@Composable
private fun LegendDotLabel(label: String, color: Color, textColor: Color) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Text(label, style = HyperType.labelBadge, fontSize = 10.5.sp, color = textColor)
    }
}

// ==================== 2. WI-FI SPECTRUM CANVAS & GEOMETRY ====================

data class BandFrequencyBounds(
    val band: String,
    val minMhz: Int,
    val maxMhz: Int,
    val ticks: List<Pair<Int, Int>>
)

data class SpectrumApEnvelope(
    val ap: WifiApRecord,
    val centerFreqMhz: Float,
    val lowFreqMhz: Float,
    val highFreqMhz: Float,
    val startNormX: Float,
    val centerNormX: Float,
    val endNormX: Float,
    val peakHeightNorm: Float,
    val qbssUtilizationPct: Int?
)

data class OptimalChannelHighlight(
    val channel: Int,
    val centerFreqMhz: Int,
    val widthMhz: Int,
    val startNormX: Float,
    val endNormX: Float,
    val sinrDb: Double
)

data class SpectrumEnvelopeRect(
    val id: String,
    val startX: Float,
    val centerX: Float,
    val endX: Float,
    val peakY: Float
)

object SpectrumGeometry {

    fun normalizeBand(rawBand: String): String {
        val u = rawBand.trim().uppercase(Locale.US)
        return when {
            u.contains("2.4") -> "2.4 GHz"
            u.contains("6") -> "6 GHz"
            else -> "5 GHz"
        }
    }

    fun bandBounds(band: String): BandFrequencyBounds = when (normalizeBand(band)) {
        "2.4 GHz" -> BandFrequencyBounds(
            band = "2.4 GHz",
            minMhz = 2400,
            maxMhz = 2495,
            ticks = listOf(1 to 2412, 6 to 2437, 11 to 2462)
        )
        "6 GHz" -> BandFrequencyBounds(
            band = "6 GHz",
            minMhz = 5935,
            maxMhz = 7135,
            ticks = listOf(5 to 5975, 37 to 6135, 101 to 6455, 165 to 6775, 213 to 7015)
        )
        else -> BandFrequencyBounds(
            band = "5 GHz",
            minMhz = 5160,
            maxMhz = 5900,
            ticks = listOf(36 to 5180, 52 to 5260, 100 to 5500, 149 to 5745, 165 to 5825)
        )
    }

    private fun fallbackFrequencyMhz(ap: WifiApRecord, normBand: String): Int {
        if (ap.frequencyMhz > 0) return ap.frequencyMhz
        val ch = ap.channel
        if (ch <= 0) return 0
        return when (normBand) {
            "2.4 GHz" -> if (ch == 14) 2484 else 2407 + ch * 5
            "6 GHz" -> if (ch == 2) 5935 else 5950 + ch * 5
            else -> 5000 + ch * 5
        }
    }

    fun computeApEnvelopes(aps: List<WifiApRecord>, band: String): List<SpectrumApEnvelope> {
        val normBand = normalizeBand(band)
        val bounds = bandBounds(normBand)
        val span = (bounds.maxMhz - bounds.minMhz).toFloat().coerceAtLeast(1f)
        val out = ArrayList<SpectrumApEnvelope>(aps.size)

        for (ap in aps) {
            if (normalizeBand(ap.band) != normBand) continue
            val resolvedFreq = fallbackFrequencyMhz(ap, normBand)
            val apWithFreq = if (ap.frequencyMhz > 0) ap else ap.copy(frequencyMhz = resolvedFreq)
            val intervals = WifiSpectrumAnalyzer.rfSpectrumIntervals(apWithFreq)
            if (intervals.isEmpty()) continue

            val peakNorm = ((ap.rssiDbm.coerceIn(-100, -30) + 100f) / 70f).coerceIn(0.05f, 1f)
            for (iv in intervals) {
                val lo = iv.first.toFloat()
                val hi = iv.last.toFloat()
                val center = (lo + hi) * 0.5f
                val sX = ((lo - bounds.minMhz) / span).coerceIn(0f, 1f)
                val eX = ((hi - bounds.minMhz) / span).coerceIn(0f, 1f)
                val cX = ((center - bounds.minMhz) / span).coerceIn(sX, eX)
                out += SpectrumApEnvelope(
                    ap = apWithFreq,
                    centerFreqMhz = center,
                    lowFreqMhz = lo,
                    highFreqMhz = hi,
                    startNormX = sX,
                    centerNormX = cX,
                    endNormX = eX,
                    peakHeightNorm = peakNorm,
                    qbssUtilizationPct = ap.qbssUtilizationPct
                )
            }
        }
        return out
    }

    fun computeOptimalChannelHighlight(
        aps: List<WifiApRecord>,
        band: String,
        widthMhz: Int = 0
    ): OptimalChannelHighlight {
        val normBand = normalizeBand(band)
        val bounds = bandBounds(normBand)
        val span = (bounds.maxMhz - bounds.minMhz).toFloat().coerceAtLeast(1f)
        val targetWidth = if (widthMhz > 0) widthMhz else when (normBand) {
            "2.4 GHz" -> 20
            "6 GHz" -> if (aps.any { normalizeBand(it.band) == "6 GHz" && it.channelWidthMhz >= 320 }) 320 else 160
            else -> if (aps.any { normalizeBand(it.band) == "5 GHz" && it.channelWidthMhz >= 160 }) 160 else 80
        }
        val plan = WifiSpectrumAnalyzer.computeSinrMwChannelPlan(aps, normBand, targetWidth)
        val lowMhz = if (plan.recommendedLowMhz > 0) plan.recommendedLowMhz else {
            val center = if (plan.recommendedCenterFreqMhz > 0) plan.recommendedCenterFreqMhz else when (normBand) {
                "2.4 GHz" -> 2407 + plan.recommendedChannel * 5
                "6 GHz" -> 5950 + plan.recommendedChannel * 5
                else -> 5000 + plan.recommendedChannel * 5
            }
            center - plan.widthMhz / 2
        }
        val highMhz = if (plan.recommendedHighMhz > lowMhz) plan.recommendedHighMhz else lowMhz + plan.widthMhz
        val sX = ((lowMhz - bounds.minMhz).toFloat() / span).coerceIn(0f, 1f)
        val eX = ((highMhz - bounds.minMhz).toFloat() / span).coerceIn(0f, 1f)
        return OptimalChannelHighlight(
            channel = plan.recommendedChannel,
            centerFreqMhz = (lowMhz + highMhz) / 2,
            widthMhz = plan.widthMhz,
            startNormX = minOf(sX, eX),
            endNormX = maxOf(sX, eX),
            sinrDb = plan.estimatedSinrDb
        )
    }

    fun hitTestEnvelope(
        tapX: Float,
        tapY: Float,
        envelopes: List<SpectrumEnvelopeRect>,
        baselineY: Float,
        hitPadPx: Float
    ): SpectrumEnvelopeRect? {
        var best: SpectrumEnvelopeRect? = null
        var bestWidth = Float.MAX_VALUE
        var bestDist = Float.MAX_VALUE
        for (rect in envelopes) {
            val halfSpan = maxOf((rect.endX - rect.startX) * 0.5f, hitPadPx * 0.5f)
            val minX = minOf(rect.startX, rect.centerX - halfSpan) - 4f
            val maxX = maxOf(rect.endX, rect.centerX + halfSpan) + 4f
            val minY = rect.peakY - hitPadPx
            val maxY = baselineY + 8f
            if (tapX in minX..maxX && tapY in minY..maxY) {
                val width = (rect.endX - rect.startX).coerceAtLeast(0f)
                val dist = kotlin.math.hypot(rect.centerX - tapX, rect.peakY - tapY)
                val isBetter = best == null ||
                    width < bestWidth - 12f ||
                    (kotlin.math.abs(width - bestWidth) <= 12f && dist < bestDist)
                if (isBetter) {
                    best = rect
                    bestWidth = width
                    bestDist = dist
                }
            }
        }
        return best
    }
}

private class PrecomputedEnvelopeVisual(
    val envelope: SpectrumApEnvelope,
    val startX: Float,
    val centerX: Float,
    val endX: Float,
    val peakY: Float,
    val colorSlot: Int, // 0=blue (current), 1=crimson (insecure), 2=amber (strong), 3=cyan (other)
    val linePath: Path,
    val fillPath: Path,
    val qbssLayout: TextLayoutResult?
)

private class PrecomputedBandTick(
    val x: Float,
    val layout: TextLayoutResult
)

private fun buildEnvelopePaths(
    startX: Float,
    endX: Float,
    peakY: Float,
    baselineY: Float,
    linePath: Path,
    fillPath: Path
) {
    linePath.reset()
    fillPath.reset()
    val width = (endX - startX).coerceAtLeast(8f)
    val shoulder = width * 0.22f
    val plateauLeft = startX + shoulder
    val plateauRight = endX - shoulder

    linePath.moveTo(startX, baselineY)
    linePath.cubicTo(
        startX + shoulder * 0.45f, baselineY,
        plateauLeft - shoulder * 0.35f, peakY,
        plateauLeft, peakY
    )
    linePath.lineTo(plateauRight, peakY)
    linePath.cubicTo(
        plateauRight + shoulder * 0.35f, peakY,
        endX - shoulder * 0.45f, baselineY,
        endX, baselineY
    )

    fillPath.addPath(linePath)
    fillPath.lineTo(startX, baselineY)
    fillPath.close()
}

/**
 * Interactive 2.4 / 5 / 6 GHz Wi-Fi RF Spectrum Canvas.
 * Draws AP channel envelopes (20/40/80/160/320 MHz), QBSS airtime utilization overlays,
 * glowing optimal channel band, and tap-to-inspect AP detail.
 */
@Composable
fun WifiSpectrumCanvas(
    snapshot: WifiScanSnapshot,
    selectedBand: String,
    onBandChange: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val p = LocalHyperPalette.current
    val bands = remember { listOf("2.4 GHz", "5 GHz", "6 GHz") }
    val normalizedSelected = SpectrumGeometry.normalizeBand(selectedBand)
    val selectedIdx = bands.indexOf(normalizedSelected).coerceAtLeast(0)

    val envelopes = remember(snapshot.accessPoints, normalizedSelected) {
        SpectrumGeometry.computeApEnvelopes(snapshot.accessPoints, normalizedSelected)
    }
    val optimal = remember(snapshot.accessPoints, normalizedSelected) {
        SpectrumGeometry.computeOptimalChannelHighlight(snapshot.accessPoints, normalizedSelected)
    }
    val bounds = remember(normalizedSelected) { SpectrumGeometry.bandBounds(normalizedSelected) }
    val density = LocalDensity.current
    val textMeasurer = rememberTextMeasurer(cacheSize = 32)

    var canvasSize by remember { mutableStateOf(IntSize.Zero) }
    var selectedApBssid by remember(normalizedSelected) { mutableStateOf<String?>(null) }

    val lineStroke = remember { Stroke(width = 3.2f, cap = StrokeCap.Round) }
    val optimalBorderStroke = remember {
        Stroke(width = 2.5f, pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 6f), 0f))
    }

    val colorSlots = remember(p) {
        arrayOf(p.blueInk, p.crimsonInk, p.amberInk, p.cyanInk)
    }
    val slotBrushes = remember(canvasSize.height, p) {
        val h = canvasSize.height.toFloat().coerceAtLeast(1f)
        colorSlots.map { ink ->
            Brush.verticalGradient(
                colors = listOf(ink.copy(alpha = if (p.isDark) 0.34f else 0.24f), Color.Transparent),
                startY = 0f,
                endY = h
            )
        }
    }
    val optimalBrush = remember(canvasSize.height, p.emeraldInk) {
        val h = canvasSize.height.toFloat().coerceAtLeast(1f)
        Brush.verticalGradient(
            colors = listOf(p.emeraldInk.copy(alpha = 0.20f), p.emeraldInk.copy(alpha = 0.04f)),
            startY = 0f,
            endY = h
        )
    }

    val tickLabelStyle = remember(p.textMuted) {
        TextStyle(color = p.textMuted, fontSize = 10.sp, fontWeight = FontWeight.Medium)
    }
    val qbssLabelStyle = remember(p.textPrimary) {
        TextStyle(color = p.textPrimary, fontSize = 9.5.sp, fontWeight = FontWeight.Bold)
    }

    val visuals = remember(envelopes, canvasSize, qbssLabelStyle, textMeasurer) {
        val w = canvasSize.width.toFloat()
        val h = canvasSize.height.toFloat()
        if (w <= 0f || h <= 0f) emptyList()
        else {
            val topPad = 24f
            val bottomPad = 26f
            val usableH = (h - topPad - bottomPad).coerceAtLeast(1f)
            val baselineY = h - bottomPad
            envelopes.map { env ->
                val sx = env.startNormX * w
                val ex = env.endNormX * w
                val cx = env.centerNormX * w
                val py = baselineY - env.peakHeightNorm * usableH
                val slot = when {
                    env.ap.isCurrentAp -> 0
                    env.ap.isInsecure -> 1
                    env.ap.rssiDbm >= -62 -> 2
                    else -> 3
                }
                val lp = Path()
                val fp = Path()
                buildEnvelopePaths(sx, ex, py, baselineY, lp, fp)
                val qbssLayout = env.qbssUtilizationPct?.let { pct ->
                    textMeasurer.measure("$pct%", style = qbssLabelStyle)
                }
                PrecomputedEnvelopeVisual(env, sx, cx, ex, py, slot, lp, fp, qbssLayout)
            }
        }
    }
    val bandTicks = remember(bounds, canvasSize.width, tickLabelStyle, textMeasurer) {
        val w = canvasSize.width.toFloat()
        if (w <= 0f) emptyList()
        else {
            val span = (bounds.maxMhz - bounds.minMhz).toFloat().coerceAtLeast(1f)
            bounds.ticks.map { (ch, freq) ->
                val tx = ((freq - bounds.minMhz) / span).coerceIn(0f, 1f) * w
                val lbl = textMeasurer.measure("CH$ch", style = tickLabelStyle)
                val lx = (tx - lbl.size.width * 0.5f).coerceIn(0f, (w - lbl.size.width).coerceAtLeast(0f))
                PrecomputedBandTick(lx, lbl)
            }
        }
    }

    val selectedEnv = remember(envelopes, selectedApBssid) {
        envelopes.firstOrNull { it.ap.bssid == selectedApBssid }?.ap
            ?: envelopes.firstOrNull { it.ap.isCurrentAp }?.ap
    }
    val currentQbss = remember(envelopes) {
        envelopes.firstOrNull { it.ap.isCurrentAp && it.qbssUtilizationPct != null }?.qbssUtilizationPct
            ?: envelopes.mapNotNull { it.qbssUtilizationPct }.maxOrNull()
    }

    HyperCard(padding = 14.dp, modifier = modifier) {
        Text(
            text = "Phổ tần Wi-Fi RF ($normalizedSelected)",
            style = HyperType.cardTitle,
            color = p.textPrimary
        )
        Spacer(Modifier.height(8.dp))

        HyperSinglePillTabs(
            tabs = bands,
            selectedIndex = selectedIdx,
            onSelect = { idx -> onBandChange(bands[idx]) }
        )

        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            HyperBadge(
                text = "Tối ưu CH ${optimal.channel} (${optimal.widthMhz}MHz • ${"%.1f".format(optimal.sinrDb)}dB)",
                color = p.emeraldInk
            )
            HyperBadge(
                text = "${envelopes.size} AP trên $normalizedSelected",
                color = p.blueInk
            )
            if (currentQbss != null) {
                val qbssColor = when {
                    currentQbss >= 70 -> p.crimsonInk
                    currentQbss >= 45 -> p.amberInk
                    else -> p.emeraldInk
                }
                HyperBadge(text = "QBSS Airtime $currentQbss%", color = qbssColor)
            }
        }

        Spacer(Modifier.height(10.dp))

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 204.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(p.surfaceSubtle)
                .border(1.dp, p.border, RoundedCornerShape(16.dp))
        ) {
            val hitPadPx = with(density) { 28.dp.toPx() }
            Canvas(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 10.dp, vertical = 8.dp)
                    .onSizeChanged { canvasSize = it }
                    .pointerInput(visuals, canvasSize.height) {
                        val baselineY = (canvasSize.height - 26f).coerceAtLeast(hitPadPx)
                        val rects = visuals.map { v ->
                            SpectrumEnvelopeRect(
                                id = v.envelope.ap.bssid,
                                startX = v.startX,
                                centerX = v.centerX,
                                endX = v.endX,
                                peakY = v.peakY
                            )
                        }
                        detectTapGestures { offset ->
                            val hit = SpectrumGeometry.hitTestEnvelope(
                                tapX = offset.x,
                                tapY = offset.y,
                                envelopes = rects,
                                baselineY = baselineY,
                                hitPadPx = hitPadPx
                            )
                            selectedApBssid = hit?.id
                        }
                    }
            ) {
                val w = size.width
                val h = size.height
                if (w <= 0f || h <= 0f) return@Canvas
                val topPad = 24f
                val bottomPad = 26f
                val baselineY = h - bottomPad

                // Horizontal RSSI reference grid (-40, -65, -90 dBm)
                for (step in 1..3) {
                    val y = topPad + (baselineY - topPad) * (step / 4f)
                    drawLine(
                        color = p.border.copy(alpha = 0.7f),
                        start = Offset(0f, y),
                        end = Offset(w, y),
                        strokeWidth = 1f
                    )
                }
                drawLine(
                    color = p.border,
                    start = Offset(0f, baselineY),
                    end = Offset(w, baselineY),
                    strokeWidth = 1.5f
                )

                // Glowing optimal channel highlight band
                val optLeft = optimal.startNormX * w
                val optWidth = ((optimal.endNormX - optimal.startNormX) * w).coerceAtLeast(8f)
                drawRoundRect(
                    brush = optimalBrush,
                    topLeft = Offset(optLeft, topPad - 6f),
                    size = Size(optWidth, baselineY - topPad + 6f),
                    cornerRadius = CornerRadius(10f, 10f)
                )
                drawRoundRect(
                    color = p.emeraldInk.copy(alpha = 0.65f),
                    topLeft = Offset(optLeft, topPad - 6f),
                    size = Size(optWidth, baselineY - topPad + 6f),
                    cornerRadius = CornerRadius(10f, 10f),
                    style = optimalBorderStroke
                )

                // AP Gaussian/Trapezoid envelopes
                for (v in visuals) {
                    val ink = colorSlots[v.colorSlot]
                    drawPath(path = v.fillPath, brush = slotBrushes[v.colorSlot])
                    drawPath(path = v.linePath, color = ink, style = lineStroke)

                    val isSelected = selectedApBssid == v.envelope.ap.bssid
                    drawCircle(
                        color = ink,
                        radius = if (isSelected) 6f else 4f,
                        center = Offset(v.centerX, v.peakY)
                    )

                    val badgeLayout = v.qbssLayout
                    if (badgeLayout != null) {
                        val bx = (v.centerX - badgeLayout.size.width * 0.5f)
                            .coerceIn(2f, (w - badgeLayout.size.width - 8f).coerceAtLeast(2f))
                        val by = (v.peakY - badgeLayout.size.height - 6f).coerceAtLeast(2f)
                        drawRoundRect(
                            color = p.surfaceElevated.copy(alpha = 0.92f),
                            topLeft = Offset(bx - 4f, by - 2f),
                            size = Size(badgeLayout.size.width + 8f, badgeLayout.size.height + 4f),
                            cornerRadius = CornerRadius(8f, 8f)
                        )
                        drawText(badgeLayout, topLeft = Offset(bx, by))
                    }
                }

                // Channel axis ticks (pre-measured outside onDraw)
                for (tick in bandTicks) {
                    drawText(tick.layout, topLeft = Offset(tick.x, baselineY + 4f))
                }
            }

            if (envelopes.isEmpty()) {
                Text(
                    text = "Không có AP trên băng tần $normalizedSelected",
                    style = HyperType.bodyDefault,
                    color = p.textMuted,
                    modifier = Modifier.align(Alignment.Center)
                )
            }
        }

        if (selectedEnv != null) {
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(p.surfaceElevated)
                    .border(1.dp, p.border, RoundedCornerShape(12.dp))
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = selectedEnv.ssid.ifBlank { "<Hidden SSID>" },
                        style = HyperType.cardTitle,
                        fontSize = 13.sp,
                        color = p.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "${selectedEnv.bssid} • CH ${selectedEnv.channel} (${selectedEnv.channelWidthMhz}MHz)",
                        style = HyperType.codeMono,
                        fontSize = 10.5.sp,
                        color = p.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = buildString {
                        append("${selectedEnv.rssiDbm} dBm")
                        if (selectedEnv.qbssUtilizationPct != null) append(" • ${selectedEnv.qbssUtilizationPct}%")
                        if (selectedEnv.qbssStationCount != null) append(" (${selectedEnv.qbssStationCount} STA)")
                    },
                    style = HyperType.codeMono,
                    fontSize = 11.sp,
                    color = p.blueInk
                )
            }
        }
    }
}

// ==================== 3. CONFIG DIFF VIEWER & PARSER ====================

enum class StructuredDiffKind {
    ADDED, REMOVED, CONTEXT, INFO
}

data class StructuredDiffLine(
    val kind: StructuredDiffKind,
    val lineNumber: Int,
    val text: String,
    val prefixChar: Char
)

data class StructuredDiffResult(
    val addedCount: Int,
    val removedCount: Int,
    val unchangedCount: Int,
    val lines: List<StructuredDiffLine>,
    val isOrderInsensitiveFallback: Boolean = false,
    val infoNote: String = ""
) {
    fun filterByQuery(query: String, onlyChanges: Boolean = false): List<StructuredDiffLine> {
        val q = query.trim()
        return lines.filter { line ->
            val matchesChange = !onlyChanges || line.kind != StructuredDiffKind.CONTEXT
            val matchesQuery = q.isEmpty() || line.text.contains(q, ignoreCase = true)
            matchesChange && matchesQuery
        }
    }
}

object DiffLineParser {
    fun parseStructuredDiff(baseText: String, targetText: String): StructuredDiffResult {
        val summary = ConfigDiffEngine.computeDiff(baseText, targetText)
        val mapped = summary.lines.map { l ->
            val kind = when (l.prefix) {
                '+' -> StructuredDiffKind.ADDED
                '-' -> StructuredDiffKind.REMOVED
                '#' -> StructuredDiffKind.INFO
                else -> StructuredDiffKind.CONTEXT
            }
            StructuredDiffLine(
                kind = kind,
                lineNumber = l.lineNumber,
                text = l.text,
                prefixChar = l.prefix
            )
        }
        return StructuredDiffResult(
            addedCount = summary.addedCount,
            removedCount = summary.removedCount,
            unchangedCount = summary.unchangedCount,
            lines = mapped,
            isOrderInsensitiveFallback = summary.isOrderInsensitiveFallback,
            infoNote = summary.infoNote
        )
    }

    fun resolveDefaultPairIndices(backups: List<ConfigBackupRecord>): Pair<Int, Int> {
        if (backups.isEmpty()) return -1 to -1
        if (backups.size == 1) return 0 to 0
        val descIndices = backups.indices.sortedByDescending { backups[it].createdAtMs }
        return descIndices[1] to descIndices[0]
    }

    fun backupIdsKey(backups: List<ConfigBackupRecord>): List<String> = backups.map { it.id }
}

/**
 * Interactive Router Configuration Backup Diff Viewer.
 * Supports arbitrary A/B backup selection, summary counts (+N / -M), color-coded diff lines,
 * and keyword search filtering.
 */
@Composable
fun ConfigDiffViewer(
    backups: List<ConfigBackupRecord>,
    modifier: Modifier = Modifier,
    initialBaseIdx: Int = -1,
    initialTargetIdx: Int = -1,
    onSelectPair: ((base: ConfigBackupRecord, target: ConfigBackupRecord) -> Unit)? = null
) {
    val p = LocalHyperPalette.current
    if (backups.isEmpty()) {
        HyperCard(padding = 14.dp, modifier = modifier) {
            Text(
                text = "Chưa có bản sao lưu cấu hình nào để so sánh.",
                style = HyperType.bodyDefault,
                color = p.textMuted
            )
        }
        return
    }

    val backupIdsKey = remember(backups) { DiffLineParser.backupIdsKey(backups) }
    val defaultPair = remember(backupIdsKey) { DiffLineParser.resolveDefaultPairIndices(backups) }
    var baseIdx by remember(backupIdsKey, initialBaseIdx) {
        mutableIntStateOf(
            if (initialBaseIdx in backups.indices) initialBaseIdx else defaultPair.first.coerceIn(0, backups.lastIndex)
        )
    }
    var targetIdx by remember(backupIdsKey, initialTargetIdx) {
        mutableIntStateOf(
            if (initialTargetIdx in backups.indices) initialTargetIdx else defaultPair.second.coerceIn(0, backups.lastIndex)
        )
    }
    var searchQuery by remember { mutableStateOf("") }
    var onlyChanges by remember { mutableStateOf(true) }

    val safeBase = backups[baseIdx.coerceIn(0, backups.lastIndex)]
    val safeTarget = backups[targetIdx.coerceIn(0, backups.lastIndex)]

    LaunchedEffect(safeBase.id, safeTarget.id) {
        onSelectPair?.invoke(safeBase, safeTarget)
    }

    val diffResult = remember(safeBase.id, safeBase.content, safeTarget.id, safeTarget.content) {
        DiffLineParser.parseStructuredDiff(safeBase.content, safeTarget.content)
    }
    val visibleLines = remember(diffResult, searchQuery, onlyChanges) {
        diffResult.filterByQuery(searchQuery, onlyChanges)
    }

    HyperCard(padding = 14.dp, modifier = modifier) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(Icons.AutoMirrored.Rounded.CompareArrows, contentDescription = null, tint = p.blueInk, modifier = Modifier.size(18.dp))
                Text("So sánh Cấu hình A ↔ B", style = HyperType.cardTitle, color = p.textPrimary)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                HyperBadge("+${diffResult.addedCount}", p.emeraldInk)
                HyperBadge("-${diffResult.removedCount}", p.crimsonInk)
            }
        }

        Spacer(Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            BackupDropdownSelector(
                label = "Bản A (Gốc)",
                backups = backups,
                selectedIndex = baseIdx.coerceIn(0, backups.lastIndex),
                onSelect = { baseIdx = it },
                modifier = Modifier.weight(1f)
            )
            BackupDropdownSelector(
                label = "Bản B (Đích)",
                backups = backups,
                selectedIndex = targetIdx.coerceIn(0, backups.lastIndex),
                onSelect = { targetIdx = it },
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Lọc dòng cấu hình...", fontSize = 12.sp) },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(
                            onClick = { searchQuery = "" },
                            modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                        ) {
                            Icon(Icons.Rounded.Close, contentDescription = "Xóa lọc", modifier = Modifier.size(16.dp))
                        }
                    }
                },
                singleLine = true,
                textStyle = HyperType.codeMono.copy(color = p.textPrimary),
                modifier = Modifier.weight(1f)
            )

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (onlyChanges) p.blueContainer else p.surfaceSubtle,
                border = BorderStroke(1.dp, if (onlyChanges) p.blueInk.copy(alpha = 0.45f) else p.border),
                modifier = Modifier
                    .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { onlyChanges = !onlyChanges }
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(
                        Icons.Rounded.FilterList,
                        contentDescription = null,
                        tint = if (onlyChanges) p.blueInk else p.textSecondary,
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = if (onlyChanges) "Chỉ +/-" else "Tất cả",
                        style = HyperType.labelBadge,
                        color = if (onlyChanges) p.blueInk else p.textSecondary
                    )
                }
            }
        }

        if (diffResult.infoNote.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            HyperBadge(diffResult.infoNote, p.amberInk)
        }

        Spacer(Modifier.height(8.dp))

        Surface(
            shape = RoundedCornerShape(14.dp),
            color = p.surfaceSubtle,
            border = BorderStroke(1.dp, p.border),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .horizontalScroll(rememberScrollState())
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                if (visibleLines.isEmpty()) {
                    Text(
                        text = if (diffResult.addedCount == 0 && diffResult.removedCount == 0) {
                            "Không có khác biệt giữa 2 bản sao lưu."
                        } else {
                            "Không tìm thấy dòng khớp với bộ lọc."
                        },
                        style = HyperType.bodyDefault,
                        color = p.textMuted
                    )
                } else {
                    visibleLines.take(250).forEach { line ->
                        val rowBg = when (line.kind) {
                            StructuredDiffKind.ADDED -> p.emeraldContainer.copy(alpha = 0.72f)
                            StructuredDiffKind.REMOVED -> p.crimsonContainer.copy(alpha = 0.72f)
                            StructuredDiffKind.INFO -> p.amberContainer.copy(alpha = 0.72f)
                            StructuredDiffKind.CONTEXT -> Color.Transparent
                        }
                        val fg = when (line.kind) {
                            StructuredDiffKind.ADDED -> p.emeraldInk
                            StructuredDiffKind.REMOVED -> p.crimsonInk
                            StructuredDiffKind.INFO -> p.amberInk
                            StructuredDiffKind.CONTEXT -> p.textMuted
                        }
                        Text(
                            text = "${line.prefixChar} [L${line.lineNumber}] ${line.text}",
                            style = HyperType.codeMono,
                            color = fg,
                            softWrap = false,
                            modifier = Modifier
                                .clip(RoundedCornerShape(4.dp))
                                .background(rowBg)
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                    if (visibleLines.size > 250) {
                        Text(
                            text = "... (${visibleLines.size - 250} dòng nữa — thu gọn bằng ô tìm kiếm)",
                            style = HyperType.labelBadge,
                            color = p.textMuted,
                            modifier = Modifier.padding(top = 4.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun BackupDropdownSelector(
    label: String,
    backups: List<ConfigBackupRecord>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val p = LocalHyperPalette.current
    var expanded by remember { mutableStateOf(false) }
    val selected = backups[selectedIndex.coerceIn(0, backups.lastIndex)]

    Box(modifier = modifier) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = p.surfaceElevated,
            border = BorderStroke(1.dp, p.border),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .clip(RoundedCornerShape(12.dp))
                .clickable { expanded = true }
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(label, style = HyperType.labelBadge, fontSize = 10.sp, color = p.textMuted)
                    Text(
                        text = "${selected.source} • ${formatTimestamp(selected.createdAtMs)}",
                        style = HyperType.codeMono,
                        fontSize = 11.sp,
                        color = p.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Icon(Icons.Rounded.ArrowDropDown, contentDescription = label, tint = p.textSecondary)
            }
        }

        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false }
        ) {
            backups.forEachIndexed { idx, rec ->
                DropdownMenuItem(
                    text = {
                        Column {
                            Text(
                                text = "${rec.deviceName.ifBlank { rec.deviceIp }} (${rec.source})",
                                fontWeight = if (idx == selectedIndex) FontWeight.Bold else FontWeight.Normal,
                                fontSize = 12.5.sp
                            )
                            Text(
                                text = "${formatTimestamp(rec.createdAtMs)} • ${rec.content.lines().size} dòng",
                                style = HyperType.codeMono,
                                fontSize = 10.5.sp,
                                color = p.textMuted
                            )
                        }
                    },
                    onClick = {
                        onSelect(idx)
                        expanded = false
                    }
                )
            }
        }
    }
}
