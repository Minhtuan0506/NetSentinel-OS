package com.lanwan.sentinel.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.WanTelemetry
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

object TopologyLayoutHelper {
    const val SATELLITE_RADIUS_X_FACTOR = 0.42f
    const val SATELLITE_RADIUS_Y_FACTOR = 0.36f

    fun satelliteAngleRadians(index: Int, totalCount: Int): Double {
        if (totalCount <= 1) return PI * 0.5
        val clamped = index.coerceIn(0, totalCount - 1)
        return PI * (0.12 + 0.76 * (clamped.toDouble() / (totalCount - 1).toDouble()))
    }
}

/**
 * Interactive HyperOS 4 Live LAN/WAN Network Topology Map Canvas.
 * Visualizes WAN Internet -> Core Gateway -> Discovered Routers/Cameras/PCs/Rogue devices.
 */
@Composable
fun HyperTopologyMapCard(
    localNet: LocalNetworkSnapshot,
    wan: WanTelemetry,
    devices: List<NetworkDevice>,
    onSelectDevice: (String) -> Unit
) {
    val p = LocalHyperPalette.current
    val satellites = remember(devices) { devices.filterNot { it.isGateway }.take(10) }

    HyperCard(padding = 14.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "Sơ đồ Topology LAN ↔ WAN trực quan",
                    color = p.textPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "WAN ${wan.publicIp}  ↔  GW ${localNet.gatewayIp.ifBlank { "—" }}  ↔  ${devices.size} nút mạng",
                    color = p.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            HyperBadge("${devices.count { it.isOnline }} Live", HyperColors.HyperEmerald)
        }

        Spacer(Modifier.height(10.dp))

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(190.dp)
                .clip(RoundedCornerShape(18.dp))
                .background(if (p.isDark) Color(0xFF0D131D) else Color(0xFFF6F9FE))
        ) {
            Canvas(modifier = Modifier.fillMaxSize().padding(14.dp)) {
                val w = size.width
                val h = size.height
                val wanNode = Offset(w * 0.5f, h * 0.14f)
                val gwNode = Offset(w * 0.5f, h * 0.48f)

                // WAN -> Gateway dashed backbone link
                drawLine(
                    color = if (wan.dnsIntegrityOk) HyperColors.HyperCyan else HyperColors.HyperCrimson,
                    start = wanNode,
                    end = gwNode,
                    strokeWidth = 5f,
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 8f), 0f),
                    cap = StrokeCap.Round
                )

                // Gateway -> LAN satellite arcs
                satellites.forEachIndexed { idx, dev ->
                    val angle = TopologyLayoutHelper.satelliteAngleRadians(idx, satellites.size)
                    val radiusX = w * TopologyLayoutHelper.SATELLITE_RADIUS_X_FACTOR
                    val radiusY = h * TopologyLayoutHelper.SATELLITE_RADIUS_Y_FACTOR
                    val pos = Offset(
                        x = gwNode.x + (cos(angle) * radiusX).toFloat(),
                        y = gwNode.y + (sin(angle) * radiusY).toFloat()
                    )
                    val nodeColor = when {
                        !dev.isTrusted || dev.riskLevel == RiskLevel.CRITICAL -> HyperColors.HyperCrimson
                        dev.riskLevel == RiskLevel.HIGH -> HyperColors.HyperAmber
                        dev.category == DeviceCategory.CAMERA_NVR -> HyperColors.HyperIndigo
                        dev.category == DeviceCategory.SWITCH_AP -> HyperColors.HyperCyan
                        dev.isOnline -> HyperColors.HyperEmerald
                        else -> p.textMuted
                    }
                    drawLine(
                        color = nodeColor.copy(alpha = 0.45f),
                        start = gwNode,
                        end = pos,
                        strokeWidth = 3f
                    )
                    drawCircle(color = nodeColor.copy(alpha = 0.22f), radius = 16f, center = pos)
                    drawCircle(color = nodeColor, radius = 9f, center = pos)
                }

                // Draw WAN node
                drawCircle(color = HyperColors.HyperCyan.copy(alpha = 0.22f), radius = 20f, center = wanNode)
                drawCircle(color = HyperColors.HyperCyan, radius = 12f, center = wanNode)

                // Draw Core Gateway node
                drawCircle(color = HyperColors.HyperBlue.copy(alpha = 0.20f), radius = 28f, center = gwNode)
                drawCircle(
                    color = HyperColors.HyperBlue,
                    radius = 20f,
                    center = gwNode,
                    style = Stroke(width = 4f)
                )
                drawCircle(color = HyperColors.HyperBlue, radius = 13f, center = gwNode)
            }

            // Crisp overlay legend pills
            Row(
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                HyperBadge("WAN", HyperColors.HyperCyan)
                HyperBadge("GW", HyperColors.HyperBlue)
            }
            Row(
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                HyperBadge("Cam", HyperColors.HyperIndigo)
                HyperBadge("Lạ/Rủi ro", HyperColors.HyperCrimson)
            }
        }

        if (devices.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                devices.take(10).forEach { dev ->
                    val c = when {
                        !dev.isTrusted -> HyperColors.HyperCrimson
                        dev.isGateway -> HyperColors.HyperBlue
                        dev.category == DeviceCategory.CAMERA_NVR -> HyperColors.HyperIndigo
                        else -> HyperColors.HyperEmerald
                    }
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = c.copy(alpha = 0.12f),
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .clickable { onSelectDevice(dev.ip) }
                    ) {
                        Text(
                            text = "${if (dev.isGateway) "GW " else ""}${dev.ip}",
                            color = c,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                        )
                    }
                }
            }
        }
    }
}

private val mdBoldRegex = Regex("""\*\*(.+?)\*\*""")

/**
 * Clean HyperOS 4 Markdown & Diff Block Renderer for AI SOC Analysis Reports.
 * Renders headings (###), bullet lists, **bold** emphasis, and ```code / unified diff``` blocks.
 * Memoizes parsing and strips all AI control tags ([RULE], [ROUTER_CMD], [WEB_ACTION], [CONFIDENCE], etc.).
 */
@Composable
fun HyperRichMarkdownView(
    markdown: String,
    modifier: Modifier = Modifier
) {
    val p = LocalHyperPalette.current
    val blocks = remember(markdown) {
        val cleaned = com.lanwan.sentinel.engine.ai.AiUserReportParser.stripAllControlTags(markdown)
        splitMarkdownBlocks(cleaned)
    }

    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        for (block in blocks) {
            if (block.isCode) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = Color(0xFF0C111B),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier
                            .horizontalScroll(rememberScrollState())
                            .padding(11.dp),
                        verticalArrangement = Arrangement.spacedBy(1.dp)
                    ) {
                        block.text.lines().forEach { line ->
                            val lineColor = when {
                                line.startsWith("+") && !line.startsWith("+++") -> Color(0xFF4ADE80)
                                line.startsWith("-") && !line.startsWith("---") -> Color(0xFFF87171)
                                line.startsWith("#") || line.startsWith("//") -> Color(0xFF94A3B8)
                                else -> Color(0xFF93C5FD)
                            }
                            Text(
                                text = line,
                                color = lineColor,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                lineHeight = 15.sp,
                                softWrap = false
                            )
                        }
                    }
                }
            } else {
                block.text.lines().forEach { rawLine ->
                    val line = rawLine.trimEnd()
                    when {
                        line.isBlank() -> Spacer(Modifier.height(2.dp))
                        line.startsWith("#### ") -> {
                            val title = line.trimStart('#', ' ')
                            Text(
                                text = title,
                                color = HyperColors.HyperBlue,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(top = 3.dp)
                            )
                        }
                        line.startsWith("### ") || line.startsWith("## ") || line.startsWith("# ") -> {
                            val title = line.trimStart('#', ' ')
                            Text(
                                text = title,
                                color = HyperColors.HyperBlue,
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.sp,
                                modifier = Modifier.padding(top = 4.dp)
                            )
                        }
                        line.startsWith("- ") || line.startsWith("* ") -> {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("•", color = HyperColors.HyperBlue, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                StyledInlineText(line.substring(2), p.textPrimary)
                            }
                        }
                        else -> StyledInlineText(line, p.textPrimary)
                    }
                }
            }
        }
    }
}

@Composable
private fun StyledInlineText(text: String, baseColor: Color) {
    val annotated = remember(text, baseColor) {
        buildAnnotatedString {
            var idx = 0
            for (m in mdBoldRegex.findAll(text)) {
                if (m.range.first > idx) {
                    append(text.substring(idx, m.range.first))
                }
                withStyle(SpanStyle(fontWeight = FontWeight.Bold, color = baseColor)) {
                    append(m.groupValues[1])
                }
                idx = m.range.last + 1
            }
            if (idx < text.length) append(text.substring(idx))
        }
    }
    Text(
        text = annotated,
        color = baseColor,
        fontSize = 13.sp,
        lineHeight = 19.sp
    )
}

private data class MdBlock(val isCode: Boolean, val text: String)

private fun splitMarkdownBlocks(raw: String): List<MdBlock> {
    val out = mutableListOf<MdBlock>()
    val lines = raw.lines()
    var inCode = false
    val buf = StringBuilder()

    fun flush() {
        if (buf.isNotEmpty()) {
            out += MdBlock(inCode, buf.toString().trimEnd())
            buf.clear()
        }
    }

    for (line in lines) {
        if (line.trimStart().startsWith("```")) {
            flush()
            inCode = !inCode
        } else {
            if (buf.isNotEmpty()) buf.append('\n')
            buf.append(line)
        }
    }
    flush()
    return out
}
