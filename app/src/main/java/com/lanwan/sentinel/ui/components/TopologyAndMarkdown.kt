package com.lanwan.sentinel.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.LocalNetworkSnapshot
import com.lanwan.sentinel.model.MeshTopologyReport
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.WanTelemetry
import com.lanwan.sentinel.ui.theme.HyperColors
import com.lanwan.sentinel.ui.theme.HyperType
import com.lanwan.sentinel.ui.theme.LocalHyperPalette
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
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

enum class TopologyNodeRole {
    WAN, GATEWAY, MESH_AP, DEVICE
}

enum class TopologyNodeStatus {
    HEALTHY, CAUTION, CRITICAL, OFFLINE
}

data class TopologyGraphNode(
    val id: String,
    val label: String,
    val ip: String,
    val role: TopologyNodeRole,
    val status: TopologyNodeStatus,
    val x: Float,
    val y: Float,
    val radiusPx: Float,
    val parentId: String? = null,
    val device: NetworkDevice? = null,
    val rssiDbm: Int? = null
)

data class TopologyGraphEdge(
    val fromId: String,
    val toId: String,
    val isBackhaul: Boolean,
    val isActive: Boolean,
    val status: TopologyNodeStatus
)

data class TopologyGraphLayout(
    val nodes: List<TopologyGraphNode>,
    val edges: List<TopologyGraphEdge>
)

/**
 * Pure-Kotlin Topology Graph Layout & Hit-Testing Engine.
 * Builds a radial/hierarchical WAN -> Gateway -> Mesh AP -> LAN Device graph bounded inside
 * `[0..widthPx] x [0..heightPx]` and resolves touch coordinates deterministically.
 */
object TopologyLayoutEngine {

    private fun statusForDevice(dev: NetworkDevice): TopologyNodeStatus = when {
        !dev.isOnline -> TopologyNodeStatus.OFFLINE
        !dev.isTrusted || dev.riskLevel == RiskLevel.CRITICAL -> TopologyNodeStatus.CRITICAL
        dev.riskLevel == RiskLevel.HIGH || dev.riskLevel == RiskLevel.MEDIUM || dev.detectedFaults.isNotEmpty() ->
            TopologyNodeStatus.CAUTION
        else -> TopologyNodeStatus.HEALTHY
    }

    fun layoutNodes(
        devices: List<NetworkDevice>,
        meshReport: MeshTopologyReport? = null,
        widthPx: Float,
        heightPx: Float,
        wanLabel: String = "WAN",
        dnsIntegrityOk: Boolean = true,
        maxLeafDevices: Int = 16
    ): TopologyGraphLayout {
        if (widthPx <= 0f || heightPx <= 0f) {
            return TopologyGraphLayout(emptyList(), emptyList())
        }

        val marginX = minOf(34f, widthPx * 0.08f)
        val marginY = minOf(26f, heightPx * 0.08f)
        val nodes = ArrayList<TopologyGraphNode>(devices.size + 4)
        val edges = ArrayList<TopologyGraphEdge>(devices.size + 4)

        val wanId = "__wan__"
        val wanStatus = if (dnsIntegrityOk) TopologyNodeStatus.HEALTHY else TopologyNodeStatus.CRITICAL
        val wanX = (widthPx * 0.5f).coerceIn(marginX, widthPx - marginX)
        val wanY = (heightPx * 0.11f).coerceIn(marginY, heightPx - marginY)
        nodes += TopologyGraphNode(
            id = wanId,
            label = wanLabel.ifBlank { "WAN" },
            ip = "",
            role = TopologyNodeRole.WAN,
            status = wanStatus,
            x = wanX,
            y = wanY,
            radiusPx = 13f
        )

        val gwDevice = devices.firstOrNull { it.isGateway }
            ?: devices.firstOrNull { it.category == DeviceCategory.ROUTER }
        val gwId = gwDevice?.uniqueKey?.ifBlank { gwDevice.ip } ?: "__gateway__"
        val gwStatus = gwDevice?.let(::statusForDevice) ?: TopologyNodeStatus.HEALTHY
        val gwX = (widthPx * 0.5f).coerceIn(marginX, widthPx - marginX)
        val gwY = (heightPx * 0.34f).coerceIn(marginY, heightPx - marginY)
        nodes += TopologyGraphNode(
            id = gwId,
            label = gwDevice?.displayName ?: "Gateway",
            ip = gwDevice?.ip ?: "",
            role = TopologyNodeRole.GATEWAY,
            status = gwStatus,
            x = gwX,
            y = gwY,
            radiusPx = 20f,
            parentId = wanId,
            device = gwDevice
        )
        edges += TopologyGraphEdge(
            fromId = wanId,
            toId = gwId,
            isBackhaul = true,
            isActive = true,
            status = wanStatus
        )

        // Identify Mesh AP / Switch AP tier nodes
        val apNodes = ArrayList<TopologyGraphNode>()
        val usedDeviceKeys = HashSet<String>()
        if (gwDevice != null) usedDeviceKeys += gwDevice.uniqueKey

        val meshSatellites = meshReport?.nodes.orEmpty().filterNot { mn ->
            gwDevice != null && (
                (mn.matchedLanIp.isNotBlank() && mn.matchedLanIp == gwDevice.ip) ||
                    (mn.matchedLanMac.isNotBlank() && mn.matchedLanMac.equals(gwDevice.mac, ignoreCase = true)) ||
                    mn.role.contains("Chính", ignoreCase = true)
                )
        }
        val lanInfraAps = devices.filter { dev ->
            dev.uniqueKey !in usedDeviceKeys &&
                (dev.category == DeviceCategory.MESH_NODE || dev.category == DeviceCategory.SWITCH_AP)
        }

        val rawApPairs = ArrayList<Pair<NetworkDevice?, com.lanwan.sentinel.model.MeshNodeInfo?>>()
        meshSatellites.take(4).forEach { mn ->
            val matchedDev = devices.firstOrNull { d ->
                (mn.matchedLanIp.isNotBlank() && d.ip == mn.matchedLanIp) ||
                    (mn.matchedLanMac.isNotBlank() && d.mac.equals(mn.matchedLanMac, ignoreCase = true))
            }
            if (matchedDev != null) usedDeviceKeys += matchedDev.uniqueKey
            rawApPairs += matchedDev to mn
        }
        lanInfraAps.forEach { dev ->
            if (dev.uniqueKey !in usedDeviceKeys && rawApPairs.size < 4) {
                usedDeviceKeys += dev.uniqueKey
                rawApPairs += dev to null
            }
        }

        if (rawApPairs.isNotEmpty()) {
            val apY = (heightPx * 0.56f).coerceIn(marginY, heightPx - marginY)
            val usableW = (widthPx - marginX * 2f).coerceAtLeast(1f)
            rawApPairs.forEachIndexed { idx, (dev, mn) ->
                val frac = if (rawApPairs.size == 1) 0.5f else (idx + 0.5f) / rawApPairs.size.toFloat()
                val apX = (marginX + usableW * frac).coerceIn(marginX, widthPx - marginX)
                val apId = dev?.uniqueKey ?: mn?.nodeId ?: "ap-$idx"
                val apStatus = when {
                    mn?.suspectedRogue == true -> TopologyNodeStatus.CRITICAL
                    dev != null -> statusForDevice(dev)
                    else -> TopologyNodeStatus.HEALTHY
                }
                val apLabel = dev?.displayName ?: mn?.label?.ifBlank { "Mesh AP" } ?: "Mesh AP"
                val apIp = dev?.ip ?: mn?.matchedLanIp.orEmpty()
                val node = TopologyGraphNode(
                    id = apId,
                    label = apLabel,
                    ip = apIp,
                    role = TopologyNodeRole.MESH_AP,
                    status = apStatus,
                    x = apX,
                    y = apY,
                    radiusPx = 15f,
                    parentId = gwId,
                    device = dev,
                    rssiDbm = mn?.bestRssiDbm
                )
                apNodes += node
                nodes += node
                edges += TopologyGraphEdge(
                    fromId = gwId,
                    toId = apId,
                    isBackhaul = true,
                    isActive = apStatus != TopologyNodeStatus.OFFLINE,
                    status = apStatus
                )
            }
        }

        // Remaining leaf LAN devices
        val leaves = devices
            .filter { it.uniqueKey !in usedDeviceKeys }
            .sortedWith(
                compareBy<NetworkDevice> { it.isTrusted }
                    .thenByDescending { it.isOnline }
                    .thenByDescending { it.riskLevel.weight }
            )
            .take(maxLeafDevices)

        if (leaves.isNotEmpty()) {
            val total = leaves.size
            val hasMeshTier = apNodes.isNotEmpty()
            val usableW = (widthPx - marginX * 2f).coerceAtLeast(1f)
            val centerX = widthPx * 0.5f
            val baseY = if (hasMeshTier) heightPx * 0.78f else heightPx * 0.52f
            val arcRadiusX = (usableW * 0.45f).coerceAtLeast(24f)
            val arcRadiusY = ((heightPx - marginY - baseY) * 0.65f).coerceAtLeast(20f)

            leaves.forEachIndexed { idx, dev ->
                val x: Float
                val y: Float
                if (hasMeshTier) {
                    val row = if (total > 6) idx % 2 else 0
                    val frac = if (total == 1) 0.5f else idx.toFloat() / (total - 1).toFloat()
                    x = (marginX + usableW * frac).coerceIn(marginX, widthPx - marginX)
                    val rowOffset = if (row == 1) minOf(28f, (heightPx - marginY - baseY).coerceAtLeast(0f)) else 0f
                    y = (baseY + rowOffset).coerceIn(marginY, heightPx - marginY)
                } else {
                    val angle = TopologyLayoutHelper.satelliteAngleRadians(idx, total)
                    x = (centerX + (cos(angle) * arcRadiusX).toFloat()).coerceIn(marginX, widthPx - marginX)
                    y = (gwY + (sin(angle) * arcRadiusY).toFloat()).coerceIn(marginY, heightPx - marginY)
                }

                val parentNode = if (apNodes.isNotEmpty()) {
                    apNodes.minByOrNull { hypot(it.x - x, it.y - y) }
                } else null
                val parentId = parentNode?.id ?: gwId
                val st = statusForDevice(dev)
                val leafId = dev.uniqueKey.ifBlank { dev.ip }
                nodes += TopologyGraphNode(
                    id = leafId,
                    label = dev.displayName,
                    ip = dev.ip,
                    role = TopologyNodeRole.DEVICE,
                    status = st,
                    x = x,
                    y = y,
                    radiusPx = 11f,
                    parentId = parentId,
                    device = dev
                )
                edges += TopologyGraphEdge(
                    fromId = parentId,
                    toId = leafId,
                    isBackhaul = false,
                    isActive = st != TopologyNodeStatus.OFFLINE,
                    status = st
                )
            }
        }

        return TopologyGraphLayout(nodes = nodes, edges = edges)
    }

    fun hitTestNode(
        tapX: Float,
        tapY: Float,
        nodes: List<TopologyGraphNode>,
        hitRadiusPx: Float = 48f
    ): TopologyGraphNode? {
        var best: TopologyGraphNode? = null
        var bestDist = Float.MAX_VALUE
        for (node in nodes) {
            val threshold = maxOf(hitRadiusPx, node.radiusPx)
            val dist = hypot(node.x - tapX, node.y - tapY)
            if (dist <= threshold && dist < bestDist) {
                bestDist = dist
                best = node
            }
        }
        return best
    }
}

/**
 * Interactive Radial/Hierarchical LAN/WAN/Mesh Topology Canvas.
 * Features tap hit-testing (>= 48dp target), status-matched rings, animated packet pulse along
 * active edges, and zero per-frame allocations inside Canvas `onDraw`.
 */
@Composable
fun InteractiveTopologyCanvas(
    devices: List<NetworkDevice>,
    onNodeClick: (TopologyGraphNode) -> Unit,
    modifier: Modifier = Modifier,
    meshReport: MeshTopologyReport? = null,
    wanLabel: String = "WAN",
    dnsIntegrityOk: Boolean = true,
    selectedNodeId: String? = null
) {
    val p = LocalHyperPalette.current
    val density = LocalDensity.current
    val textMeasurer = rememberTextMeasurer(cacheSize = 32)
    var canvasSize by remember { mutableStateOf(IntSize.Zero) }

    val layout = remember(devices, meshReport, canvasSize, wanLabel, dnsIntegrityOk) {
        TopologyLayoutEngine.layoutNodes(
            devices = devices,
            meshReport = meshReport,
            widthPx = canvasSize.width.toFloat(),
            heightPx = canvasSize.height.toFloat(),
            wanLabel = wanLabel,
            dnsIntegrityOk = dnsIntegrityOk
        )
    }
    val nodeById = remember(layout) { layout.nodes.associateBy { it.id } }
    val reducedMotion = rememberReducedMotion()
    val shouldPulse = remember(layout.edges, reducedMotion) {
        !reducedMotion && layout.edges.any { it.isActive }
    }
    val pulseProgress = if (shouldPulse) {
        val transition = rememberInfiniteTransition(label = "topoPulse")
        val anim by transition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1900, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "edgePulse"
        )
        anim
    } else {
        0f
    }

    val backhaulDash = remember { PathEffect.dashPathEffect(floatArrayOf(12f, 8f), 0f) }
    val gwRingStroke = remember { Stroke(width = 3.5f) }
    val selectedRingStroke = remember { Stroke(width = 3f) }
    val tapRadiusPx = with(density) { 28.dp.toPx() }
    val labelStyle = remember(p.textSecondary) {
        TextStyle(color = p.textSecondary, fontSize = 9.5.sp, fontWeight = FontWeight.SemiBold)
    }
    val nodeLabels = remember(layout, selectedNodeId, labelStyle, textMeasurer) {
        layout.nodes.map { node ->
            val isSelected = selectedNodeId != null && selectedNodeId == node.id
            val showLabel = node.role != TopologyNodeRole.DEVICE || layout.nodes.size <= 10 || isSelected
            if (!showLabel) null
            else {
                val shortText = when (node.role) {
                    TopologyNodeRole.WAN -> "WAN"
                    TopologyNodeRole.GATEWAY -> "GW"
                    TopologyNodeRole.MESH_AP -> node.label.take(10)
                    TopologyNodeRole.DEVICE -> node.ip.substringAfterLast('.').let { if (it.isNotBlank()) ".$it" else node.label.take(6) }
                }
                textMeasurer.measure(shortText, style = labelStyle)
            }
        }
    }

    Canvas(
        modifier = modifier
            .onSizeChanged { canvasSize = it }
            .pointerInput(layout) {
                detectTapGestures { tap ->
                    val hit = TopologyLayoutEngine.hitTestNode(
                        tapX = tap.x,
                        tapY = tap.y,
                        nodes = layout.nodes,
                        hitRadiusPx = tapRadiusPx
                    )
                    if (hit != null) {
                        onNodeClick(hit)
                    }
                }
            }
    ) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas

        fun colorForStatus(role: TopologyNodeRole, status: TopologyNodeStatus): Color = when {
            status == TopologyNodeStatus.CRITICAL -> p.crimsonInk
            status == TopologyNodeStatus.CAUTION -> p.amberInk
            status == TopologyNodeStatus.OFFLINE -> p.textMuted
            role == TopologyNodeRole.WAN -> p.cyanInk
            role == TopologyNodeRole.GATEWAY -> p.blueInk
            role == TopologyNodeRole.MESH_AP -> HyperColors.HyperIndigo
            else -> p.emeraldInk
        }

        // Draw edges & animated traffic pulse dots
        for (edge in layout.edges) {
            val from = nodeById[edge.fromId] ?: continue
            val to = nodeById[edge.toId] ?: continue
            val edgeColor = colorForStatus(to.role, edge.status)
            drawLine(
                color = edgeColor.copy(alpha = if (edge.isActive) 0.48f else 0.20f),
                start = Offset(from.x, from.y),
                end = Offset(to.x, to.y),
                strokeWidth = if (edge.isBackhaul) 4.2f else 2.6f,
                pathEffect = if (edge.isBackhaul) backhaulDash else null,
                cap = StrokeCap.Round
            )

            if (edge.isActive) {
                val px = from.x + (to.x - from.x) * pulseProgress
                val py = from.y + (to.y - from.y) * pulseProgress
                drawCircle(
                    color = edgeColor.copy(alpha = 0.85f),
                    radius = if (edge.isBackhaul) 4.2f else 3.2f,
                    center = Offset(px, py)
                )
            }
        }

        // Draw nodes with status rings and pre-measured short labels
        for (idx in layout.nodes.indices) {
            val node = layout.nodes[idx]
            val nodeColor = colorForStatus(node.role, node.status)
            val isSelected = selectedNodeId != null && selectedNodeId == node.id
            val haloAlpha = if (node.status == TopologyNodeStatus.CRITICAL) {
                0.20f + 0.16f * (1f - pulseProgress)
            } else {
                0.20f
            }

            drawCircle(
                color = nodeColor.copy(alpha = haloAlpha),
                radius = node.radiusPx + 8f,
                center = Offset(node.x, node.y)
            )
            if (node.role == TopologyNodeRole.GATEWAY) {
                drawCircle(
                    color = nodeColor,
                    radius = node.radiusPx + 3f,
                    center = Offset(node.x, node.y),
                    style = gwRingStroke
                )
            }
            if (isSelected) {
                drawCircle(
                    color = p.textPrimary,
                    radius = node.radiusPx + 6f,
                    center = Offset(node.x, node.y),
                    style = selectedRingStroke
                )
            }
            drawCircle(
                color = nodeColor,
                radius = node.radiusPx,
                center = Offset(node.x, node.y)
            )

            val measured = nodeLabels.getOrNull(idx)
            if (measured != null) {
                val lx = (node.x - measured.size.width * 0.5f)
                    .coerceIn(2f, (w - measured.size.width - 2f).coerceAtLeast(2f))
                val ly = (node.y + node.radiusPx + 3f)
                    .coerceIn(2f, (h - measured.size.height - 2f).coerceAtLeast(2f))
                drawText(measured, topLeft = Offset(lx, ly))
            }
        }
    }
}

/**
 * Interactive HyperOS 4 Live LAN/WAN Network Topology Map Card.
 * Preserves backward-compatible signature while upgrading internals to [InteractiveTopologyCanvas].
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HyperTopologyMapCard(
    localNet: LocalNetworkSnapshot,
    wan: WanTelemetry,
    devices: List<NetworkDevice>,
    onSelectDevice: (String) -> Unit,
    meshReport: MeshTopologyReport? = null
) {
    val p = LocalHyperPalette.current
    var inspectedNodeId by remember { mutableStateOf<String?>(null) }
    var inspectedNodeFallback by remember { mutableStateOf<TopologyGraphNode?>(null) }
    val liveLayout = remember(devices, meshReport, wan.publicIp, wan.dnsIntegrityOk) {
        TopologyLayoutEngine.layoutNodes(
            devices = devices,
            meshReport = meshReport,
            widthPx = 320f,
            heightPx = 216f,
            wanLabel = wan.publicIp.ifBlank { "WAN" },
            dnsIntegrityOk = wan.dnsIntegrityOk
        )
    }
    val inspectedNode = remember(inspectedNodeId, inspectedNodeFallback, liveLayout) {
        inspectedNodeId?.let { id -> liveLayout.nodes.firstOrNull { it.id == id } ?: inspectedNodeFallback?.takeIf { it.id == id } }
    }

    HyperCard(padding = 14.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "Sơ đồ Topology LAN ↔ WAN trực quan",
                    style = HyperType.cardTitle,
                    color = p.textPrimary,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "WAN ${wan.publicIp}  ↔  GW ${localNet.gatewayIp.ifBlank { "—" }}  ↔  ${devices.size} nút mạng",
                    style = HyperType.codeMono,
                    color = p.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(8.dp))
            HyperBadge("${devices.count { it.isOnline }} Live", p.emeraldInk)
        }

        Spacer(Modifier.height(10.dp))

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 216.dp)
                .clip(RoundedCornerShape(18.dp))
                .background(p.surfaceSubtle)
                .border(1.dp, p.border, RoundedCornerShape(18.dp))
        ) {
            InteractiveTopologyCanvas(
                devices = devices,
                onNodeClick = { node ->
                    inspectedNodeId = node.id
                    inspectedNodeFallback = node
                    val targetIp = node.device?.ip ?: node.ip
                    if (targetIp.isNotBlank() && node.role != TopologyNodeRole.WAN) {
                        onSelectDevice(targetIp)
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 216.dp)
                    .padding(10.dp),
                meshReport = meshReport,
                wanLabel = wan.publicIp.ifBlank { "WAN" },
                dnsIntegrityOk = wan.dnsIntegrityOk,
                selectedNodeId = inspectedNode?.id
            )
        }

        Spacer(Modifier.height(8.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            HyperBadge("WAN", p.cyanInk)
            HyperBadge("GW", p.blueInk)
            HyperBadge("Mesh", HyperColors.HyperIndigo)
            HyperBadge("Lạ/Rủi ro", p.crimsonInk)
        }

        val tapped = inspectedNode
        if (tapped != null) {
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
                        text = tapped.label,
                        style = HyperType.cardTitle,
                        fontSize = 13.sp,
                        color = p.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (tapped.ip.isNotBlank()) {
                        Text(
                            text = tapped.ip,
                            style = HyperType.codeMono,
                            fontSize = 11.sp,
                            color = p.textSecondary
                        )
                    }
                }
                val badgeColor = when (tapped.status) {
                    TopologyNodeStatus.CRITICAL -> p.crimsonInk
                    TopologyNodeStatus.CAUTION -> p.amberInk
                    TopologyNodeStatus.OFFLINE -> p.textMuted
                    TopologyNodeStatus.HEALTHY -> p.emeraldInk
                }
                HyperBadge(tapped.role.name, badgeColor)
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
                        !dev.isTrusted -> p.crimsonInk
                        dev.isGateway -> p.blueInk
                        dev.category == DeviceCategory.CAMERA_NVR -> HyperColors.HyperIndigo
                        else -> p.emeraldInk
                    }
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = p.containerForInk(c),
                        modifier = Modifier
                            .defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                            .clip(RoundedCornerShape(50))
                            .clickable { onSelectDevice(dev.ip) }
                    ) {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                        ) {
                            Text(
                                text = "${if (dev.isGateway) "GW " else ""}${dev.ip}",
                                style = HyperType.codeMono,
                                color = c,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 11.sp
                            )
                        }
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
                                style = HyperType.codeMono,
                                color = lineColor,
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
                                color = p.blueInk,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(top = 3.dp)
                            )
                        }
                        line.startsWith("### ") || line.startsWith("## ") || line.startsWith("# ") -> {
                            val title = line.trimStart('#', ' ')
                            Text(
                                text = title,
                                color = p.blueInk,
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.sp,
                                modifier = Modifier.padding(top = 4.dp)
                            )
                        }
                        line.startsWith("- ") || line.startsWith("* ") -> {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text("•", color = p.blueInk, fontWeight = FontWeight.Bold, fontSize = 13.sp)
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
