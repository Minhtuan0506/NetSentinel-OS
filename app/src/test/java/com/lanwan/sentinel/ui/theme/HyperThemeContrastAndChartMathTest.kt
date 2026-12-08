package com.lanwan.sentinel.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import com.lanwan.sentinel.model.ConfigBackupRecord
import com.lanwan.sentinel.model.DeviceCategory
import com.lanwan.sentinel.model.MeshNodeInfo
import com.lanwan.sentinel.model.MeshTopologyReport
import com.lanwan.sentinel.model.NetworkDevice
import com.lanwan.sentinel.model.RiskLevel
import com.lanwan.sentinel.model.TrafficSample
import com.lanwan.sentinel.model.WifiApRecord
import com.lanwan.sentinel.ui.components.DiffLineParser
import com.lanwan.sentinel.ui.components.SpectrumEnvelopeRect
import com.lanwan.sentinel.ui.components.SpectrumGeometry
import com.lanwan.sentinel.ui.components.StructuredDiffKind
import com.lanwan.sentinel.ui.components.TopologyLayoutEngine
import com.lanwan.sentinel.ui.components.TopologyNodeRole
import com.lanwan.sentinel.ui.components.TopologyNodeStatus
import com.lanwan.sentinel.ui.components.TrafficChartMath
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HyperThemeContrastAndChartMathTest {

    @Test
    fun allLightAndDarkSemanticInkPairsMeetWcagAa45To1() {
        // Verify exact WCAG 2.1 sRGB formula anchors first
        assertEquals(21.0, WcagContrast.contrastRatio(0xFF000000L, 0xFFFFFFFFL), 0.01)
        assertEquals(1.0, WcagContrast.contrastRatio(0xFF336699L, 0xFF336699L), 0.001)

        val palettes = listOf(
            "LightCeramicMist" to LightHyperPalette,
            "DarkObsidianGlass" to DarkHyperPalette
        )

        palettes.forEach { (name, palette) ->
            val pairs = listOf(
                "emeraldInk/emeraldContainer" to (palette.emeraldInk to palette.emeraldContainer),
                "amberInk/amberContainer" to (palette.amberInk to palette.amberContainer),
                "cyanInk/cyanContainer" to (palette.cyanInk to palette.cyanContainer),
                "crimsonInk/crimsonContainer" to (palette.crimsonInk to palette.crimsonContainer),
                "blueInk/blueContainer" to (palette.blueInk to palette.blueContainer),
                "textPrimary/background" to (palette.textPrimary to palette.background),
                "textPrimary/surface" to (palette.textPrimary to palette.surface),
                "textPrimary/surfaceElevated" to (palette.textPrimary to palette.surfaceElevated),
                "textSecondary/surface" to (palette.textSecondary to palette.surface),
                "textSecondary/surfaceSubtle" to (palette.textSecondary to palette.surfaceSubtle),
                "textMuted/surface" to (palette.textMuted to palette.surface),
                "textMuted/surfaceElevated" to (palette.textMuted to palette.surfaceElevated),
                "textMuted/surfaceSubtle" to (palette.textMuted to palette.surfaceSubtle),
                "emeraldInk/surface" to (palette.emeraldInk to palette.surface),
                "amberInk/surface" to (palette.amberInk to palette.surface),
                "cyanInk/surface" to (palette.cyanInk to palette.surface),
                "crimsonInk/surface" to (palette.crimsonInk to palette.surface),
                "blueInk/surface" to (palette.blueInk to palette.surface)
            )
            pairs.forEach { (pairName, colors) ->
                val fgArgb = colors.first.toArgb().toLong() and 0xFFFFFFFFL
                val bgArgb = colors.second.toArgb().toLong() and 0xFFFFFFFFL
                val ratio = WcagContrast.contrastRatio(fgArgb, bgArgb)
                println("WCAG[$name][$pairName] = ${"%.2f".format(ratio)}:1")
                assertTrue(
                    "$name $pairName contrast ratio was ${"%.2f".format(ratio)}:1 (< 4.5:1)",
                    ratio >= 4.5
                )
            }
        }

        // Verify 8-role HyperType & tabular numerals ("tnum") on metric/code roles
        assertEquals("tnum", HyperType.displayScore.fontFeatureSettings)
        assertEquals("tnum", HyperType.metricHero.fontFeatureSettings)
        assertEquals("tnum", HyperType.metricCompact.fontFeatureSettings)
        assertEquals("tnum", HyperType.codeMono.fontFeatureSettings)
        assertNotNull(HyperType.sectionTitle)
        assertNotNull(HyperType.cardTitle)
        assertNotNull(HyperType.bodyDefault)
        assertNotNull(HyperType.labelBadge)
    }

    @Test
    fun lightSurfaceAndSurfaceElevatedAreVisuallyDistinct() {
        assertNotEquals(
            "Light Ceramic Mist surface and surfaceElevated must have distinct tonal depth",
            LightHyperPalette.surface,
            LightHyperPalette.surfaceElevated
        )
        assertNotEquals(
            "Light Ceramic Mist background and surface must be visually distinct",
            LightHyperPalette.background,
            LightHyperPalette.surface
        )
        assertNotEquals(
            "Dark Obsidian Glass surface and surfaceElevated must be visually distinct",
            DarkHyperPalette.surface,
            DarkHyperPalette.surfaceElevated
        )
        assertNotEquals(
            "Dark Obsidian Glass background and surface must be visually distinct",
            DarkHyperPalette.background,
            DarkHyperPalette.surface
        )
    }

    @Test
    fun topologyHitTestResolvesTappedNodeCoordinatesAccurately() {
        val devices = listOf(
            NetworkDevice(
                ip = "192.168.1.1",
                mac = "AA:BB:CC:DD:EE:01",
                hostname = "CoreGW",
                category = DeviceCategory.ROUTER,
                isGateway = true,
                isTrusted = true,
                isOnline = true
            ),
            NetworkDevice(
                ip = "192.168.1.2",
                mac = "AA:BB:CC:DD:EE:02",
                hostname = "MeshNode-LivingRoom",
                category = DeviceCategory.MESH_NODE,
                isTrusted = true,
                isOnline = true
            ),
            NetworkDevice(
                ip = "192.168.1.20",
                mac = "AA:BB:CC:DD:EE:20",
                hostname = "IP-Cam-Gate",
                category = DeviceCategory.CAMERA_NVR,
                isTrusted = true,
                isOnline = true,
                riskLevel = RiskLevel.HIGH
            ),
            NetworkDevice(
                ip = "192.168.1.99",
                mac = "AA:BB:CC:DD:EE:99",
                hostname = "Rogue-Box",
                category = DeviceCategory.UNKNOWN,
                isTrusted = false,
                isOnline = true,
                riskLevel = RiskLevel.CRITICAL
            ),
            NetworkDevice(
                ip = "192.168.1.50",
                mac = "AA:BB:CC:DD:EE:50",
                hostname = "Sleep-Printer",
                category = DeviceCategory.PRINTER,
                isTrusted = true,
                isOnline = false
            )
        )
        val mesh = MeshTopologyReport(
            isMeshDetected = true,
            nodeCount = 2,
            nodes = listOf(
                MeshNodeInfo(
                    nodeId = "mesh-main",
                    label = "Main Gateway",
                    role = "Node Chính (Gateway)",
                    matchedLanIp = "192.168.1.1",
                    bestRssiDbm = -45
                ),
                MeshNodeInfo(
                    nodeId = "mesh-sat-1",
                    label = "LivingRoom AP",
                    role = "Node Vệ tinh (Satellite)",
                    matchedLanIp = "192.168.1.2",
                    bestRssiDbm = -58
                )
            )
        )

        val layout = TopologyLayoutEngine.layoutNodes(
            devices = devices,
            meshReport = mesh,
            widthPx = 1000f,
            heightPx = 600f
        )

        assertTrue("Layout must contain WAN, Gateway, Mesh AP, and leaf devices", layout.nodes.size >= 6)
        assertTrue("Layout must contain edges", layout.edges.isNotEmpty())

        layout.nodes.forEach { node ->
            assertTrue("Node x out of bounds: ${node.x}", node.x in 0f..1000f)
            assertTrue("Node y out of bounds: ${node.y}", node.y in 0f..600f)
        }

        val gwNode = layout.nodes.first { it.role == TopologyNodeRole.GATEWAY }
        val rogueNode = layout.nodes.first { it.ip == "192.168.1.99" }
        val offlineNode = layout.nodes.first { it.ip == "192.168.1.50" }
        val camNode = layout.nodes.first { it.ip == "192.168.1.20" }

        assertEquals(TopologyNodeStatus.CRITICAL, rogueNode.status)
        assertEquals(TopologyNodeStatus.OFFLINE, offlineNode.status)
        assertEquals(TopologyNodeStatus.CAUTION, camNode.status)
        assertEquals(TopologyNodeStatus.HEALTHY, gwNode.status)

        // Exact & slightly offset tap within hitRadiusPx resolves to the right node
        val hitRogue = TopologyLayoutEngine.hitTestNode(
            tapX = rogueNode.x + 10f,
            tapY = rogueNode.y - 8f,
            nodes = layout.nodes,
            hitRadiusPx = 48f
        )
        assertEquals(rogueNode.id, hitRogue?.id)

        val hitGw = TopologyLayoutEngine.hitTestNode(
            tapX = gwNode.x,
            tapY = gwNode.y,
            nodes = layout.nodes,
            hitRadiusPx = 48f
        )
        assertEquals(gwNode.id, hitGw?.id)

        // Tapping well outside canvas/nodes returns null
        val miss = TopologyLayoutEngine.hitTestNode(
            tapX = 2f,
            tapY = 598f,
            nodes = layout.nodes,
            hitRadiusPx = 20f
        )
        assertNull(miss)
    }

    @Test
    fun wifiSpectrumCurveMathMaps24Ghz5GhzAnd6GhzFrequenciesInBounds() {
        val aps = listOf(
            WifiApRecord(
                ssid = "Home_24G_Narrow",
                bssid = "10:20:30:40:50:01",
                vendor = "Asus",
                rssiDbm = -44,
                frequencyMhz = 2412,
                channel = 1,
                band = "2.4 GHz",
                channelWidthMhz = 20,
                capabilities = "[WPA2-PSK]",
                securitySummary = "WPA2",
                isInsecure = false,
                isCurrentAp = true,
                qbssUtilizationPct = 38,
                qbssStationCount = 9
            ),
            WifiApRecord(
                ssid = "Neighbor_24G_Wide",
                bssid = "10:20:30:40:50:02",
                vendor = "TP-Link",
                rssiDbm = -72,
                frequencyMhz = 2462,
                channel = 11,
                band = "2.4 GHz",
                channelWidthMhz = 40,
                capabilities = "[WPA2-PSK]",
                securitySummary = "WPA2",
                isInsecure = false,
                centerFreq0Mhz = 2452
            ),
            WifiApRecord(
                ssid = "Office_5G_80",
                bssid = "10:20:30:40:50:03",
                vendor = "UniFi",
                rssiDbm = -50,
                frequencyMhz = 5180,
                channel = 36,
                band = "5 GHz",
                channelWidthMhz = 80,
                capabilities = "[WPA2-PSK]",
                securitySummary = "WPA2",
                isInsecure = false,
                centerFreq0Mhz = 5210
            ),
            WifiApRecord(
                ssid = "Office_5G_160",
                bssid = "10:20:30:40:50:04",
                vendor = "MikroTik",
                rssiDbm = -66,
                frequencyMhz = 5500,
                channel = 100,
                band = "5 GHz",
                channelWidthMhz = 160,
                capabilities = "[WPA3-SAE]",
                securitySummary = "WPA3",
                isInsecure = false,
                centerFreq0Mhz = 5570
            ),
            WifiApRecord(
                ssid = "Flagship_6E_160",
                bssid = "10:20:30:40:50:05",
                vendor = "Asus",
                rssiDbm = -48,
                frequencyMhz = 5975,
                channel = 5,
                band = "6 GHz",
                channelWidthMhz = 160,
                capabilities = "[WPA3-SAE]",
                securitySummary = "WPA3",
                isInsecure = false,
                centerFreq0Mhz = 6025,
                qbssUtilizationPct = 14
            ),
            WifiApRecord(
                ssid = "WiFi7_6G_320",
                bssid = "10:20:30:40:50:06",
                vendor = "TP-Link",
                rssiDbm = -62,
                frequencyMhz = 6775,
                channel = 165,
                band = "6 GHz",
                channelWidthMhz = 320,
                capabilities = "[WPA3-SAE]",
                securitySummary = "WPA3",
                isInsecure = false,
                centerFreq0Mhz = 6905,
                mleMldMac = "AA:BB:CC:DD:EE:FF"
            )
        )

        val env24 = SpectrumGeometry.computeApEnvelopes(aps, "2.4 GHz")
        val env5 = SpectrumGeometry.computeApEnvelopes(aps, "5 GHz")
        val env6 = SpectrumGeometry.computeApEnvelopes(aps, "6 GHz")

        assertEquals(2, env24.size)
        assertEquals(2, env5.size)
        assertEquals(2, env6.size)

        (env24 + env5 + env6).forEach { e ->
            assertTrue("startNormX out of [0,1]: ${e.startNormX}", e.startNormX in 0f..1f)
            assertTrue("centerNormX out of [0,1]: ${e.centerNormX}", e.centerNormX in 0f..1f)
            assertTrue("endNormX out of [0,1]: ${e.endNormX}", e.endNormX in 0f..1f)
            assertTrue("Expected start <= center <= end", e.startNormX <= e.centerNormX && e.centerNormX <= e.endNormX)
            assertTrue("peakHeightNorm out of (0,1]: ${e.peakHeightNorm}", e.peakHeightNorm in 0.01f..1f)
        }

        // Stronger RSSI produces taller envelope peak
        val home24 = env24.first { it.ap.ssid == "Home_24G_Narrow" }
        val neighbor24 = env24.first { it.ap.ssid == "Neighbor_24G_Wide" }
        assertTrue(home24.peakHeightNorm > neighbor24.peakHeightNorm)
        assertEquals(38, home24.qbssUtilizationPct)

        // Wider 320 MHz channel spans wider normalized width than 160 MHz in 6 GHz
        val wifi6e160 = env6.first { it.ap.ssid == "Flagship_6E_160" }
        val wifi7320 = env6.first { it.ap.ssid == "WiFi7_6G_320" }
        assertTrue(
            (wifi7320.endNormX - wifi7320.startNormX) > (wifi6e160.endNormX - wifi6e160.startNormX)
        )

        // Optimal channel highlight stays inside [0, 1] across all bands
        listOf("2.4 GHz", "5 GHz", "6 GHz").forEach { band ->
            val opt = SpectrumGeometry.computeOptimalChannelHighlight(aps, band)
            assertTrue("Optimal start out of [0,1] for $band", opt.startNormX in 0f..1f)
            assertTrue("Optimal end out of [0,1] for $band", opt.endNormX in 0f..1f)
            assertTrue("Expected optimal start < end for $band", opt.startNormX < opt.endNormX)
        }
    }

    @Test
    fun configDiffViewerComputesStructuredAddedRemovedCountsFromAnyABPair() {
        val bOldest = ConfigBackupRecord(
            id = "b1",
            deviceIp = "192.168.88.1",
            deviceName = "MikroTik Core",
            source = "SSH /export",
            createdAtMs = 1_000L,
            content = """
                /ip address add address=192.168.88.1/24 interface=bridge
                /ip service set telnet disabled=no
                /ip firewall filter add chain=input action=accept
            """.trimIndent()
        )
        val bMiddle = ConfigBackupRecord(
            id = "b2",
            deviceIp = "192.168.88.1",
            deviceName = "MikroTik Core",
            source = "SSH /export",
            createdAtMs = 2_000L,
            content = """
                /ip address add address=192.168.88.1/24 interface=bridge
                /ip service set telnet disabled=yes
                /ip firewall filter add chain=input action=accept
            """.trimIndent()
        )
        val bNewest = ConfigBackupRecord(
            id = "b3",
            deviceIp = "192.168.88.1",
            deviceName = "MikroTik Core",
            source = "MikroTik REST",
            createdAtMs = 3_000L,
            content = """
                /ip address add address=192.168.88.1/24 interface=bridge
                /ip service set telnet disabled=yes
                /ip firewall filter add chain=input action=drop
                /ip dns set allow-remote-requests=no
            """.trimIndent()
        )

        // Chronological order -> picks (bMiddle idx=1, bNewest idx=2), never hardcoded [1] vs [0]
        val chronoPair = DiffLineParser.resolveDefaultPairIndices(listOf(bOldest, bMiddle, bNewest))
        assertEquals(1 to 2, chronoPair)

        // Reverse-chronological order -> picks (bMiddle idx=1, bNewest idx=0)
        val descPair = DiffLineParser.resolveDefaultPairIndices(listOf(bNewest, bMiddle, bOldest))
        assertEquals(1 to 0, descPair)

        // Arbitrary A/B comparison: oldest vs newest
        val diffOldToNew = DiffLineParser.parseStructuredDiff(bOldest.content, bNewest.content)
        assertEquals(3, diffOldToNew.addedCount)
        assertEquals(2, diffOldToNew.removedCount)
        assertEquals(1, diffOldToNew.unchangedCount)
        assertEquals(3, diffOldToNew.lines.count { it.kind == StructuredDiffKind.ADDED })
        assertEquals(2, diffOldToNew.lines.count { it.kind == StructuredDiffKind.REMOVED })
        assertEquals(1, diffOldToNew.lines.count { it.kind == StructuredDiffKind.CONTEXT })

        // Search filter narrows structured lines cleanly
        val dnsLines = diffOldToNew.filterByQuery("dns")
        assertEquals(1, dnsLines.size)
        assertEquals(StructuredDiffKind.ADDED, dnsLines.first().kind)
    }

    @Test
    fun trafficChartMathComputesDynamicAxisScaleAndScrubIndex() {
        val samples = listOf(
            TrafficSample(timestampMs = 1_000L, rxBytesPerSec = 128_000L, txBytesPerSec = 32_000L, packetsPerSec = 120),
            TrafficSample(timestampMs = 2_000L, rxBytesPerSec = 500_000L, txBytesPerSec = 100_000L, packetsPerSec = 400),
            TrafficSample(timestampMs = 3_000L, rxBytesPerSec = 250_000L, txBytesPerSec = 64_000L, packetsPerSec = 210)
        )
        val scale = TrafficChartMath.computeAxisScale(samples)
        assertEquals(500_000L, scale.maxBytesPerSec)
        assertTrue(scale.topLabel.contains("Mbps") || scale.topLabel.contains("Kbps"))
        assertTrue(scale.midLabel.contains("Mbps") || scale.midLabel.contains("Kbps"))

        assertEquals(0, TrafficChartMath.scrubIndexForX(-10f, 300f, 3))
        assertEquals(1, TrafficChartMath.scrubIndexForX(150f, 300f, 3))
        assertEquals(2, TrafficChartMath.scrubIndexForX(400f, 300f, 3))
        assertEquals(-1, TrafficChartMath.scrubIndexForX(100f, 300f, 0))
    }

    @Test
    fun accessibleInkPrimaryButtonContrastSpectrumHitRectAndBackupIdKeyHold() {
        val palettes = listOf(LightHyperPalette, DarkHyperPalette)
        val highImpactOrange = Color(0xFFFF6B00)
        val accentsToCheck = listOf(
            HyperColors.HyperBlue,
            HyperColors.HyperBlueDeep,
            HyperColors.HyperIndigo,
            HyperColors.HyperEmerald,
            HyperColors.HyperCyan,
            HyperColors.HyperAmber,
            HyperColors.HyperCrimson,
            HyperColors.HyperCrimsonDeep,
            highImpactOrange
        )

        // 1. HyperPalette.accessibleInk checks contrast against containerForInk composited over surface & maps HyperCrimsonDeep
        for (pal in palettes) {
            assertEquals(pal.crimsonInk, pal.accessibleInk(HyperColors.HyperCrimsonDeep))
            for (acc in accentsToCheck) {
                val ink = pal.accessibleInk(acc)
                val container = pal.containerForInk(acc)
                val compositedContainer = Color(
                    WcagContrast.compositeOver(
                        container.toArgb().toLong() and 0xFFFFFFFFL,
                        pal.surface.toArgb().toLong() and 0xFFFFFFFFL
                    )
                )
                val ratioContainer = WcagContrast.contrastRatio(ink, compositedContainer)
                val ratioSurface = WcagContrast.contrastRatio(ink, pal.surface)
                assertTrue("accessibleInk($acc) vs composited container was $ratioContainer (< 4.5)", ratioContainer >= 4.5)
                assertTrue("accessibleInk($acc) vs surface was $ratioSurface (< 4.5)", ratioSurface >= 4.5)
            }
        }

        // 2. HyperPrimaryButton AA fill + foreground resolver guarantees >= 4.5:1 across all brand accents + midtones
        for (acc in accentsToCheck + listOf(Color(0xFF808080))) {
            val (bg, fg) = WcagContrast.resolvePrimaryButtonColors(acc)
            val ratio = WcagContrast.contrastRatio(fg, bg)
            assertTrue("PrimaryButton($acc -> bg=$bg, fg=$fg) contrast was $ratio (< 4.5:1)", ratio >= 4.5)
        }

        // 3. WifiSpectrumCanvas full plateau rect hit-test supports 80/160/320 MHz shoulders & prefers nested narrow channel
        val wide320 = SpectrumEnvelopeRect(id = "wide-320", startX = 100f, centerX = 300f, endX = 500f, peakY = 40f)
        val nested20 = SpectrumEnvelopeRect(id = "narrow-20", startX = 240f, centerX = 260f, endX = 280f, peakY = 80f)
        val rects = listOf(wide320, nested20)

        // Tap left shoulder of 320 MHz channel (far from center 300f and outside nested 20 MHz) -> hits wide-320!
        val shoulderHit = SpectrumGeometry.hitTestEnvelope(tapX = 125f, tapY = 120f, envelopes = rects, baselineY = 170f, hitPadPx = 40f)
        assertEquals("wide-320", shoulderHit?.id)

        // Tap inside overlapping nested 20 MHz plateau -> prefers nested narrow-20!
        val nestedHit = SpectrumGeometry.hitTestEnvelope(tapX = 260f, tapY = 95f, envelopes = rects, baselineY = 170f, hitPadPx = 40f)
        assertEquals("narrow-20", nestedHit?.id)

        // 4. ConfigDiffViewer backupIdsKey remains equal when snapshot list is re-emitted with identical IDs
        val list1 = listOf(
            ConfigBackupRecord(id = "b1", deviceIp = "192.168.1.1", deviceName = "Core", source = "SSH /export", createdAtMs = 1L, content = "a"),
            ConfigBackupRecord(id = "b2", deviceIp = "192.168.1.1", deviceName = "Core", source = "SSH /export", createdAtMs = 2L, content = "b")
        )
        val list2NewCopy = listOf(
            ConfigBackupRecord(id = "b1", deviceIp = "192.168.1.1", deviceName = "Core", source = "SSH /export", createdAtMs = 1L, content = "a"),
            ConfigBackupRecord(id = "b2", deviceIp = "192.168.1.1", deviceName = "Core", source = "SSH /export", createdAtMs = 2L, content = "b-refreshed")
        )
        assertEquals(DiffLineParser.backupIdsKey(list1), DiffLineParser.backupIdsKey(list2NewCopy))
    }
}
