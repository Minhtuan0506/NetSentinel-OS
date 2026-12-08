package com.lanwan.sentinel.engine.lan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.lanwan.sentinel.model.KernelSocketEntry
import com.lanwan.sentinel.model.PrivilegedKernelReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Deep Android OS / Kernel / Optional Root Telemetry Bridge (v2.5).
 *
 * Operates across TWO tiers automatically:
 *  - Tier 1 (Universal Non-Root — works on every Android 8..16 phone):
 *    Reads permitted /proc/net/{arp,tcp,tcp6,udp,udp6,route}, `/system/bin/ip neigh/route`,
 *    plus full ConnectivityManager.allNetworks inspection (multi-interface Wi-Fi/LTE/VPN routes,
 *    Private DNS mode, active system HTTP proxy detection).
 *  - Tier 2 (Privileged Root `su` — auto-detected cleanly with strict timeout when Magisk/KernelSU/APatch present):
 *    Unlocks full kernel ARP & IPv6 NDP tables (`ip neigh`, `ip -6 neigh`), all policy routing tables
 *    (`ip route show table all`), process-mapped sockets (`ss -tunap`), and Wi-Fi PHY driver metrics
 *    (`iw dev wlan0 link` / `station dump`).
 */
object PrivilegedKernelBridge {

    private val MAC_REGEX = Regex("^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")

    @Volatile
    private var cachedRootCheck: Pair<Boolean, Long>? = null

    fun isRootAvailableFast(): Boolean {
        val now = System.currentTimeMillis()
        cachedRootCheck?.let { (avail, ts) ->
            if (now - ts < 30_000L) return avail
        }
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/su/bin/su", "/data/adb/magisk/su", "/data/adb/ksu/bin/su", "/data/adb/ap/bin/su"
        )
        val hasSuBinary = paths.any { runCatching { File(it).exists() }.getOrDefault(false) }
        val avail = if (hasSuBinary) {
            val out = runShellBounded(listOf("su", "-c", "id"), timeoutMs = 1500L)
            out.contains("uid=0", ignoreCase = true)
        } else {
            false
        }
        cachedRootCheck = avail to now
        return avail
    }

    /**
     * Fast ARP/Neighbor harvester that merges /proc/net/arp + unprivileged `ip neigh`
     * + optional Root `su -c ip neigh` to recover real MAC addresses whenever permitted.
     */
    fun readKernelArpNeighbors(allowRootProbe: Boolean = true): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        // 1. Direct /proc/net/arp
        runCatching {
            val f = File("/proc/net/arp")
            if (f.exists() && f.canRead()) {
                parseProcNetArpText(f.readText()).forEach { (k, v) -> out[k] = v }
            }
        }
        // 2. Unprivileged ip neigh
        val ipNeigh = runShellBounded(listOf("ip", "neigh", "show"), timeoutMs = 1200L)
        if (ipNeigh.isNotBlank()) {
            parseIpNeighText(ipNeigh).forEach { (k, v) -> out[k] = v }
        }
        // 3. Optional Root ip neigh + /proc/net/arp
        if (allowRootProbe && isRootAvailableFast()) {
            val rootNeigh = runShellBounded(listOf("su", "-c", "ip neigh show; cat /proc/net/arp 2>/dev/null"), timeoutMs = 2000L)
            if (rootNeigh.isNotBlank()) {
                parseIpNeighText(rootNeigh).forEach { (k, v) -> out[k] = v }
                parseProcNetArpText(rootNeigh).forEach { (k, v) -> out[k] = v }
            }
        }
        return out
    }

    /**
     * Reads IPv6 neighbor cache entries (`ip -6 neigh show`), returning `MAC -> List<IPv6>`
     * for non-failed entries so LAN discovery can correlate dual-stack neighbors by MAC.
     */
    fun readKernelIpv6Neighbors(allowRootProbe: Boolean = false): Map<String, List<String>> {
        val raw = runShellBounded(listOf("ip", "-6", "neigh", "show"), timeoutMs = 1200L)
        val merged = LinkedHashMap<String, LinkedHashSet<String>>()
        if (raw.isNotBlank()) {
            parseIp6NeighText(raw).forEach { (mac, ips) ->
                merged.getOrPut(mac) { LinkedHashSet() }.addAll(ips)
            }
        }
        if (allowRootProbe && isRootAvailableFast()) {
            val rootRaw = runShellBounded(listOf("su", "-c", "ip -6 neigh show"), timeoutMs = 1500L)
            if (rootRaw.isNotBlank()) {
                parseIp6NeighText(rootRaw).forEach { (mac, ips) ->
                    merged.getOrPut(mac) { LinkedHashSet() }.addAll(ips)
                }
            }
        }
        return merged.mapValues { it.value.toList() }
    }

    @Suppress("DEPRECATION")
    suspend fun probeSystemKernel(context: Context): PrivilegedKernelReport = withContext(Dispatchers.IO) {
        val rootOk = isRootAvailableFast()
        val diag = StringBuilder()

        // 1. ARP & IPv6 Neighbor tables
        val arpMap = readKernelArpNeighbors(allowRootProbe = rootOk)
        val ip6NeighRaw = if (rootOk) {
            runShellBounded(listOf("su", "-c", "ip -6 neigh show"), timeoutMs = 1500L)
        } else {
            runShellBounded(listOf("ip", "-6", "neigh", "show"), timeoutMs = 1200L)
        }
        val ipv6Neighbors = ip6NeighRaw.lines()
            .map { it.trim() }
            .filter { it.isNotBlank() && !it.contains("FAILED", true) && it.contains("lladdr", true) }
            .take(40)

        // 2. Routing tables
        val routesRaw = if (rootOk) {
            runShellBounded(listOf("su", "-c", "ip route show table all"), timeoutMs = 1800L)
        } else {
            runShellBounded(listOf("ip", "route", "show"), timeoutMs = 1200L)
        }
        val routeLines = routesRaw.lines()
            .map { it.trim() }
            .filter { it.isNotBlank() && !it.startsWith("unreachable") && !it.startsWith("broadcast") }
            .distinct()
            .take(36)

        // 3. Local listening & established sockets
        val sockets = mutableListOf<KernelSocketEntry>()
        if (rootOk) {
            val ssOut = runShellBounded(listOf("su", "-c", "ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null"), timeoutMs = 2000L)
            if (ssOut.isNotBlank()) {
                sockets += parseSsOutput(ssOut)
            }
        }
        if (sockets.isEmpty()) {
            runCatching {
                val tcp = File("/proc/net/tcp")
                if (tcp.exists() && tcp.canRead()) sockets += parseProcNetSockets(tcp.readText(), "TCP", isIpv6 = false)
            }
            runCatching {
                val tcp6 = File("/proc/net/tcp6")
                if (tcp6.exists() && tcp6.canRead()) sockets += parseProcNetSockets(tcp6.readText(), "TCP6", isIpv6 = true)
            }
            runCatching {
                val udp = File("/proc/net/udp")
                if (udp.exists() && udp.canRead()) sockets += parseProcNetSockets(udp.readText(), "UDP", isIpv6 = false)
            }
            runCatching {
                val udp6 = File("/proc/net/udp6")
                if (udp6.exists() && udp6.canRead()) sockets += parseProcNetSockets(udp6.readText(), "UDP6", isIpv6 = true)
            }
        }
        val listening = sockets.filter { it.state == "LISTEN" || (it.protocol.startsWith("UDP") && it.localPort > 0) }
            .distinctBy { "${it.protocol}:${it.localAddr}:${it.localPort}" }
            .sortedBy { it.localPort }
            .take(60)
        val establishedCount = sockets.count { it.state == "ESTABLISHED" }

        // 4. Android ConnectivityManager ALL active networks + Private DNS + HTTP Proxy audit (unwrap physical non-VPN network!)
        val androidNets = mutableListOf<String>()
        var privateDnsMode = "Không xác định"
        var sysHttpProxy = ""
        var activeWifiIface = "wlan0"
        val safeIfaceRegex = Regex("^[a-zA-Z0-9_.-]{1,16}$")
        runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val allNets = cm?.allNetworks.orEmpty()
            var targetNet = cm?.activeNetwork
            val activeCaps = targetNet?.let { cm?.getNetworkCapabilities(it) }
            val activeLp = targetNet?.let { cm?.getLinkProperties(it) }
            val isVpnActive = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true ||
                activeLp?.linkAddresses?.any { it.address.hostAddress?.startsWith("10.215.0.") == true } == true
            if (isVpnActive) {
                val physical = allNets
                    .filter { net ->
                        val nc = cm?.getNetworkCapabilities(net)
                        nc != null && !nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                            nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                            nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    }
                    .sortedWith(
                        compareByDescending<android.net.Network> { net ->
                            cm?.getNetworkCapabilities(net)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                        }.thenByDescending { net ->
                            val nc = cm?.getNetworkCapabilities(net)
                            when {
                                nc?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> 3
                                nc?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> 2
                                nc?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> 1
                                else -> 0
                            }
                        }
                    )
                    .firstOrNull()
                if (physical != null) targetNet = physical
            }

            for (net in allNets) {
                val caps = cm?.getNetworkCapabilities(net)
                val lp = cm?.getLinkProperties(net)
                val transports = buildList {
                    if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) add("WI-FI")
                    if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) add("CELLULAR")
                    if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) add("ETHERNET")
                    if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) add("VPN")
                }.joinToString("+").ifBlank { "OTHER" }
                val iface = lp?.interfaceName.orEmpty().ifBlank { "?" }
                val addrs = lp?.linkAddresses?.joinToString(",") { "${it.address.hostAddress}/${it.prefixLength}" }.orEmpty()
                val dns = lp?.dnsServers?.joinToString(",") { it.hostAddress.orEmpty() }.orEmpty()
                androidNets += "[$transports] $iface • IP: $addrs • DNS: $dns"

                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    safeIfaceRegex.matches(iface)
                ) {
                    activeWifiIface = iface
                }

                if (net == targetNet && lp != null) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        privateDnsMode = when {
                            !lp.isPrivateDnsActive -> "Tắt (DNS thường)"
                            !lp.privateDnsServerName.isNullOrBlank() -> "Strict DoT: ${lp.privateDnsServerName}"
                            else -> "Tự động (Opportunistic DoT)"
                        }
                    }
                    val proxy = lp.httpProxy
                    if (proxy != null && !proxy.host.isNullOrBlank()) {
                        sysHttpProxy = "${proxy.host}:${proxy.port}"
                    }
                }
            }
        }

        // 5. Wi-Fi PHY Driver telemetry (Root `iw` on dynamically resolved Wi-Fi interface)
        val wifiPhy = if (rootOk && safeIfaceRegex.matches(activeWifiIface)) {
            val iwOut = runShellBounded(listOf("su", "-c", "iw dev $activeWifiIface link 2>/dev/null"), timeoutMs = 1500L)
            iwOut.lines().map { it.trim() }.filter { it.isNotBlank() }.take(12).joinToString(" | ")
        } else ""

        val privLabel = when {
            rootOk -> "ROOT (uid=0 • Toàn quyền Kernel)"
            arpMap.isNotEmpty() || listening.isNotEmpty() || routeLines.isNotEmpty() -> "Shell / Procfs + Android API"
            else -> "Android App Sandbox (API chuẩn)"
        }

        diag.appendLine("Privilege: $privLabel")
        diag.appendLine("ARP IPv4: ${arpMap.size} mục | IPv6 NDP: ${ipv6Neighbors.size} mục | Routes: ${routeLines.size}")
        diag.appendLine("Local Sockets: ${listening.size} LISTEN/UDP, $establishedCount ESTABLISHED")
        diag.appendLine("Private DNS: $privateDnsMode" + if (sysHttpProxy.isNotBlank()) " | HTTP Proxy: $sysHttpProxy" else "")
        if (wifiPhy.isNotBlank()) diag.appendLine("Wi-Fi PHY (iw): $wifiPhy")
        androidNets.forEach { diag.appendLine("Net: $it") }

        PrivilegedKernelReport(
            rootAvailable = rootOk,
            privilegeLevel = privLabel,
            arpNeighbors = arpMap,
            ipv6Neighbors = ipv6Neighbors,
            routeTables = routeLines,
            listeningSockets = listening,
            establishedSocketsCount = establishedCount,
            wifiPhySummary = wifiPhy,
            activeAndroidNetworks = androidNets,
            privateDnsMode = privateDnsMode,
            systemHttpProxy = sysHttpProxy,
            rawDiagnostics = diag.toString().trim(),
            probedAtMs = System.currentTimeMillis()
        )
    }

    // ==================== PURE PARSERS (UNIT-TESTABLE ON JVM) ====================

    fun parseProcNetArpText(text: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        text.lines().forEach { line ->
            val cols = line.trim().split(Regex("\\s+"))
            if (cols.size >= 4 && cols[0].count { it == '.' } == 3) {
                val mac = cols[3].uppercase(Locale.US)
                if (mac.matches(MAC_REGEX) && mac != "00:00:00:00:00:00") {
                    out[cols[0]] = mac
                }
            }
        }
        return out
    }

    fun parseIpNeighText(text: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        text.lines().forEach { line ->
            val upper = line.uppercase(Locale.US)
            if (upper.contains("FAILED") || upper.contains("INCOMPLETE")) return@forEach
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.isNotEmpty() && parts[0].count { it == '.' } == 3) {
                val llIdx = parts.indexOf("lladdr")
                if (llIdx >= 0 && llIdx + 1 < parts.size) {
                    val mac = parts[llIdx + 1].uppercase(Locale.US)
                    if (mac.matches(MAC_REGEX) && mac != "00:00:00:00:00:00") {
                        out[parts[0]] = mac
                    }
                }
            }
        }
        return out
    }

    /** Parses `ip -6 neigh show` output into `MAC -> List<IPv6>`. */
    fun parseIp6NeighText(text: String): Map<String, List<String>> {
        val out = LinkedHashMap<String, LinkedHashSet<String>>()
        text.lines().forEach { line ->
            val upper = line.uppercase(Locale.US)
            if (upper.contains("FAILED") || upper.contains("INCOMPLETE")) return@forEach
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.isEmpty() || !parts[0].contains(':')) return@forEach
            val ip6Bytes = com.lanwan.sentinel.engine.dpi.PacketCodec.parseIpv6Bytes(parts[0]) ?: return@forEach
            if (com.lanwan.sentinel.engine.dpi.PacketCodec.isMulticastOrUnspecifiedIpv6(ip6Bytes)) return@forEach
            val formattedIp = com.lanwan.sentinel.engine.dpi.PacketCodec.formatIpv6(ip6Bytes, 0)
            if (formattedIp == "::1") return@forEach
            val llIdx = parts.indexOf("lladdr")
            if (llIdx >= 0 && llIdx + 1 < parts.size) {
                val mac = parts[llIdx + 1].uppercase(Locale.US)
                if (mac.matches(MAC_REGEX) && mac != "00:00:00:00:00:00") {
                    out.getOrPut(mac) { LinkedHashSet() }.add(formattedIp)
                }
            }
        }
        return out.mapValues { it.value.toList() }
    }

    fun parseProcNetSockets(text: String, protocol: String, isIpv6: Boolean): List<KernelSocketEntry> {
        val out = mutableListOf<KernelSocketEntry>()
        text.lines().drop(1).forEach { raw ->
            val cols = raw.trim().split(Regex("\\s+"))
            if (cols.size < 8) return@forEach
            val localParts = cols[1].split(":")
            val remParts = cols[2].split(":")
            if (localParts.size != 2 || remParts.size != 2) return@forEach
            val localPort = localParts[1].toIntOrNull(16) ?: return@forEach
            val remPort = remParts[1].toIntOrNull(16) ?: 0
            val stateCode = cols[3].toIntOrNull(16) ?: 0
            val uid = cols[7].toIntOrNull() ?: -1
            val localIp = if (isIpv6) decodeProcHexIpv6(localParts[0]) else decodeProcHexIpv4(localParts[0])
            val remIp = if (isIpv6) decodeProcHexIpv6(remParts[0]) else decodeProcHexIpv4(remParts[0])
            out += KernelSocketEntry(
                protocol = protocol,
                localAddr = localIp,
                localPort = localPort,
                remoteAddr = remIp,
                remotePort = remPort,
                state = tcpStateName(stateCode),
                uid = uid
            )
        }
        return out
    }

    fun parseSsOutput(text: String): List<KernelSocketEntry> {
        val out = mutableListOf<KernelSocketEntry>()
        val ssProcRegex = Regex("""users:\(\("([^"]+)",pid=(\d+)""")
        val netstatProcRegex = Regex("""\b(\d+)/([^\s]+)""")
        text.lines().forEach { raw ->
            val cols = raw.trim().split(Regex("\\s+"))
            if (cols.size < 5) return@forEach
            val proto = cols[0].uppercase(Locale.US)
            if (!proto.startsWith("TCP") && !proto.startsWith("UDP")) return@forEach

            // Detect netstat layout: Proto Recv-Q Send-Q Local Foreign [State] [PID/Program]
            val isNetstat = cols[1].toIntOrNull() != null && cols[2].toIntOrNull() != null
            val localEp: String
            val remEp: String
            val state: String
            val procName: String
            if (isNetstat) {
                localEp = cols[3]
                remEp = cols[4]
                val maybeState = cols.getOrNull(5).orEmpty().uppercase(Locale.US)
                state = if (maybeState in setOf("LISTEN", "ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2")) {
                    maybeState
                } else if (proto.startsWith("UDP")) "UNCONN" else ""
                val pm = netstatProcRegex.find(raw)
                procName = if (pm != null) "${pm.groupValues[2]}(pid=${pm.groupValues[1]})" else ""
            } else {
                // ss -tunap layout: Netid State Recv-Q Send-Q Local Peer [Process]
                val rawState = cols[1].uppercase(Locale.US)
                state = if (rawState == "ESTAB") "ESTABLISHED" else rawState
                localEp = cols[4]
                remEp = cols.getOrNull(5).orEmpty()
                val pm = ssProcRegex.find(raw)
                procName = if (pm != null) "${pm.groupValues[1]}(pid=${pm.groupValues[2]})" else ""
            }

            val (lAddr, lPort) = splitEndpoint(localEp)
            val (rAddr, rPort) = splitEndpoint(remEp)
            if (lPort > 0) {
                out += KernelSocketEntry(
                    protocol = proto,
                    localAddr = lAddr,
                    localPort = lPort,
                    remoteAddr = rAddr,
                    remotePort = rPort,
                    state = state,
                    processName = procName
                )
            }
        }
        return out
    }

    fun decodeProcHexIpv4(hex: String): String {
        if (hex.length != 8) return hex
        val b0 = hex.substring(6, 8).toIntOrNull(16) ?: return hex
        val b1 = hex.substring(4, 6).toIntOrNull(16) ?: return hex
        val b2 = hex.substring(2, 4).toIntOrNull(16) ?: return hex
        val b3 = hex.substring(0, 2).toIntOrNull(16) ?: return hex
        return "$b0.$b1.$b2.$b3"
    }

    fun decodeProcHexIpv6(hex: String): String {
        if (hex.length != 32) return hex
        // Linux /proc/net/tcp6 prints 4 x 32-bit words in little-endian host byte order on ARM/x86 Android
        val bytes = ByteArray(16)
        for (w in 0 until 4) {
            val off = w * 8
            val b0 = hex.substring(off + 6, off + 8).toIntOrNull(16) ?: return hex
            val b1 = hex.substring(off + 4, off + 6).toIntOrNull(16) ?: return hex
            val b2 = hex.substring(off + 2, off + 4).toIntOrNull(16) ?: return hex
            val b3 = hex.substring(off, off + 2).toIntOrNull(16) ?: return hex
            bytes[w * 4] = b0.toByte()
            bytes[w * 4 + 1] = b1.toByte()
            bytes[w * 4 + 2] = b2.toByte()
            bytes[w * 4 + 3] = b3.toByte()
        }
        return runCatching {
            val addr = java.net.InetAddress.getByAddress(bytes).hostAddress.orEmpty()
            if (addr == "0:0:0:0:0:0:0:0") "::"
            else if (addr == "0:0:0:0:0:0:0:1") "::1"
            else addr
        }.getOrDefault(hex)
    }

    private fun tcpStateName(code: Int): String = when (code) {
        0x01 -> "ESTABLISHED"
        0x02 -> "SYN_SENT"
        0x03 -> "SYN_RECV"
        0x04 -> "FIN_WAIT1"
        0x05 -> "FIN_WAIT2"
        0x06 -> "TIME_WAIT"
        0x07 -> "CLOSE"
        0x08 -> "CLOSE_WAIT"
        0x09 -> "LAST_ACK"
        0x0A -> "LISTEN"
        0x0B -> "CLOSING"
        else -> "STATE_$code"
    }

    private fun splitEndpoint(ep: String): Pair<String, Int> {
        val lastColon = ep.lastIndexOf(':')
        if (lastColon <= 0 || lastColon >= ep.length - 1) return ep to 0
        val addr = ep.substring(0, lastColon).trim('[', ']')
        val port = ep.substring(lastColon + 1).toIntOrNull() ?: 0
        return addr to port
    }

    /**
     * Drains subprocess stdout/stderr concurrently BEFORE waitFor() to prevent Linux 64 KB pipe-buffer
     * deadlocks on verbose root commands (e.g. `ip route show table all`, `ss -tunap`) and closes all FDs.
     */
    private fun runShellBounded(cmd: List<String>, timeoutMs: Long): String {
        return runCatching {
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            // Close child stdin immediately so interactive tools / su prompts never block waiting on stdin!
            runCatching { proc.outputStream.close() }
            val maxBytes = 64 * 1024
            val captured = java.io.ByteArrayOutputStream()
            val readerThread = Thread {
                runCatching {
                    val buf = ByteArray(4096)
                    proc.inputStream.use { inp ->
                        while (true) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            val remaining = maxBytes - captured.size()
                            if (remaining > 0) {
                                captured.write(buf, 0, minOf(r, remaining))
                            }
                            // Continue draining excess bytes so child never deadlocks on full pipe!
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }
            try {
                val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                }
                readerThread.join(300L)
                captured.toString("UTF-8")
            } finally {
                runCatching { proc.outputStream.close() }
                runCatching { proc.inputStream.close() }
                runCatching { proc.errorStream.close() }
                proc.destroy()
            }
        }.getOrDefault("")
    }
}
