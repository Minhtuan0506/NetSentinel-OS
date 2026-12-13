package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.*
import java.net.URI
import java.util.UUID

/**
 * AI-to-Router Autonomous Configuration & Safe Remediation Engine (v2.6.1 hardened).
 *
 * Parses structured [ROUTER_CMD:TARGET|ACTION|PAYLOAD|DESCRIPTION|ROLLBACK] directives emitted by AI
 * using a strict O(n) balanced bracket scanner, evaluates strict destructive-command guardrails
 * (blocking RouterOS `[...]` command substitution, Wi-Fi security REST bypasses, and overly broad
 * CIDR blocks), and executes approved actions cleanly across:
 *  - MikroTik RouterOS v7+ REST HTTPS
 *  - MikroTik RouterOS v6/v7 Binary API (8728/8729)
 *  - OpenWrt / Cisco / Linux SSHv2 CLI
 *  - NetSentinel Local DPI Firewall
 */
object RouterAutomationEngine {

    private val destructivePatterns = listOf(
        Regex("""reset-configuration""", RegexOption.IGNORE_CASE),
        Regex("""factory[-_\s]?reset""", RegexOption.IGNORE_CASE),
        Regex("""\bfirstboot\b""", RegexOption.IGNORE_CASE),
        Regex("""\brm\s+-[a-z]*r[a-z]*f""", RegexOption.IGNORE_CASE),
        Regex("""\bmkfs\b""", RegexOption.IGNORE_CASE),
        Regex("""\bdd\s+if=""", RegexOption.IGNORE_CASE),
        Regex("""/system\s+(?:reboot|shutdown)""", RegexOption.IGNORE_CASE),
        Regex("""\b(?:reboot|poweroff|shutdown\s+-h)\b""", RegexOption.IGNORE_CASE),
        Regex("""/user\s+remove""", RegexOption.IGNORE_CASE),
        Regex("""\biptables\s+-F\b""", RegexOption.IGNORE_CASE),
        Regex("""\berase\s+startup-config\b""", RegexOption.IGNORE_CASE)
    )

    private val SSH_HARD_FORBIDDEN_CHARS_REGEX = Regex("""[;|`><\r\n\u0000]|\|\||\$\(""")
    private val FORBIDDEN_SSH_BINARIES_REGEX = Regex(
        """(?i)(?:^|[\s/;|&`$(])(?:rm|mkfs(?:\.[a-z0-9_]+)?|dd|curl|wget|nc|netcat|sh|bash|ash|dash|python[0-9.]*|perl|chmod|chown)(?=$|[\s;|&`$(])"""
    )
    private val READ_ONLY_FORBIDDEN_REGEX = Regex("""[;|&`><\r\n\u0000]|\$\(""")
    private val READ_ONLY_MUTATING_VERB_REGEX = Regex(
        """(?i)(?:^|\s)(?:set|add|remove|delete|del|disable|enable|reset|reboot|shutdown|poweroff|commit|rm|mv|cp|chmod|chown|kill|pkill|passwd|write|erase|reload|configure|edit|iptables\s+-[ADIFRN]|nft\s+(?:add|delete|flush))(?:\s|$|=)"""
    )
    private val READ_ONLY_ALLOWLIST_PATTERNS = listOf(
        Regex("""^cat\s+/(?:etc/openwrt_release|tmp/dhcp\.leases|proc/net/[a-zA-Z0-9_.-]+|proc/uptime|proc/meminfo)$""", RegexOption.IGNORE_CASE),
        // D2: Forbid '[', ']', ':', '{', '}', '$' in RouterOS print arguments to block inline command substitution
        Regex("""^/(?:ip\s+(?:arp|route|address|dns|dhcp-server\s+lease|firewall\s+(?:filter|nat|address-list)|service|neighbor)|interface(?:\s+(?:wireless|wifi))?(?:\s+registration-table)?|system\s+resource|log)\s+print(?:\s+(?:where|detail|count-only)\b[^;|&`$<>:\[\]{}\r\n]*)?$""", RegexOption.IGNORE_CASE),
        Regex("""^/export\s+hide-sensitive$""", RegexOption.IGNORE_CASE),
        Regex("""^show\s+(?:ip\s+(?:route|arp|interface\s+brief)|interfaces|version|arp|mac\s+address-table|lldp\s+neighbors)$""", RegexOption.IGNORE_CASE),
        Regex("""^uci\s+show(?:\s+(?:network|wireless|firewall|dhcp|system))?$""", RegexOption.IGNORE_CASE),
        Regex("""^ip\s+(?:addr|route|neigh|link|rule)(?:\s+show)?$""", RegexOption.IGNORE_CASE),
        Regex("""^iwinfo(?:\s+[a-zA-Z0-9._-]+(?:\s+(?:info|assoclist|scan))?)?$""", RegexOption.IGNORE_CASE),
        Regex("""^iw\s+dev(?:\s+[a-zA-Z0-9._-]+\s+(?:link|station\s+dump))?$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:ss|netstat)\s+-[a-zA-Z0-9]+$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:uname(?:\s+-[a-zA-Z]+)?|uptime|free(?:\s+-[a-zA-Z]+)?|df(?:\s+-[a-zA-Z]+)?)$""", RegexOption.IGNORE_CASE),
        Regex("""^iptables\s+-(?:L|S)(?:\s+[a-zA-Z0-9_-]+)?(?:\s+-n(?:\s+-v)?)?$""", RegexOption.IGNORE_CASE),
        Regex("""^nft\s+list\s+(?:ruleset|tables)$""", RegexOption.IGNORE_CASE),
        Regex("""^(?:logread(?:\s+-l\s+\d+)?|dmesg(?:\s+-T)?)$""", RegexOption.IGNORE_CASE)
    )
    private val OPENWRT_UCI_ALLOWLIST_REGEX = Regex(
        """^uci\s+set\s+(firewall|wireless|network|dhcp)\.([A-Za-z0-9_.@\[\]-]+)=([A-Za-z0-9_.:/@-]+|'[^'"\\;&|`$><{}\r\n\u0000]+'|"[^'"\\;&|`$><{}\r\n\u0000]+")(?:\s*&&\s*uci\s+commit(?:\s+(firewall|wireless|network|dhcp))?(?:\s*&&\s*(?:wifi\s+reload|/etc/init\.d/firewall\s+reload))?)?$"""
    )
    private val FORBIDDEN_OPENWRT_UCI_PATTERNS = listOf(
        Regex("""(?i)\bwireless\.[^\s=]+\.(?:key\d*|psk\d*|sae_password)\s*="""),
        Regex("""(?i)\bwireless\.[^\s=]+\.encryption\s*=\s*(?:none|open|)(?=\s|$)"""),
        Regex("""(?i)\bfirewall\.[^\s=]+\.input\s*=\s*ACCEPT(?=\s|$)"""),
        Regex("""(?i)\bnetwork\.(?:lan|@interface\[-?\d+\])\.(?:ipaddr|netmask|proto|disabled)\s*="""),
        Regex("""(?i)\b(?:dropbear|uhttpd)\b""")
    )

    // D2: Strict RouterOS CLI parser — forbids arbitrary '[', ']', ':', '{', '}', '$';
    // permits ONLY a single non-nested [find ...] predicate on `remove` commands with zero '/' inside brackets.
    private val MIKROTIK_CLI_HEADER_REGEX = Regex(
        """^/(ip\s+(?:firewall\s+(?:address-list|filter|nat)|service|dns|dhcp-server\s+lease)|queue\s+simple|interface\s+(?:wireless|wifi))\s+(add|remove|set|enable|disable|print)(?:\s+(.+))?$""",
        RegexOption.IGNORE_CASE
    )
    private val MIKROTIK_FORBIDDEN_SCRIPT_CHARS = Regex("""[:{}$;|&`><\r\n\u0000]""")
    private val STRICT_MIKROTIK_FIND_KV_REGEX = Regex(
        """^\[find(?:\s+[a-z0-9-]+=[A-Za-z0-9_.-]+)+\]$"""
    )
    private val STRICT_MIKROTIK_FIND_COMMENT_REGEX = Regex(
        """^\[find\s+comment~"NetSentinel[A-Za-z0-9 _-]{0,40}"\]$"""
    )
    private val SPECIFIC_FIREWALL_TARGET_REGEX = Regex(
        """\b(?:src-address|dst-address|dst-port|address)=[A-Za-z0-9_.-]+"""
    )

    private val SAFE_REST_PATH_REGEX = Regex("^/rest/[a-zA-Z0-9/_.*-]+$")
    private val ALLOWED_MIKROTIK_REST_WRITE_PREFIXES = listOf(
        "/rest/ip/firewall/address-list",
        "/rest/ip/firewall/filter",
        "/rest/ip/firewall/nat",
        "/rest/ip/dns/set",
        "/rest/ip/service",
        "/rest/queue/simple",
        "/rest/ip/dhcp-server/lease",
        "/rest/interface/wireless",
        "/rest/interface/wifi"
    )
    private val BLOCKED_MIKROTIK_REST_WRITE_PREFIXES = listOf(
        "/rest/interface/wifi/security",
        "/rest/interface/wireless/security-profiles"
    )

    fun isSafeReadOnlyDiagnosticCommand(rawCmd: String): Boolean {
        val cmd = rawCmd.trim()
        if (cmd.isEmpty() || cmd.length > 200) return false
        if (READ_ONLY_FORBIDDEN_REGEX.containsMatchIn(cmd)) return false
        if (READ_ONLY_MUTATING_VERB_REGEX.containsMatchIn(cmd)) return false
        return READ_ONLY_ALLOWLIST_PATTERNS.any { it.matches(cmd) }
    }

    private fun isAllowlistedMikroTikCli(cmd: String): Boolean {
        val match = MIKROTIK_CLI_HEADER_REGEX.matchEntire(cmd) ?: return false
        val section = match.groupValues[1].trim().lowercase().replace(Regex("\\s+"), " ")
        val verb = match.groupValues[2].trim().lowercase()
        val args = match.groupValues[3].trim()

        if (args.isNotEmpty() && MIKROTIK_FORBIDDEN_SCRIPT_CHARS.containsMatchIn(args)) {
            return false
        }
        // Prevent Wi-Fi security profile edits via raw interface wireless/wifi CLI
        if (section.startsWith("interface ") &&
            (args.contains("security", ignoreCase = true) || args.contains("passphrase", ignoreCase = true) || args.contains("pre-shared-key", ignoreCase = true))
        ) {
            return false
        }

        if (verb != "remove") {
            // Non-remove MikroTik CLI commands MUST NOT contain any '[' or ']' command substitution
            if (args.contains('[') || args.contains(']')) return false
            return true
        }

        // For `remove` commands: require non-empty scoped argument
        if (args.isEmpty()) return false
        val hasBracket = args.contains('[') || args.contains(']')
        if (hasBracket) {
            // Zero '/' inside [...], zero nested brackets, zero /user /tool /system
            val openCount = args.count { it == '[' }
            val closeCount = args.count { it == ']' }
            if (openCount != 1 || closeCount != 1 || args.contains('/')) return false
            val validFind = STRICT_MIKROTIK_FIND_KV_REGEX.matches(args) ||
                STRICT_MIKROTIK_FIND_COMMENT_REGEX.matches(args)
            if (!validFind) return false
        } else {
            // Non-bracket remove must not use wildcard numbers=*
            if (args.contains('*')) return false
        }

        // `/ip firewall filter remove` requires explicit NetSentinel comment tag or specific target scoping
        if (section == "ip firewall filter") {
            val scopedToNetSentinel = args.contains("comment~\"NetSentinel")
            val scopedToTarget = SPECIFIC_FIREWALL_TARGET_REGEX.containsMatchIn(args)
            if (!scopedToNetSentinel && !scopedToTarget) return false
        }
        return true
    }

    private fun isAllowlistedOpenWrtUci(cmd: String): Boolean {
        if (FORBIDDEN_OPENWRT_UCI_PATTERNS.any { it.containsMatchIn(cmd) }) return false
        val match = OPENWRT_UCI_ALLOWLIST_REGEX.matchEntire(cmd) ?: return false
        val pkg = match.groupValues[1]
        val keyPath = match.groupValues[2]
        val rawValue = match.groupValues[3]
        val normalizedValue = rawValue
            .removeSurrounding("'")
            .removeSurrounding("\"")
            .trim()
        if (normalizedValue.isEmpty()) return false
        val normalizedAssign = "$pkg.$keyPath=$normalizedValue"
        return FORBIDDEN_OPENWRT_UCI_PATTERNS.none { it.containsMatchIn(normalizedAssign) }
    }

    fun isAllowlistedSshAdminCommand(rawCmd: String): Boolean {
        val cmd = rawCmd.trim()
        if (cmd.isEmpty() || cmd.length > 512) return false
        if (SSH_HARD_FORBIDDEN_CHARS_REGEX.containsMatchIn(cmd)) return false
        if (destructivePatterns.any { it.containsMatchIn(cmd) }) return false
        if (FORBIDDEN_SSH_BINARIES_REGEX.containsMatchIn(cmd)) return false
        if (isSafeReadOnlyDiagnosticCommand(cmd)) return true
        return isAllowlistedOpenWrtUci(cmd) || isAllowlistedMikroTikCli(cmd)
    }

    internal data class DropPortSpec(
        val protocol: String,
        val dstPort: String,
        val chain: String,
        val singlePort: Int?
    )

    internal fun parseDropPortSpec(rawPayload: String): DropPortSpec {
        val clean = rawPayload.trim()
        val parts = clean.split(":")
        val proto = parts.getOrNull(0)?.trim().orEmpty().lowercase().ifBlank { "tcp" }
        val portSpec = when {
            parts.size >= 2 -> parts[1].trim()
            else -> clean
        }.ifBlank { clean }
        val chain = parts.getOrNull(2)?.trim().orEmpty().lowercase().ifBlank { "input" }
        val singlePort = portSpec.toIntOrNull()?.takeIf { it in 1..65535 }
        return DropPortSpec(
            protocol = if (proto in setOf("tcp", "udp")) proto else "tcp",
            dstPort = portSpec,
            chain = if (chain in setOf("input", "forward", "output")) chain else "input",
            singlePort = singlePort
        )
    }

    internal fun parseSingleDropPortSpec(rawPayload: String): Triple<String, Int, String>? {
        val parts = rawPayload.trim().split(":")
        if (parts.size !in 2..3) return null
        val proto = parts[0].trim().lowercase()
        if (proto !in setOf("tcp", "udp")) return null
        val port = parts[1].trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val chain = parts.getOrNull(2)?.trim()?.lowercase().orEmpty().ifBlank { "input" }
        if (chain !in setOf("input", "forward", "output")) return null
        return Triple(proto, port, chain)
    }

    fun isAllowlistedMikroTikRestWrite(restPath: String): Boolean {
        val trimmed = restPath.trim()
        if (trimmed.isEmpty() || trimmed.contains("..") || trimmed.contains('%')) return false
        val rawPath = if (trimmed.startsWith("/")) trimmed else "/$trimmed"
        val cleanPath = rawPath.replace(Regex("/+"), "/")
        if (cleanPath.endsWith("/")) return false
        if (!SAFE_REST_PATH_REGEX.matches(cleanPath)) return false
        val lowerPath = cleanPath.lowercase()
        if (BLOCKED_MIKROTIK_REST_WRITE_PREFIXES.any { blocked ->
                lowerPath == blocked || lowerPath.startsWith("$blocked/")
            }
        ) {
            return false
        }
        return ALLOWED_MIKROTIK_REST_WRITE_PREFIXES.any { prefix ->
            lowerPath == prefix || lowerPath.startsWith("$prefix/")
        }
    }

    /**
     * Parses AI directives of the form:
     *   [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|telnet|Tắt Telnet cổng 23|/ip service set telnet disabled=no]
     *   [ROUTER_CMD:MIKROTIK_BLOCK_IP|ADD|192.168.1.99|Chặn IP nghi vấn|/ip firewall address-list remove [find address=192.168.1.99]]
     *   [ROUTER_CMD:MIKROTIK_DNS_HARDEN|SET|1.1.1.1,8.8.8.8|Chuẩn hóa DNS an toàn|/ip dns set servers=...]
     *   [ROUTER_CMD:MIKROTIK_FIREWALL_DROP_PORT|ADD|tcp:23:input|Chặn cổng 23 từ ngoài|/ip firewall filter remove [find comment~"NetSentinel"]]
     *   [ROUTER_CMD:MIKROTIK_REST|PATCH|/rest/ip/service/telnet::{"disabled":"true"}|Tắt Telnet qua REST|/ip service set telnet disabled=no]
     *   [ROUTER_CMD:SSH_CLI|EXEC|uci set firewall.@defaults[0].input='REJECT' && uci commit|Siết WAN Input OpenWrt|uci set firewall.@defaults[0].input='ACCEPT']
     *
     * Uses strict O(n) single-pass balanced scanner (immune to ReDoS).
     */
    fun extractRouterActions(aiText: String): List<AiRouterAction> {
        val tags = AiUserReportParser.scanControlTags(aiText, allowedTags = setOf("ROUTER_CMD"))
        if (tags.isEmpty()) return emptyList()

        val out = mutableListOf<AiRouterAction>()
        for (tag in tags) {
            val parts = AiUserReportParser.splitTopLevelPipe(tag.payload)
            if (parts.size < 4) continue
            val targetStr = parts[0].trim().uppercase()
            val target = when (targetStr) {
                "MIKROTIK_BLOCK_IP" -> RouterCommandTarget.MIKROTIK_BLOCK_IP
                "MIKROTIK_DISABLE_SERVICE" -> RouterCommandTarget.MIKROTIK_DISABLE_SERVICE
                "MIKROTIK_DNS_HARDEN" -> RouterCommandTarget.MIKROTIK_DNS_HARDEN
                "MIKROTIK_FIREWALL_DROP_PORT" -> RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT
                "MIKROTIK_ISOLATE_WAN" -> RouterCommandTarget.MIKROTIK_ISOLATE_WAN
                "MIKROTIK_QOS_LIMIT" -> RouterCommandTarget.MIKROTIK_QOS_LIMIT
                "MIKROTIK_NAT_PORT_FORWARD" -> RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD
                "MIKROTIK_WIFI_CONFIG" -> RouterCommandTarget.MIKROTIK_WIFI_CONFIG
                "MIKROTIK_DHCP_STATIC" -> RouterCommandTarget.MIKROTIK_DHCP_STATIC
                "MIKROTIK_REST" -> RouterCommandTarget.MIKROTIK_REST
                "SSH_CLI", "OPENWRT_SSH", "MIKROTIK_CLI" -> RouterCommandTarget.SSH_CLI
                "LOCAL_DPI_RULE" -> RouterCommandTarget.LOCAL_DPI_RULE
                else -> continue
            }
            val action = parts[1].trim()
            val payload = parts[2].trim()
            val desc = parts[3].trim()
            val rollback = if (parts.size >= 5) {
                parts.subList(4, parts.size).joinToString("|").trim()
            } else ""
            if (action.isBlank() || payload.isBlank() || desc.isBlank()) continue

            val actionId = "act-${UUID.randomUUID().toString().take(8)}"
            val (risk, reason) = classifySafety(target, action, payload)
            out += AiRouterAction(
                id = actionId,
                target = target,
                action = action,
                payload = payload,
                description = desc,
                rollbackHint = rollback.ifBlank { defaultRollbackHint(target, payload, actionId) },
                riskLevel = risk,
                safetyReason = reason
            )
        }
        return out.distinctBy { "${it.target}:${it.action}:${it.payload.lowercase()}" }.take(8)
    }

    private fun evaluateIpTargetScope(rawTarget: String): Pair<CommandRiskLevel, String>? {
        val spec = rawTarget.trim()
        if (spec.isEmpty()) {
            return CommandRiskLevel.BLOCKED to "Chặn tự động: địa chỉ IP/CIDR mục tiêu bị rỗng!"
        }
        if (spec == "0.0.0.0" || spec == "0.0.0.0/0" || spec == "::/0" || spec == "::") {
            return CommandRiskLevel.BLOCKED to "Chặn tự động: không cho phép chặn/cô lập toàn bộ không gian địa chỉ '$spec'!"
        }
        if (spec.contains('/')) {
            val parts = spec.split('/')
            if (parts.size != 2) {
                return CommandRiskLevel.BLOCKED to "Chặn tự động: cú pháp CIDR '$spec' không hợp lệ!"
            }
            val ipBytes = PacketCodec.parseIpv4Bytes(parts[0])
                ?: return CommandRiskLevel.BLOCKED to "Chặn tự động: địa chỉ IPv4 trong CIDR '$spec' không hợp lệ!"
            val prefix = parts[1].toIntOrNull()
                ?: return CommandRiskLevel.BLOCKED to "Chặn tự động: prefix CIDR '$spec' không hợp lệ!"
            if (prefix !in 1..32) {
                return CommandRiskLevel.BLOCKED to "Chặn tự động: prefix /$prefix nằm ngoài phạm vi 1..32!"
            }
            if ((ipBytes[0].toInt() and 0xFF) == 0) {
                return CommandRiskLevel.BLOCKED to "Chặn tự động: không cho phép chặn dải 0.0.0.0/$prefix!"
            }
            if (prefix < 16) {
                return CommandRiskLevel.HIGH_IMPACT to "Dải mạng /$prefix quá rộng (< /16) — có thể ngắt kết nối toàn bộ LAN/WAN, yêu cầu xác nhận thủ công."
            }
        }
        return null
    }

    fun classifySafety(
        target: RouterCommandTarget,
        action: String,
        payload: String
    ): Pair<CommandRiskLevel, String> {
        val combined = "$action $payload"
        for (pat in destructivePatterns) {
            if (pat.containsMatchIn(combined)) {
                return CommandRiskLevel.BLOCKED to "Chặn tự động: lệnh có nguy cơ reset/ngắt nguồn/xóa cấu hình thiết bị!"
            }
        }
        return when (target) {
            RouterCommandTarget.LOCAL_DPI_RULE ->
                CommandRiskLevel.SAFE to "Chỉ áp dụng trên tường lửa DPI cục bộ, bật/tắt lại bất cứ lúc nào."
            RouterCommandTarget.MIKROTIK_BLOCK_IP -> {
                evaluateIpTargetScope(payload)
                    ?: (CommandRiskLevel.SAFE to "Thêm IP vào danh sách NetSentinel_Block (có thể gỡ trong 1 giây).")
            }
            RouterCommandTarget.MIKROTIK_DISABLE_SERVICE -> {
                val svc = payload.lowercase().trim()
                if (svc in setOf("telnet", "ftp", "www")) {
                    CommandRiskLevel.SAFE to "Tắt dịch vụ không mã hóa ($svc), không ảnh hưởng SSH/WinBox."
                } else {
                    CommandRiskLevel.HIGH_IMPACT to "Tắt dịch vụ '$svc' có thể ảnh hưởng kênh quản trị hiện tại — kiểm tra kỹ trước khi chạy."
                }
            }
            RouterCommandTarget.MIKROTIK_DNS_HARDEN ->
                CommandRiskLevel.MODERATE to "Đổi Upstream DNS trên Router (tác động phân giải tên miền LAN)."
            RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT ->
                CommandRiskLevel.MODERATE to "Thêm rule tường lửa DROP cổng đích có gắn nhãn NetSentinel-AI."
            RouterCommandTarget.MIKROTIK_ISOLATE_WAN -> {
                evaluateIpTargetScope(payload)
                    ?: (CommandRiskLevel.SAFE to "Cô lập chiều ra Internet cho Camera/IoT, vẫn xem nội bộ bình thường.")
            }
            RouterCommandTarget.MIKROTIK_QOS_LIMIT ->
                CommandRiskLevel.SAFE to "Thêm Simple Queue giới hạn băng thông có gắn nhãn NetSentinel_QoS."
            RouterCommandTarget.MIKROTIK_DHCP_STATIC ->
                CommandRiskLevel.SAFE to "Cố định IP DHCP cho thiết bị quan trọng."
            RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD ->
                CommandRiskLevel.MODERATE to "Mở NAT Port Forward từ WAN vào LAN — kiểm tra kỹ bảo mật đích."
            RouterCommandTarget.MIKROTIK_WIFI_CONFIG ->
                CommandRiskLevel.MODERATE to "Thay đổi cấu hình kênh/SSID Wi-Fi trên Router (có thể ngắt Wi-Fi 2–5 giây)."
            RouterCommandTarget.MIKROTIK_REST -> {
                val pathPart = payload.substringBefore("::").trim()
                if (!isAllowlistedMikroTikRestWrite(pathPart)) {
                    CommandRiskLevel.BLOCKED to "Chặn tự động: đường dẫn REST API '$pathPart' không nằm trong danh sách quản trị phòng thủ được phép!"
                } else {
                    CommandRiskLevel.HIGH_IMPACT to "Gọi trực tiếp RouterOS REST API ($action) — kiểm tra kỹ payload & rollback."
                }
            }
            RouterCommandTarget.SSH_CLI -> {
                if (!isAllowlistedSshAdminCommand(payload)) {
                    CommandRiskLevel.BLOCKED to "Chặn tự động: lệnh SSH không nằm trong danh sách quản trị phòng thủ được phép!"
                } else {
                    CommandRiskLevel.HIGH_IMPACT to "Thực thi lệnh CLI qua SSH — hệ thống sẽ sao lưu cấu hình trước khi chạy."
                }
            }
        }
    }

    internal fun buildRuleTag(actionId: String): String {
        val safeSuffix = actionId.take(8).replace(Regex("[^A-Za-z0-9_-]"), "").ifBlank { "auto" }
        return "NetSentinel-AI-$safeSuffix"
    }

    private fun defaultRollbackHint(target: RouterCommandTarget, payload: String, actionId: String = ""): String {
        val tag = buildRuleTag(actionId)
        return when (target) {
            RouterCommandTarget.MIKROTIK_BLOCK_IP -> "/ip firewall address-list remove [find list=NetSentinel_Block address=${payload.trim()}]"
            RouterCommandTarget.MIKROTIK_DISABLE_SERVICE -> "/ip service set ${payload.trim()} disabled=no"
            RouterCommandTarget.MIKROTIK_DNS_HARDEN -> "/ip dns set servers=<DNS_cu_cua_ISP>"
            RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> "/ip firewall filter remove [find comment~\"$tag\"]"
            RouterCommandTarget.MIKROTIK_ISOLATE_WAN -> "/ip firewall filter remove [find comment~\"$tag\"]"
            RouterCommandTarget.MIKROTIK_QOS_LIMIT -> "/queue simple remove [find comment~\"$tag\"]"
            RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD -> "/ip firewall nat remove [find comment~\"$tag\"]"
            RouterCommandTarget.MIKROTIK_DHCP_STATIC -> "/ip dhcp-server lease remove [find comment~\"$tag\"]"
            RouterCommandTarget.MIKROTIK_WIFI_CONFIG -> "Đổi lại kênh/SSID cũ trên giao diện Wi-Fi Router"
            RouterCommandTarget.LOCAL_DPI_RULE -> "Tắt hoặc xóa luật trong tab Giám sát -> Firewall & DLP"
            else -> "Khôi phục từ bản Backup gần nhất trong tab Thiết bị -> Backup/Diff"
        }
    }

    internal fun extractHostFromUrlOrHost(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val candidate = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        val parsedHost = runCatching { URI(candidate).host }.getOrNull()
        if (!parsedHost.isNullOrBlank()) {
            return parsedHost.trim().trim('[', ']')
        }
        // Bare IPv6 literal without brackets (e.g. "fe80::1" or "2001:db8::1")
        if (trimmed.count { it == ':' } >= 2 && !trimmed.contains('/')) {
            return trimmed.trim('[', ']')
        }
        return trimmed.substringBefore("/").substringBefore(":")
    }

    internal fun sanitizeCliToken(raw: String, fieldName: String): String {
        val clean = raw.trim()
        require(
            clean.isNotEmpty() &&
                !clean.any { it.isWhitespace() || it in ";|\r\n`$&><\"'\\[](){}" }
        ) {
            "Tham số '$fieldName' chứa ký tự điều khiển hoặc khoảng trắng không hợp lệ"
        }
        return clean
    }

    internal fun sanitizeQuotedCliValue(raw: String, fieldName: String): String {
        val clean = raw.trim()
        require(
            clean.isNotEmpty() &&
                !clean.any { it in "\"\\\r\n`$[];|&><{}" }
        ) {
            "Giá trị '$fieldName' chứa ký tự điều khiển không hợp lệ"
        }
        return clean
    }

    /**
     * Executes a single human-approved AI Router Action against the selected RouterProfile (or local DPI Firewall).
     */
    suspend fun executeAction(
        cmd: AiRouterAction,
        router: RouterProfile?,
        onApplyLocalDpiRuleChecked: ((RuleType, String, String) -> Boolean)? = null,
        onApplyLocalDpiRule: (RuleType, String, String) -> Unit = { _, _, _ -> }
    ): Result<String> {
        if (cmd.riskLevel == CommandRiskLevel.BLOCKED || classifySafety(cmd.target, cmd.action, cmd.payload).first == CommandRiskLevel.BLOCKED) {
            return Result.failure(SecurityException(cmd.safetyReason.ifBlank { "Lệnh bị chặn bởi lớp bảo vệ an toàn!" }))
        }

        if (cmd.target == RouterCommandTarget.LOCAL_DPI_RULE) {
            val type = when (cmd.action.uppercase()) {
                "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                "BLOCK_PORT" -> RuleType.BLOCK_PORT
                else -> RuleType.BLOCK_IP
            }
            val descText = "[AI Autopilot] ${cmd.description}"
            if (onApplyLocalDpiRuleChecked != null) {
                val applied = onApplyLocalDpiRuleChecked(type, cmd.payload, descText)
                if (!applied) {
                    return Result.failure(
                        IllegalArgumentException("Không thể áp dụng luật DPI cục bộ (giá trị không hợp lệ hoặc trùng lặp): ${cmd.payload}")
                    )
                }
            } else {
                onApplyLocalDpiRule(type, cmd.payload, descText)
            }
            return Result.success("Đã áp dụng luật DPI cục bộ: ${type.labelVi} = ${cmd.payload}")
        }

        if (router == null) {
            return Result.failure(
                IllegalStateException("Chưa có Router nào được lưu trong Kho Mã hóa. Hãy vào tab Thiết bị -> Router & Site -> '+ Thêm Router' trước!")
            )
        }

        val hostOnly = extractHostFromUrlOrHost(router.urlOrHost)
        val profileId = router.networkProfileId.ifBlank { "default" }
        val ruleTag = buildRuleTag(cmd.id)

        return when (cmd.target) {
            RouterCommandTarget.MIKROTIK_BLOCK_IP -> {
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.blockIpAddressList(
                            baseUrl = router.urlOrHost,
                            username = router.username,
                            password = router.password,
                            targetIp = cmd.payload,
                            comment = "$ruleTag: ${cmd.description.take(40)}",
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.blockIpOnRouter(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            useTls = router.port == 8729,
                            targetIp = cmd.payload,
                            comment = "$ruleTag: ${cmd.description.take(40)}",
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching { sanitizeCliToken(cmd.payload, "targetIp") }.fold(
                            onSuccess = { safeTarget ->
                                SshClientManager.executeCommand(
                                    host = hostOnly,
                                    port = router.port,
                                    username = router.username,
                                    password = router.password,
                                    command = "/ip firewall address-list add list=NetSentinel_Block address=$safeTarget comment=\"$ruleTag\"",
                                    networkProfileId = profileId
                                ).map { "Đã chạy lệnh chặn $safeTarget qua SSH trên ${router.name}:\n$it" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' dùng ${router.connectorType.labelVi}, không hỗ trợ lệnh MikroTik!"))
                }
            }

            RouterCommandTarget.MIKROTIK_DISABLE_SERVICE -> {
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.disableIpService(
                            baseUrl = router.urlOrHost,
                            username = router.username,
                            password = router.password,
                            serviceName = cmd.payload,
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.disableIpService(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            useTls = router.port == 8729,
                            serviceName = cmd.payload,
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching { sanitizeCliToken(cmd.payload.lowercase(), "serviceName") }.fold(
                            onSuccess = { safeSvc ->
                                SshClientManager.executeCommand(
                                    host = hostOnly,
                                    port = router.port,
                                    username = router.username,
                                    password = router.password,
                                    command = "/ip service set $safeSvc disabled=yes",
                                    networkProfileId = profileId
                                ).map { "Đã tắt dịch vụ '$safeSvc' qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ tắt dịch vụ MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_DNS_HARDEN -> {
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.configureSecureDns(
                            baseUrl = router.urlOrHost,
                            username = router.username,
                            password = router.password,
                            serversCsv = cmd.payload,
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.configureSecureDns(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            useTls = router.port == 8729,
                            serversCsv = cmd.payload,
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching { sanitizeCliToken(cmd.payload, "dnsServers") }.fold(
                            onSuccess = { safeDns ->
                                // Important #6: NEVER enable allow-remote-requests=yes unconditionally (Open DNS Resolver risk)
                                SshClientManager.executeCommand(
                                    host = hostOnly,
                                    port = router.port,
                                    username = router.username,
                                    password = router.password,
                                    command = "/ip dns set servers=$safeDns",
                                    networkProfileId = profileId
                                ).map { "Đã cập nhật DNS ($safeDns) qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ lệnh DNS MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> {
                val parsed = parseDropPortSpec(cmd.payload)
                val proto = parsed.protocol
                val portSpec = parsed.dstPort
                val chain = parsed.chain
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.addFirewallDropPort(
                            baseUrl = router.urlOrHost,
                            username = router.username,
                            password = router.password,
                            chain = chain,
                            protocol = proto,
                            dstPort = portSpec,
                            comment = "$ruleTag: ${cmd.description.take(36)}",
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.addFirewallDropPort(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            useTls = router.port == 8729,
                            chain = chain,
                            protocol = proto,
                            dstPort = portSpec,
                            comment = "$ruleTag: ${cmd.description.take(36)}",
                            allowSelfSignedLan = router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching {
                            Triple(
                                sanitizeCliToken(chain, "chain"),
                                sanitizeCliToken(proto, "protocol"),
                                sanitizeCliToken(portSpec, "dstPort")
                            )
                        }.fold(
                            onSuccess = { (safeChain, safeProto, safePort) ->
                                SshClientManager.executeCommand(
                                    host = hostOnly,
                                    port = router.port,
                                    username = router.username,
                                    password = router.password,
                                    command = "/ip firewall filter add chain=$safeChain protocol=$safeProto dst-port=$safePort action=drop comment=\"$ruleTag\"",
                                    networkProfileId = profileId
                                ).map { "Đã thêm rule DROP $safeProto/$safePort ($safeChain) qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ firewall MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_ISOLATE_WAN -> {
                val srcAddr = cmd.payload.trim()
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.isolateHostFromWan(
                            router.urlOrHost, router.username, router.password, srcAddr,
                            "$ruleTag: ${cmd.description.take(36)}", router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.isolateHostFromWan(
                            hostOnly, router.port, router.username, router.password, router.port == 8729,
                            srcAddr, "$ruleTag: ${cmd.description.take(36)}", router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching { sanitizeCliToken(srcAddr, "srcAddr") }.fold(
                            onSuccess = { safeSrc ->
                                SshClientManager.executeCommand(
                                    hostOnly, router.port, router.username, router.password,
                                    "/ip firewall filter add chain=forward src-address=$safeSrc dst-address-type=!local action=drop comment=\"$ruleTag Isolate\"",
                                    networkProfileId = profileId
                                ).map { "Đã cô lập Internet cho $safeSrc qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ cô lập WAN kiểu MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_QOS_LIMIT -> {
                val targetIp = cmd.payload.substringBefore("::").trim()
                val limit = cmd.payload.substringAfter("::", "10M/10M").trim().ifBlank { "10M/10M" }
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.setSimpleQueueLimit(
                            router.urlOrHost, router.username, router.password, targetIp, limit,
                            "$ruleTag QoS", router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.setSimpleQueueLimit(
                            hostOnly, router.port, router.username, router.password, router.port == 8729,
                            targetIp, limit, "$ruleTag QoS", router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching {
                            sanitizeCliToken(targetIp, "targetIp") to sanitizeCliToken(limit, "maxLimit")
                        }.fold(
                            onSuccess = { (safeIp, safeLimit) ->
                                val qSuffix = safeIp.replace(".", "_").replace("/", "_")
                                SshClientManager.executeCommand(
                                    hostOnly, router.port, router.username, router.password,
                                    "/queue simple add name=NetSentinel_QoS_$qSuffix target=$safeIp max-limit=$safeLimit comment=\"$ruleTag QoS\"",
                                    networkProfileId = profileId
                                ).map { "Đã giới hạn băng thông $safeIp = $safeLimit qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ QoS MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_NAT_PORT_FORWARD -> {
                val p = cmd.payload.split(":")
                val proto = p.getOrNull(0)?.trim().orEmpty().ifBlank { "tcp" }
                val wanPort = p.getOrNull(1)?.trim().orEmpty()
                val lanIp = p.getOrNull(2)?.trim().orEmpty()
                val lanPort = p.getOrNull(3)?.trim().orEmpty().ifBlank { wanPort }
                if (wanPort.isBlank() || lanIp.isBlank()) {
                    return Result.failure(IllegalArgumentException("Sai cú pháp NAT Port Forward (cần tcp:wanPort:lanIp:lanPort)"))
                }
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.addNatPortForward(
                            router.urlOrHost, router.username, router.password, proto, wanPort, lanIp, lanPort,
                            "$ruleTag NAT", router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.addNatPortForward(
                            hostOnly, router.port, router.username, router.password, router.port == 8729,
                            proto, wanPort, lanIp, lanPort, "$ruleTag NAT", router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching {
                            listOf(
                                sanitizeCliToken(proto, "protocol"),
                                sanitizeCliToken(wanPort, "wanPort"),
                                sanitizeCliToken(lanIp, "lanIp"),
                                sanitizeCliToken(lanPort, "lanPort")
                            )
                        }.fold(
                            onSuccess = { (safeProto, safeWanPort, safeLanIp, safeLanPort) ->
                                SshClientManager.executeCommand(
                                    hostOnly, router.port, router.username, router.password,
                                    "/ip firewall nat add chain=dstnat protocol=$safeProto dst-port=$safeWanPort action=dst-nat to-addresses=$safeLanIp to-ports=$safeLanPort comment=\"$ruleTag NAT\"",
                                    networkProfileId = profileId
                                ).map { "Đã mở NAT $safeProto:$safeWanPort -> $safeLanIp:$safeLanPort qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ NAT MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_WIFI_CONFIG -> {
                val parts = cmd.payload.split("::")
                val iface = parts.getOrNull(0)?.trim().orEmpty().ifBlank { "wlan1" }
                val ssid = parts.getOrNull(1)?.trim().orEmpty()
                val freq = parts.getOrNull(2)?.trim().orEmpty()
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.configureWifiBasic(
                            router.urlOrHost, router.username, router.password, iface, ssid, freq, router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching {
                            val safeIface = sanitizeCliToken(iface, "interface")
                            val args = buildList {
                                if (ssid.isNotBlank()) add("ssid=\"${sanitizeQuotedCliValue(ssid, "ssid")}\"")
                                if (freq.isNotBlank() && !freq.equals("auto", true)) add("frequency=${sanitizeCliToken(freq, "frequency")}")
                            }.joinToString(" ")
                            require(args.isNotBlank()) { "Thiếu SSID hoặc tần số Wi-Fi để cập nhật" }
                            safeIface to args
                        }.fold(
                            onSuccess = { (safeIface, args) ->
                                SshClientManager.executeCommand(
                                    hostOnly, router.port, router.username, router.password,
                                    "/interface wireless set [find name=$safeIface] $args",
                                    networkProfileId = profileId
                                ).map { "Đã cập nhật Wi-Fi $safeIface ($args) qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Hãy dùng MikroTik REST HTTPS, SSH hoặc Trình duyệt AI để cấu hình Wi-Fi trên '${router.name}'"))
                }
            }

            RouterCommandTarget.MIKROTIK_DHCP_STATIC -> {
                val parts = cmd.payload.split("::")
                val ip = parts.getOrNull(0)?.trim().orEmpty()
                val mac = parts.getOrNull(1)?.trim().orEmpty()
                val note = parts.getOrNull(2)?.trim().orEmpty().ifBlank { "$ruleTag Static" }
                if (ip.isBlank() || mac.isBlank()) {
                    return Result.failure(IllegalArgumentException("Sai cú pháp cố định DHCP (cần ip::mac::ghi_chu)"))
                }
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.addStaticDhcpLease(
                            router.urlOrHost, router.username, router.password, ip, mac, note, router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.addStaticDhcpLease(
                            hostOnly, router.port, router.username, router.password, router.port == 8729,
                            ip, mac, note, router.allowSelfSignedLan,
                            pinnedCertSha256 = router.pinnedCertSha256,
                            networkProfileId = profileId
                        )
                    RouterConnectorType.SSH_CLI ->
                        runCatching {
                            Triple(
                                sanitizeCliToken(ip, "ip"),
                                sanitizeCliToken(mac, "mac"),
                                sanitizeQuotedCliValue(note, "comment")
                            )
                        }.fold(
                            onSuccess = { (safeIp, safeMac, safeNote) ->
                                SshClientManager.executeCommand(
                                    hostOnly, router.port, router.username, router.password,
                                    "/ip dhcp-server lease add address=$safeIp mac-address=$safeMac comment=\"$safeNote\"",
                                    networkProfileId = profileId
                                ).map { "Đã cố định IP $safeIp -> $safeMac qua SSH trên ${router.name}" }
                            },
                            onFailure = { Result.failure(it) }
                        )
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ cố định DHCP kiểu MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_REST -> {
                if (router.connectorType != RouterConnectorType.MIKROTIK_REST_HTTPS) {
                    return Result.failure(IllegalStateException("Hãy chọn Router kiểu 'MikroTik REST HTTPS' để chạy lệnh REST API"))
                }
                val pathPart = cmd.payload.substringBefore("::").trim()
                if (!isAllowlistedMikroTikRestWrite(pathPart)) {
                    return Result.failure(SecurityException("Chặn bảo vệ: đường dẫn RouterOS REST '$pathPart' không nằm trong danh sách quản trị được phép!"))
                }
                val jsonPart = cmd.payload.substringAfter("::", "").trim().ifBlank { null }
                MikroTikRestClient.executeRestWrite(
                    baseUrl = router.urlOrHost,
                    username = router.username,
                    password = router.password,
                    method = cmd.action,
                    restPath = pathPart,
                    jsonBody = jsonPart,
                    allowSelfSignedLan = router.allowSelfSignedLan,
                    pinnedCertSha256 = router.pinnedCertSha256,
                    networkProfileId = profileId
                )
            }

            RouterCommandTarget.SSH_CLI -> {
                if (!isAllowlistedSshAdminCommand(cmd.payload)) {
                    return Result.failure(SecurityException("Chặn bảo vệ: lệnh SSH không nằm trong danh sách quản trị phòng thủ được phép!"))
                }
                val sshPort = if (router.connectorType == RouterConnectorType.SSH_CLI || router.connectorType == RouterConnectorType.OPENWRT_SSH) {
                    router.port
                } else 22
                SshClientManager.executeCommand(
                    host = hostOnly,
                    port = sshPort,
                    username = router.username,
                    password = router.password,
                    command = cmd.payload,
                    networkProfileId = profileId
                ).map { out -> "SSH (${router.name} @ $hostOnly:$sshPort) OK:\n${out.take(400)}" }
            }

            RouterCommandTarget.LOCAL_DPI_RULE -> Result.success("OK")
        }
    }
}
