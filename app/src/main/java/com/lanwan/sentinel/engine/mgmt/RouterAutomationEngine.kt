package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.model.*
import java.util.UUID

/**
 * AI-to-Router Autonomous Configuration & Safe Remediation Engine (v1.6).
 *
 * Parses structured [ROUTER_CMD:TARGET|ACTION|PAYLOAD|DESCRIPTION|ROLLBACK] directives emitted by AI,
 * evaluates strict destructive-command guardrails, and executes approved actions cleanly across:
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

    /**
     * Parses AI directives of the form:
     *   [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|telnet|Tắt Telnet cổng 23|/ip service set telnet disabled=no]
     *   [ROUTER_CMD:MIKROTIK_BLOCK_IP|ADD|192.168.1.99|Chặn IP nghi vấn|/ip firewall address-list remove [find address=192.168.1.99]]
     *   [ROUTER_CMD:MIKROTIK_DNS_HARDEN|SET|1.1.1.1,8.8.8.8|Chuẩn hóa DNS an toàn|/ip dns set servers=...]
     *   [ROUTER_CMD:MIKROTIK_FIREWALL_DROP_PORT|ADD|tcp:23:input|Chặn cổng 23 từ ngoài|/ip firewall filter remove [find comment~"NetSentinel"]]
     *   [ROUTER_CMD:MIKROTIK_REST|PATCH|/rest/ip/service/telnet::{"disabled":"true"}|Tắt Telnet qua REST|/ip service set telnet disabled=no]
     *   [ROUTER_CMD:SSH_CLI|EXEC|uci set firewall.@defaults[0].input='REJECT' && uci commit|Siết WAN Input OpenWrt|uci set firewall.@defaults[0].input='ACCEPT']
     */
    fun extractRouterActions(aiText: String): List<AiRouterAction> {
        val regex = Regex(
            """\[ROUTER_CMD:([A-Z_]+)\|([^|\]]+)\|([^|\]]+)\|([^|\]]+)(?:\|([^\]]*))?\]""",
            RegexOption.IGNORE_CASE
        )
        val out = mutableListOf<AiRouterAction>()
        for (m in regex.findAll(aiText)) {
            val targetStr = m.groupValues[1].trim().uppercase()
            val target = when (targetStr) {
                "MIKROTIK_BLOCK_IP" -> RouterCommandTarget.MIKROTIK_BLOCK_IP
                "MIKROTIK_DISABLE_SERVICE" -> RouterCommandTarget.MIKROTIK_DISABLE_SERVICE
                "MIKROTIK_DNS_HARDEN" -> RouterCommandTarget.MIKROTIK_DNS_HARDEN
                "MIKROTIK_FIREWALL_DROP_PORT" -> RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT
                "MIKROTIK_REST" -> RouterCommandTarget.MIKROTIK_REST
                "SSH_CLI", "OPENWRT_SSH", "MIKROTIK_CLI" -> RouterCommandTarget.SSH_CLI
                "LOCAL_DPI_RULE" -> RouterCommandTarget.LOCAL_DPI_RULE
                else -> continue
            }
            val action = m.groupValues[2].trim()
            val payload = m.groupValues[3].trim()
            val desc = m.groupValues[4].trim()
            val rollback = m.groupValues.getOrNull(5)?.trim().orEmpty()
            if (payload.isBlank() || desc.isBlank()) continue

            val (risk, reason) = classifySafety(target, action, payload)
            out += AiRouterAction(
                id = "act-${UUID.randomUUID().toString().take(8)}",
                target = target,
                action = action,
                payload = payload,
                description = desc,
                rollbackHint = rollback.ifBlank { defaultRollbackHint(target, payload) },
                riskLevel = risk,
                safetyReason = reason
            )
        }
        return out.distinctBy { "${it.target}:${it.action}:${it.payload.lowercase()}" }.take(8)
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
            RouterCommandTarget.MIKROTIK_BLOCK_IP ->
                CommandRiskLevel.SAFE to "Thêm IP vào danh sách NetSentinel_Block (có thể gỡ trong 1 giây)."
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
            RouterCommandTarget.MIKROTIK_REST ->
                CommandRiskLevel.HIGH_IMPACT to "Gọi trực tiếp RouterOS REST API ($action) — kiểm tra kỹ payload & rollback."
            RouterCommandTarget.SSH_CLI ->
                CommandRiskLevel.HIGH_IMPACT to "Thực thi lệnh CLI qua SSH — hệ thống sẽ thử sao lưu cấu hình trước khi chạy."
        }
    }

    private fun defaultRollbackHint(target: RouterCommandTarget, payload: String): String = when (target) {
        RouterCommandTarget.MIKROTIK_BLOCK_IP -> "/ip firewall address-list remove [find list=NetSentinel_Block address=$payload]"
        RouterCommandTarget.MIKROTIK_DISABLE_SERVICE -> "/ip service set ${payload.trim()} disabled=no"
        RouterCommandTarget.MIKROTIK_DNS_HARDEN -> "/ip dns set servers=<DNS_cu_cua_ISP>"
        RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> "/ip firewall filter remove [find comment~\"NetSentinel-AI\"]"
        RouterCommandTarget.LOCAL_DPI_RULE -> "Tắt hoặc xóa luật trong tab Gói tin -> Firewall & DLP"
        else -> "Khôi phục từ bản Backup gần nhất trong tab Thiết bị -> Backup/Diff"
    }

    /**
     * Executes a single human-approved AI Router Action against the selected RouterProfile (or local DPI Firewall).
     */
    suspend fun executeAction(
        cmd: AiRouterAction,
        router: RouterProfile?,
        onApplyLocalDpiRule: (RuleType, String, String) -> Unit
    ): Result<String> {
        if (cmd.riskLevel == CommandRiskLevel.BLOCKED) {
            return Result.failure(SecurityException(cmd.safetyReason.ifBlank { "Lệnh bị chặn bởi lớp bảo vệ an toàn!" }))
        }

        if (cmd.target == RouterCommandTarget.LOCAL_DPI_RULE) {
            val type = when (cmd.action.uppercase()) {
                "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                "BLOCK_PORT" -> RuleType.BLOCK_PORT
                else -> RuleType.BLOCK_IP
            }
            onApplyLocalDpiRule(type, cmd.payload, "[AI Autopilot] ${cmd.description}")
            return Result.success("Đã áp dụng luật DPI cục bộ: ${type.labelVi} = ${cmd.payload}")
        }

        if (router == null) {
            return Result.failure(
                IllegalStateException("Chưa có Router nào được lưu trong Kho Mã hóa. Hãy vào tab Thiết bị -> Router & Site -> '+ Thêm Router' trước!")
            )
        }

        val hostOnly = router.urlOrHost
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore(":")

        return when (cmd.target) {
            RouterCommandTarget.MIKROTIK_BLOCK_IP -> {
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.blockIpAddressList(
                            baseUrl = router.urlOrHost,
                            username = router.username,
                            password = router.password,
                            targetIp = cmd.payload,
                            comment = "AI-SOC: ${cmd.description.take(48)}",
                            allowSelfSignedLan = router.allowSelfSignedLan
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.blockIpOnRouter(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            useTls = router.port == 8729,
                            targetIp = cmd.payload,
                            comment = "AI-SOC: ${cmd.description.take(48)}"
                        )
                    RouterConnectorType.SSH_CLI ->
                        SshClientManager.executeCommand(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            command = "/ip firewall address-list add list=NetSentinel_Block address=${cmd.payload.trim()} comment=\"NetSentinel-AI\""
                        ).map { "Đã chạy lệnh chặn ${cmd.payload} qua SSH trên ${router.name}:\n$it" }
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
                            allowSelfSignedLan = router.allowSelfSignedLan
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.disableIpService(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            useTls = router.port == 8729,
                            serviceName = cmd.payload
                        )
                    RouterConnectorType.SSH_CLI ->
                        SshClientManager.executeCommand(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            command = "/ip service set ${cmd.payload.trim().lowercase()} disabled=yes"
                        ).map { "Đã tắt dịch vụ '${cmd.payload}' qua SSH trên ${router.name}" }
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
                            allowSelfSignedLan = router.allowSelfSignedLan
                        )
                    RouterConnectorType.MIKROTIK_BINARY_API ->
                        MikroTikApiClient.configureSecureDns(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            useTls = router.port == 8729,
                            serversCsv = cmd.payload
                        )
                    RouterConnectorType.SSH_CLI ->
                        SshClientManager.executeCommand(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            command = "/ip dns set servers=${cmd.payload.trim()} allow-remote-requests=yes"
                        ).map { "Đã cập nhật DNS (${cmd.payload}) qua SSH trên ${router.name}" }
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ lệnh DNS MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_FIREWALL_DROP_PORT -> {
                val parts = cmd.payload.split(":")
                val proto = parts.getOrNull(0)?.trim().orEmpty().ifBlank { "tcp" }
                val portSpec = parts.getOrNull(1)?.trim().orEmpty().ifBlank { cmd.payload.trim() }
                val chain = parts.getOrNull(2)?.trim().orEmpty().ifBlank { "input" }
                when (router.connectorType) {
                    RouterConnectorType.MIKROTIK_REST_HTTPS ->
                        MikroTikRestClient.addFirewallDropPort(
                            baseUrl = router.urlOrHost,
                            username = router.username,
                            password = router.password,
                            chain = chain,
                            protocol = proto,
                            dstPort = portSpec,
                            comment = "NetSentinel-AI: ${cmd.description.take(40)}",
                            allowSelfSignedLan = router.allowSelfSignedLan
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
                            comment = "NetSentinel-AI: ${cmd.description.take(40)}"
                        )
                    RouterConnectorType.SSH_CLI ->
                        SshClientManager.executeCommand(
                            host = hostOnly,
                            port = router.port,
                            username = router.username,
                            password = router.password,
                            command = "/ip firewall filter add chain=$chain protocol=$proto dst-port=$portSpec action=drop comment=\"NetSentinel-AI\""
                        ).map { "Đã thêm rule DROP $proto/$portSpec ($chain) qua SSH trên ${router.name}" }
                    else -> Result.failure(IllegalStateException("Router '${router.name}' không hỗ trợ firewall MikroTik"))
                }
            }

            RouterCommandTarget.MIKROTIK_REST -> {
                if (router.connectorType != RouterConnectorType.MIKROTIK_REST_HTTPS) {
                    return Result.failure(IllegalStateException("Hãy chọn Router kiểu 'MikroTik REST HTTPS' để chạy lệnh REST API"))
                }
                val pathPart = cmd.payload.substringBefore("::").trim()
                val jsonPart = cmd.payload.substringAfter("::", "").trim().ifBlank { null }
                MikroTikRestClient.executeRestWrite(
                    baseUrl = router.urlOrHost,
                    username = router.username,
                    password = router.password,
                    method = cmd.action,
                    restPath = pathPart,
                    jsonBody = jsonPart,
                    allowSelfSignedLan = router.allowSelfSignedLan
                )
            }

            RouterCommandTarget.SSH_CLI -> {
                val sshPort = if (router.connectorType == RouterConnectorType.SSH_CLI || router.connectorType == RouterConnectorType.OPENWRT_SSH) {
                    router.port
                } else 22
                SshClientManager.executeCommand(
                    host = hostOnly,
                    port = sshPort,
                    username = router.username,
                    password = router.password,
                    command = cmd.payload
                ).map { out -> "SSH (${router.name} @ $hostOnly:$sshPort) OK:\n${out.take(400)}" }
            }

            RouterCommandTarget.LOCAL_DPI_RULE -> Result.success("OK")
        }
    }
}
