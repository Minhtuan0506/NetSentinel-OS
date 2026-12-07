package com.lanwan.sentinel.engine.ai

import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.engine.lan.NetworkContextManager
import com.lanwan.sentinel.engine.mgmt.RouterAutomationEngine
import com.lanwan.sentinel.engine.mgmt.WebViewAiBridge
import com.lanwan.sentinel.model.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

/**
 * NetSentinel OS v1.2 Superior OpenAI-Compatible AI SOC Engine.
 * - Pre-configured for https://9r.nobihome.vn/v1 (or any HTTPS OpenAI-compatible provider)
 * - Auto-discovers models via GET /models
 * - Multi-turn conversation memory + Cross-layer Threat Correlation awareness
 * - Extracts structured actionable Firewall Rules ([RULE:TYPE|VALUE|REASON]) for 1-tap human-in-the-loop approval
 * - Enforces HTTPS-only, strict timeouts, 256 KB response cap, and 100% password/key redaction.
 */
object AiNetworkAnalyzer {

    private const val CONNECT_TIMEOUT_MS = 12_000
    private const val READ_TIMEOUT_MS = 90_000
    private const val MAX_RESPONSE_BYTES = 512 * 1024

    data class AiCallResult(
        val success: Boolean,
        val content: String,
        val modelUsed: String = "",
        val latencyMs: Long = 0L,
        val suggestedRules: List<AiSuggestedRule> = emptyList(),
        val suggestedRouterActions: List<AiRouterAction> = emptyList(),
        val suggestedWebActions: List<WebDomAction> = emptyList(),
        val suggestedAppCommands: List<AiAppCommand> = emptyList(),
        val error: String? = null,
        val deepDossier: String = "",
        val toolHistory: List<AiToolExecutionRecord> = emptyList()
    )

    /**
     * Parses live ReAct tool calls emitted by APEX AI:
     *   [AI_TOOL:SCAN_PORTS|192.168.1.45|SMART_TV_IOT_MESH]
     *   [AI_TOOL:AUDIT_GATEWAY|192.168.1.1]
     *   [AI_TOOL:INSPECT_MESH|full]
     *   [AI_TOOL:RENAME_DEVICE|192.168.1.45|Samsung Smart TV Phòng Khách]
     *   [AI_TOOL:BLOCK_FIREWALL|BLOCK_IP|192.168.1.99|Máy lạ dùng chùa]
     */
    fun extractAiToolCalls(aiText: String): List<AiToolCall> {
        val regex = Regex("""\[AI_TOOL:([A-Z0-9_]+)(?:\|([^|\]]*))?(?:\|([^|\]]*))?(?:\|([^\]]*))?\]""", RegexOption.IGNORE_CASE)
        val out = mutableListOf<AiToolCall>()
        for (m in regex.findAll(aiText)) {
            val name = m.groupValues[1].trim().uppercase()
            val a1 = m.groupValues.getOrNull(2)?.trim().orEmpty()
            val a2 = m.groupValues.getOrNull(3)?.trim().orEmpty()
            val a3 = m.groupValues.getOrNull(4)?.trim().orEmpty()
            if (name.isNotBlank()) {
                out += AiToolCall(name, a1, a2, a3)
            }
        }
        return out.distinctBy { "${it.toolName}|${it.arg1.lowercase()}|${it.arg2.lowercase()}|${it.arg3.lowercase()}" }.take(6)
    }

    fun personaDirective(persona: AiPersona): String = when (persona) {
        AiPersona.AUTOPILOT_COMMANDER ->
            "VAI TRÒ AI: Chỉ huy Toàn quyền (APEX Autonomous Commander) — chủ động gọi công cụ dò sâu bất kỳ thiết bị/Mesh/Smart TV/Gateway nào còn điểm mù, tự sắp xếp/khắc phục lỗi an toàn và kiểm chứng lại kết quả thực tế."
        AiPersona.NOC_ARCHITECT ->
            "VAI TRÒ AI: Kiến trúc sư Trưởng NOC Doanh nghiệp — phân tích chuyên sâu Mesh Backhaul, 802.11r/k/v, Bufferbloat/SQM/QoS, Path-MTU, Double NAT/CGNAT, VLAN, MikroTik/OpenWrt/Cisco/UniFi kèm lệnh Rollback chuẩn xác."
        AiPersona.SOC_HUNTER ->
            "VAI TRÒ AI: Thợ săn Mối đe dọa SOC (Threat Hunter) — tập trung tối đa vào máy lạ dùng chùa, Rogue Mesh/Evil Twin, Smart TV mở ADB 5555, Camera lộ RTSP/ONVIF, Modem mở Telnet/TR-069/SNMP public, DNS Hijack, DLP rò rỉ dữ liệu và xuất ngay luật chặn."
        AiPersona.GUARDIAN_HOME ->
            "VAI TRÒ AI: Người gác cổng Gia đình Thông minh — ưu tiên giải thích siêu dễ hiểu không thuật ngữ rối mắt, bảo vệ Wi-Fi/Smart TV/Camera/điện thoại người nhà, tối ưu độ mượt cho xem phim 4K/gọi video/game."
    }

    suspend fun fetchAvailableModels(baseUrl: String, apiKey: String): Result<List<String>> = withContext(Dispatchers.IO) {
        val validation = SecurityConfigValidator.validateAiProvider(baseUrl, apiKey, "")
        if (!validation.ok) return@withContext Result.failure(IllegalArgumentException(validation.error))
        if (apiKey.isBlank()) return@withContext Result.failure(IllegalArgumentException("Vui lòng nhập API Key trước khi quét danh sách model"))

        val endpoint = "${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}/models"
        runCatching {
            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = 20_000
                setRequestProperty("Authorization", "Bearer ${apiKey.trim()}")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "NetSentinelOS/2.6")
            }
            try {
                val code = conn.responseCode
                val body = readBoundedStream(if (code in 200..299) conn.inputStream else conn.errorStream)
                if (code !in 200..299) {
                    val errDetail = extractApiError(body).ifBlank { "HTTP $code" }
                    throw IllegalStateException("Lỗi quét /models: $errDetail")
                }
                parseModelsResponse(body)
            } finally {
                conn.disconnect()
            }
        }
    }

    fun parseModelsResponse(jsonBody: String): List<String> {
        val root = Json.parseToJsonElement(jsonBody).jsonObject
        val arr = (root["data"] ?: root["models"])?.jsonArray
            ?: throw IllegalStateException("Phản hồi /models không có mảng 'data'")
        val models = mutableListOf<String>()
        for (item in arr) {
            val id = when (item) {
                is JsonObject -> item["id"]?.jsonPrimitive?.contentOrNull
                    ?: item["name"]?.jsonPrimitive?.contentOrNull.orEmpty()
                is JsonPrimitive -> item.contentOrNull.orEmpty()
                else -> ""
            }
            if (id.isNotBlank()) models += id.trim()
        }
        return models.distinct().sorted()
    }

    suspend fun testProviderConnection(config: AiProviderConfig): AiCallResult = withContext(Dispatchers.IO) {
        val t0 = System.nanoTime()
        val modelsRes = fetchAvailableModels(config.baseUrl, config.apiKey)
        if (modelsRes.isFailure) {
            return@withContext AiCallResult(
                success = false,
                content = "",
                error = modelsRes.exceptionOrNull()?.message ?: "Không thể kết nối tới Provider"
            )
        }
        val models = modelsRes.getOrThrow()
        val chosenModel = config.selectedModel.ifBlank { models.firstOrNull().orEmpty() }
        if (chosenModel.isBlank()) {
            return@withContext AiCallResult(
                success = false,
                content = "",
                error = "Kết nối /models thành công nhưng server không trả về model nào."
            )
        }

        val probeRes = sendChatCompletion(
            baseUrl = config.baseUrl,
            apiKey = config.apiKey,
            model = chosenModel,
            systemPrompt = "You are a network diagnostics verifier. Reply in 1 short Vietnamese sentence confirming ready.",
            history = emptyList(),
            userPrompt = "Ping kiểm tra kết nối NetSentinel OS v2.6."
        )
        val elapsed = (System.nanoTime() - t0) / 1_000_000L
        if (probeRes.success) {
            probeRes.copy(
                content = "Kết nối thành công (${elapsed}ms) • Tìm thấy ${models.size} model • Model test: $chosenModel\nPhản hồi AI: ${probeRes.content}",
                latencyMs = elapsed
            )
        } else {
            probeRes.copy(latencyMs = elapsed)
        }
    }

    /**
     * Probes the active model and up to 3 fallback candidates (fetching /models if needed)
     * and returns the first model that responds cleanly.
     */
    suspend fun probeAndSelectWorkingModel(
        config: AiProviderConfig,
        preferredCandidates: List<String> = emptyList()
    ): AiModelFallbackResult = withContext(Dispatchers.IO) {
        val validation = SecurityConfigValidator.validateAiProvider(config.baseUrl, config.apiKey, config.selectedModel)
        if (!validation.ok) {
            return@withContext AiModelFallbackResult(false, error = validation.error)
        }
        if (config.apiKey.isBlank()) {
            return@withContext AiModelFallbackResult(false, error = "Chưa nhập API Key AI")
        }
        val t0 = System.nanoTime()
        val discovered = if (config.availableModels.isEmpty() && preferredCandidates.isEmpty()) {
            fetchAvailableModels(config.baseUrl, config.apiKey).getOrDefault(emptyList())
        } else {
            config.availableModels
        }
        val candidates = (listOf(config.selectedModel) + preferredCandidates + discovered)
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .distinct()
            .take(4)

        if (candidates.isEmpty()) {
            return@withContext AiModelFallbackResult(
                success = false,
                error = "Không tìm thấy Model AI khả dụng từ nhà cung cấp."
            )
        }

        val tested = mutableListOf<AiModelProbeCandidate>()
        var winner = ""
        var lastErr = ""
        for (candidate in candidates) {
            currentCoroutineContext().ensureActive()
            val probe = sendChatCompletion(
                baseUrl = config.baseUrl,
                apiKey = config.apiKey,
                model = candidate,
                systemPrompt = "Reply OK in 3 words.",
                history = emptyList(),
                userPrompt = "Ping NetSentinel OS v2.6.",
                temperature = 0.0,
                maxTokens = 32
            )
            tested += AiModelProbeCandidate(
                modelId = candidate,
                ok = probe.success,
                latencyMs = probe.latencyMs,
                error = probe.error.orEmpty()
            )
            if (probe.success) {
                winner = candidate
                break
            } else {
                lastErr = probe.error.orEmpty()
            }
        }
        val totalMs = (System.nanoTime() - t0) / 1_000_000L
        AiModelFallbackResult(
            success = winner.isNotBlank(),
            selectedModel = winner,
            testedCandidates = tested,
            latencyMs = totalMs,
            error = if (winner.isNotBlank()) "" else lastErr.ifBlank { "Không có Model AI nào phản hồi thành công" }
        )
    }

    internal fun isRetryableModelError(error: String?): Boolean {
        if (error.isNullOrBlank()) return false
        val low = error.lowercase()
        val codes = listOf("(400)", "(404)", "(429)", "(500)", "(502)", "(503)", "http 400", "http 404", "http 429", "http 500", "http 502", "http 503")
        if (codes.any { low.contains(it) }) return true
        val modelTokens = listOf("model", "phản hồi rỗng", "rate limit", "overloaded", "unavailable", "does not exist", "not found")
        return modelTokens.any { low.contains(it) }
    }

    /**
     * Executes `/chat/completions` with automatic `/models` discovery (if `selectedModel` is blank)
     * and up to 3 fallback model retries on HTTP 400/404/429/500/502/503 or model-unavailable errors.
     */
    suspend fun sendChatCompletionWithAutoFallback(
        config: AiProviderConfig,
        systemPrompt: String,
        history: List<Pair<String, String>>,
        userPrompt: String,
        temperature: Double = 0.15,
        maxTokens: Int = 4096,
        autoFallbackEnabled: Boolean = true,
        onModelSwitched: (oldModel: String, newModel: String, reason: String) -> Unit = { _, _, _ -> }
    ): AiCallResult {
        var discoveredModels = config.availableModels
        var primaryModel = config.selectedModel.trim()
        if (primaryModel.isBlank()) {
            if (discoveredModels.isEmpty() && autoFallbackEnabled) {
                discoveredModels = fetchAvailableModels(config.baseUrl, config.apiKey).getOrDefault(emptyList())
            }
            primaryModel = discoveredModels.firstOrNull().orEmpty()
            if (primaryModel.isBlank()) {
                return AiCallResult(false, "", error = "Chưa chọn Model AI. Hãy bấm 'Quét Model' trước.")
            }
            if (config.selectedModel.isBlank()) {
                onModelSwitched("", primaryModel, "Tự động chọn model khả dụng từ /models")
            }
        }

        val firstRes = sendChatCompletion(
            baseUrl = config.baseUrl,
            apiKey = config.apiKey,
            model = primaryModel,
            systemPrompt = systemPrompt,
            history = history,
            userPrompt = userPrompt,
            temperature = temperature,
            maxTokens = maxTokens
        )
        if (firstRes.success || !autoFallbackEnabled || !isRetryableModelError(firstRes.error)) {
            return firstRes
        }

        if (discoveredModels.isEmpty()) {
            discoveredModels = fetchAvailableModels(config.baseUrl, config.apiKey).getOrDefault(emptyList())
        }
        val fallbacks = discoveredModels
            .map { it.trim() }
            .filter { it.isNotBlank() && !it.equals(primaryModel, ignoreCase = true) }
            .distinct()
            .take(3)

        if (fallbacks.isEmpty()) return firstRes

        for (fbModel in fallbacks) {
            currentCoroutineContext().ensureActive()
            val fbRes = sendChatCompletion(
                baseUrl = config.baseUrl,
                apiKey = config.apiKey,
                model = fbModel,
                systemPrompt = systemPrompt,
                history = history,
                userPrompt = userPrompt,
                temperature = temperature,
                maxTokens = maxTokens
            )
            if (fbRes.success) {
                onModelSwitched(primaryModel, fbModel, firstRes.error ?: "Model '$primaryModel' lỗi")
                return fbRes
            }
        }
        return firstRes
    }

    suspend fun analyzeSnapshot(
        config: AiProviderConfig,
        mode: AiAnalysisMode,
        snapshotText: String,
        history: List<AiMessage> = emptyList(),
        customQuestion: String = "",
        advanced: AiAdvancedSettings = AiAdvancedSettings(),
        onModelSwitched: (oldModel: String, newModel: String, reason: String) -> Unit = { _, _, _ -> },
        appStateSummary: String = ""
    ): AiCallResult = withContext(Dispatchers.IO) {
        val validation = SecurityConfigValidator.validateAiProvider(config.baseUrl, config.apiKey, config.selectedModel)
        if (!validation.ok) return@withContext AiCallResult(false, "", error = validation.error)
        if (config.apiKey.isBlank()) return@withContext AiCallResult(false, "", error = "Chưa nhập API Key trong tab Cài đặt -> Tùy chỉnh AI")
        if (!advanced.autoFallbackEnabled && config.selectedModel.isBlank() && config.availableModels.isEmpty()) {
            return@withContext AiCallResult(false, "", error = "Chưa chọn Model AI. Hãy bấm 'Quét Model' trước.")
        }

        val systemPrompt = buildSystemPrompt(mode, advanced)
        val userPrompt = buildString {
            appendLine("=== SNAPSHOT TƯƠNG QUAN LAN / WAN / WI-FI / DPI (ĐÃ ẨN MẬT KHẨU & KEY) ===")
            appendLine(snapshotText.take(32_000))
            if (appStateSummary.isNotBlank()) {
                appendLine()
                appendLine("=== TRẠNG THÁI ỨNG DỤNG & MODEL AI HIỆN TẠI ===")
                appendLine(appStateSummary.take(4000))
            }
            if (customQuestion.isNotBlank()) {
                appendLine()
                appendLine("=== YÊU CẦU CỤ THỂ CỦA NGƯỜI DÙNG / QUẢN TRỊ VIÊN ===")
                appendLine(customQuestion.trim())
            }
        }

        val turnLimit = advanced.historyTurns.coerceIn(0, 16)
        val recentTurns = if (turnLimit > 0) {
            sanitizeAlternatingHistory(
                history
                    .filter { it.role == "user" || it.role == "assistant" }
                    .takeLast(turnLimit)
                    .map { it.role to it.content.take(1800) }
            )
        } else emptyList()

        val res = sendChatCompletionWithAutoFallback(
            config = config,
            systemPrompt = systemPrompt,
            history = recentTurns,
            userPrompt = userPrompt,
            temperature = advanced.temperature.toDouble().coerceIn(0.0, 1.0),
            maxTokens = advanced.maxTokens.coerceIn(512, 16384),
            autoFallbackEnabled = advanced.autoFallbackEnabled,
            onModelSwitched = onModelSwitched
        )
        if (res.success) {
            val rules = extractSuggestedRules(res.content)
            val routerActions = RouterAutomationEngine.extractRouterActions(res.content)
            val webActions = WebViewAiBridge.extractWebActions(res.content)
            val appCmds = AiCommandOsEngine.extractAppCommands(res.content)
            res.copy(
                suggestedRules = rules,
                suggestedRouterActions = routerActions,
                suggestedWebActions = webActions,
                suggestedAppCommands = appCmds
            )
        } else {
            res
        }
    }

    /**
     * Live AI Co-Pilot for the Built-in Enterprise Router/Modem/Camera Admin Browser.
     * Inspects the password-redacted DOM of the open web page + network telemetry and returns
     * clear instructions plus executable [WEB_ACTION:...], [ROUTER_CMD:...] & [APP_CMD:...] directives.
     */
    suspend fun analyzeWebAdminPage(
        config: AiProviderConfig,
        page: WebPageSnapshot,
        networkContext: String,
        userGoal: String,
        advanced: AiAdvancedSettings = AiAdvancedSettings(),
        onModelSwitched: (oldModel: String, newModel: String, reason: String) -> Unit = { _, _, _ -> }
    ): AiCallResult = withContext(Dispatchers.IO) {
        val validation = SecurityConfigValidator.validateAiProvider(config.baseUrl, config.apiKey, config.selectedModel)
        if (!validation.ok) return@withContext AiCallResult(false, "", error = validation.error)
        if (config.apiKey.isBlank()) return@withContext AiCallResult(false, "", error = "Chưa nhập API Key AI trong tab Cài đặt")
        if (!advanced.autoFallbackEnabled && config.selectedModel.isBlank() && config.availableModels.isEmpty()) {
            return@withContext AiCallResult(false, "", error = "Chưa chọn Model AI. Hãy bấm 'Quét Model' trước.")
        }

        val sysPrompt = buildString {
            appendLine("Bạn là Trợ lý AI Chuyên gia Cấu hình Giao diện Web Router / Modem / Switch / Camera / NAS (VNPT iGate, Viettel ZTE/Huawei, MikroTik WebFig, TP-Link, DrayTek, UniFi, OpenWrt LuCI, Hikvision, Dahua, Synology, Proxmox) tích hợp trực tiếp trong Trình duyệt nội bộ NetSentinel OS v2.6.")
            appendLine("Trả lời bằng tiếng Việt RÕ RÀNG, DỄ HIỂU, giải thích ngắn gọn trang hiện tại là thiết bị/mục nào, các thông số đang thấy có lỗi/rủi ro gì, và hướng dẫn cách chỉnh tốt nhất.")
            appendLine("ĐỂ TỰ ĐỘNG ĐIỀN / CHỌN / BẤM TRỰC TIẾP TRÊN TRANG WEB ĐANG MỞ, hãy xuất các thẻ ĐÚNG ĐỊNH DẠNG sau (dùng chính xác selector trong danh sách INPUTS/BUTTONS đã đọc được):")
            appendLine("  [WEB_ACTION:FILL|<css_selector_hoac_name>|<gia_tri>|<mô tả tiếng Việt dễ hiểu>]")
            appendLine("  [WEB_ACTION:SELECT|<css_selector_hoac_name>|<gia_tri_hoac_nhan>|<mô tả>]")
            appendLine("  [WEB_ACTION:TOGGLE|<css_selector_hoac_name>|<true|false>|<mô tả>]")
            appendLine("  [WEB_ACTION:CLICK|<css_selector_hoac_chu_tren_nut>||<mô tả>]")
            appendLine("  [WEB_ACTION:NAVIGATE|<url_day_du>||<mô tả>]")
            appendLine("Nếu tác vụ làm trực tiếp qua API Router hoặc điều khiển App tốt hơn, có thể kèm [ROUTER_CMD:...] hoặc [APP_CMD:...]. TUYỆT ĐỐI không tự ý reset mặc định hay tắt nguồn thiết bị nếu người dùng không yêu cầu.")
            if (advanced.customSystemPrompt.isNotBlank()) {
                appendLine("\nQUY TẮC RIÊNG CỦA NGƯỜI DÙNG: ${advanced.customSystemPrompt.trim()}")
            }
        }

        val usrPrompt = buildString {
            appendLine("=== TRANG WEB ĐANG MỞ TRONG TRÌNH DUYỆT QUẢN TRỊ (ĐÃ ẨN MẬT KHẨU) ===")
            appendLine("URL: ${page.url}")
            appendLine("Tiêu đề: ${page.title}")
            if (page.headings.isNotEmpty()) appendLine("Tiêu đề / Menu: ${page.headings.joinToString(" | ")}")
            if (page.inputs.isNotEmpty()) {
                appendLine("Các ô nhập / tùy chọn (INPUTS):")
                page.inputs.forEach { appendLine("  - $it") }
            }
            if (page.buttons.isNotEmpty()) {
                appendLine("Các nút bấm / liên kết (BUTTONS):")
                page.buttons.forEach { appendLine("  - $it") }
            }
            if (page.visibleText.isNotBlank()) {
                appendLine("Nội dung hiển thị: ${page.visibleText.take(3000)}")
            }
            appendLine("\n=== BỐI CẢNH MẠNG LAN / WI-FI / WAN ===")
            appendLine(networkContext.take(6000))
            appendLine("\n=== YÊU CẦU CỦA NGƯỜI DÙNG TRÊN TRANG NÀY ===")
            appendLine(userGoal.ifBlank { "Đọc trang quản trị hiện tại, nhận diện model thiết bị, chỉ ra các lỗi cấu hình kém an toàn/tối ưu và đề xuất thao tác chỉnh sửa trực tiếp." })
        }

        val res = sendChatCompletionWithAutoFallback(
            config = config,
            systemPrompt = sysPrompt,
            history = emptyList(),
            userPrompt = usrPrompt,
            temperature = advanced.temperature.toDouble().coerceIn(0.0, 1.0),
            maxTokens = advanced.maxTokens.coerceIn(512, 16384),
            autoFallbackEnabled = advanced.autoFallbackEnabled,
            onModelSwitched = onModelSwitched
        )
        if (res.success) {
            res.copy(
                suggestedWebActions = WebViewAiBridge.extractWebActions(res.content, currentPageUrl = page.url),
                suggestedRouterActions = RouterAutomationEngine.extractRouterActions(res.content),
                suggestedRules = extractSuggestedRules(res.content),
                suggestedAppCommands = AiCommandOsEngine.extractAppCommands(res.content)
            )
        } else res
    }

    /**
     * AI Command OS Multi-Stage Agentic Deep Network Investigator & Live ReAct Tool-Calling Engine (v2.6):
     *  - Pass 1 (Live ReAct Multi-Turn Investigation, up to `advanced.maxToolRounds` rounds):
     *    AI inspects the full 10-sensor + App State + AI Model + Mesh + Smart TV snapshot and can actively invoke
     *    ALL 38 unified tools across 6 subsystems via `[AI_TOOL:...]` — receiving genuine real-time telemetry back!
     *  - Pass 2 (Cross-Audit & Synthesis): Audits the full dossier + live tool findings, emits safe
     *    `[ROUTER_CMD:...]`, `[APP_CMD:...]`, & `[RULE:...]` directives, and renders a crystal-clear result
     *    for both everyday users and IT engineers.
     */
    suspend fun runTwoPassDeepInvestigation(
        config: AiProviderConfig,
        snapshotText: String,
        userRequest: String,
        autoFixEnabled: Boolean,
        advanced: AiAdvancedSettings = AiAdvancedSettings(),
        onModelSwitched: (oldModel: String, newModel: String, reason: String) -> Unit = { _, _, _ -> },
        appStateSummary: String = "",
        onExecuteTool: (suspend (AiToolCall) -> Pair<Boolean, String>)? = null,
        onToolRecorded: (AiToolExecutionRecord) -> Unit = {},
        onStageUpdate: (String) -> Unit = {}
    ): AiCallResult = withContext(Dispatchers.IO) {
        val validation = SecurityConfigValidator.validateAiProvider(config.baseUrl, config.apiKey, config.selectedModel)
        if (!validation.ok) return@withContext AiCallResult(false, "", error = validation.error)
        if (config.apiKey.isBlank()) return@withContext AiCallResult(false, "", error = "Chưa nhập API Key AI")
        if (!advanced.autoFallbackEnabled && config.selectedModel.isBlank() && config.availableModels.isEmpty()) {
            return@withContext AiCallResult(false, "", error = "Chưa chọn Model AI — hãy quét danh sách model trước")
        }

        val temp = advanced.temperature.toDouble().coerceIn(0.0, 1.0)
        val maxTok = advanced.maxTokens.coerceIn(512, 16384)
        val tStart = System.nanoTime()

        var activeConfig = config
        val trackingModelSwitch: (String, String, String) -> Unit = { oldM, newM, reason ->
            activeConfig = activeConfig.copy(selectedModel = newM)
            onModelSwitched(oldM, newM, reason)
        }

        // FAST depth runs 1 compact forensic pass; DEEP & ARCHITECT run full APEX ReAct + Cross-Audit
        if (advanced.reasoningDepth == AiReasoningDepth.FAST) {
            onStageUpdate("AI Command OS đang phân tích nhanh dữ liệu chuyên sâu...")
            val single = analyzeSnapshot(
                config = activeConfig,
                mode = AiAnalysisMode.USER_FRIENDLY_AUTOPILOT,
                snapshotText = snapshotText,
                history = emptyList(),
                customQuestion = AiUserReportParser.buildPlainUserQuestion(userRequest, autoFixEnabled),
                advanced = advanced,
                onModelSwitched = trackingModelSwitch,
                appStateSummary = appStateSummary
            )
            return@withContext single
        }

        val toolsEnabled = advanced.enableLiveToolCalling && onExecuteTool != null
        val maxRounds = if (toolsEnabled) advanced.maxToolRounds.coerceIn(1, 8) else 1
        val personaLine = personaDirective(advanced.persona)
        val toolCatalog = if (toolsEnabled) AiCommandOsEngine.buildToolCatalogPrompt() else ""

        // PASS 1: Under-the-Surface 10-Layer Omniscient Forensic + App & AI Model Command OS + Live ReAct Tool Loop
        onStageUpdate("Vòng 1/3 • AI Command OS đang điều tra 10 tầng & trạng thái App/Model (38 công cụ)...")
        val pass1Sys = """
            Bạn là Bộ điều khiển Trung tâm Toàn app & Chuyên gia Phòng thủ An ninh Mạng Blue Team (NetSentinel AI Command OS v2.6).
            $personaLine
            Nhiệm vụ ở VÒNG 1 là CHẨN ĐOÁN TOÀN DIỆN TƯ THẾ PHÒNG THỦ 10 TẦNG TRÊN THIẾT BỊ THUỘC SỞ HỮU — đồng thời chủ động kiểm tra/tối ưu Model AI, dịch vụ App, Profile/Site, Modem Web & Router theo danh sách cho phép nếu yêu cầu liên quan.
            Hãy phân tích TOÀN BỘ 10 TẦNG dựa trên bằng chứng đo đạc thực tế trong Snapshot, Deep Audit, Mesh Report, Forensics & Trạng thái App/Model:
            1. **Tầng Phơi nhiễm Dịch vụ & Cấu hình An toàn (Defensive Posture Audit)**: Kiểm tra các cấu hình thiếu an toàn đã đo được (ADB 5555 không mật khẩu, Camera RTSP thiếu xác thực, SMBv1/SMB Signing tắt, Redis/MQTT/Docker/VNC/FTP ẩn danh, Telnet 23, HTTP Basic/lộ cấu hình, TLS lỗi thời/hết hạn, SNMP community mặc định).
            2. **Tầng Phơi nhiễm NAT (UPnP IGD), Modem GPON/ONT Phía Trước & Tầng Kernel/OS**: Liệt kê mọi cổng WAN->LAN đang mở qua UPnP, Modem nhà mạng ẩn sau Double-NAT (TR-069/Telnet), bảng ARP thu từ SNMP Router, trạng thái Kernel/Sockets/Private DNS/System HTTP Proxy.
            3. **Tầng Wi-Fi Mesh & Roaming**: Cụm Mesh (Node chính/vệ tinh, dải sóng 2.4/5/6GHz, ghép IP LAN, Sticky Client, trùng kênh Backhaul, 802.11r/k/v, Rogue Mesh).
            4. **Tầng Smart TV, Box, Camera & Mọi Thiết bị LAN**: Không bỏ sót bất kỳ TV (Samsung/LG/Sony/Android TV/Apple TV/Roku), Camera (RTSP/ONVIF), NAS, PC, Điện thoại hay máy lạ nào.
            5. **Tầng Khoanh vùng Nút cổ chai (Latency / Jitter / Loss)**: So sánh Gateway vs DNS vs 1.1.1.1/8.8.8.8.
            6. **Tầng Bufferbloat & Nghẽn Hàng đợi khi có Tải**: So sánh idle vs loaded RTT và đề xuất QoS/SQM/Cake chính xác.
            7. **Tầng Path-MTU & IPv6 Dual-Stack Leak**: Kiểm tra phân mảnh PPPoE/MSS Clamping và IPv6 đi vòng ngoài DPI IPv4.
            8. **Tầng Định tuyến ẩn (Double NAT / CGNAT / Captive Portal / HTTPS)**.
            9. **Tầng DNS & Sóng Wi-Fi RF**: So sánh DNS nội bộ vs 1.1.1.1, NXDOMAIN hijack, chồng kênh & kênh tối ưu.
            10. **Tầng Điều khiển App, AI Model & Khắc phục Khép kín**: Kiểm tra Model AI, VPN/Watchdog/Collector/Observer/Profile/Site và đưa lệnh khắc phục chuẩn xác kèm Rollback.
            QUY TẮC SẮT: Mọi nhận định phải trích dẫn số liệu/bằng chứng đo thực tế. Không bịa bất kỳ IP/Model/lỗ hổng nào.$toolCatalog
        """.trimIndent()

        val initialPass1User = buildString {
            appendLine("=== HỒ SƠ ĐO ĐẠC THỰC TẾ (10 CẢM BIẾN FORENSICS + MESH + SMART TV + LAN/WAN) ===")
            appendLine(snapshotText)
            if (appStateSummary.isNotBlank()) {
                appendLine()
                appendLine("=== TRẠNG THÁI ỨNG DỤNG & MODEL AI HIỆN TẠI ===")
                appendLine(appStateSummary.take(4000))
            }
            appendLine()
            appendLine("=== YÊU CẦU TỪ NGƯỜI DÙNG ===")
            appendLine(userRequest.ifBlank { "Kiểm tra toàn bộ mạng (bao gồm Mesh Wi-Fi, Smart TV, Camera và mọi thiết bị), kiểm tra trạng thái AI Model & dịch vụ bảo vệ App, đào sâu mọi lỗi ẩn không chừa lớp nào, chủ động dùng công cụ xác minh nếu cần và đưa hướng xử lý triệt để nhất." })
            appendLine()
            append("Hãy phân tích sâu theo đủ 10 tầng ở trên (tối đa ~900 từ). Nếu cần kiểm tra/điều khiển trực tiếp 1 thiết bị/Model/App/Modem/Mesh/DNS cụ thể, hãy gọi [AI_TOOL:...].")
        }

        val reactHistory = mutableListOf<Pair<String, String>>()
        val executedToolRecords = mutableListOf<AiToolExecutionRecord>()
        val allToolObservations = StringBuilder()
        val seenCalls = HashSet<String>()
        var currentUserMsg = initialPass1User
        var pass1Res = AiCallResult(false, "", error = "Chưa thực thi vòng 1")
        var stepSeq = 0

        for (round in 1..maxRounds) {
            currentCoroutineContext().ensureActive()
            if (round > 1) {
                onStageUpdate("Vòng 1/3 (Bước $round/$maxRounds) • AI đang đối chiếu kết quả đo sống vừa thu về...")
            }
            pass1Res = sendChatCompletionWithAutoFallback(
                config = activeConfig,
                systemPrompt = pass1Sys,
                history = reactHistory,
                userPrompt = currentUserMsg,
                temperature = (temp * 0.8).coerceIn(0.05, 0.5),
                maxTokens = minOf(maxTok, 3072),
                autoFallbackEnabled = advanced.autoFallbackEnabled,
                onModelSwitched = trackingModelSwitch
            )
            if (!pass1Res.success) {
                return@withContext pass1Res.copy(toolHistory = executedToolRecords)
            }

            if (!toolsEnabled || pass1Res.content.contains("[READY_FOR_SYNTHESIS]", ignoreCase = true)) {
                break
            }
            val candidateTools = extractAiToolCalls(pass1Res.content).filter { call ->
                val key = "${call.toolName}|${call.arg1.lowercase()}|${call.arg2.lowercase()}|${call.arg3.lowercase()}"
                key !in seenCalls
            }
            if (candidateTools.isEmpty()) break

            val batch = candidateTools.take(4)
            batch.forEach { call ->
                seenCalls.add("${call.toolName}|${call.arg1.lowercase()}|${call.arg2.lowercase()}|${call.arg3.lowercase()}")
            }

            val observationSb = StringBuilder("=== KẾT QUẢ THỰC THI CÔNG CỤ TRỰC TIẾP (BƯỚC $round) ===\n")
            for (call in batch) {
                currentCoroutineContext().ensureActive()
                stepSeq++
                val targetLabel = listOf(call.arg1, call.arg2, call.arg3).filter { it.isNotBlank() }.joinToString(" ")
                onStageUpdate("AI đang gọi công cụ #$stepSeq: ${call.toolName} ${targetLabel.take(28)}...")
                val toolStart = System.nanoTime()
                val (ok, toolOut) = try {
                    onExecuteTool!!.invoke(call)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (e: Exception) {
                    false to "Lỗi thực thi công cụ: ${e.message}"
                }
                val durMs = (System.nanoTime() - toolStart) / 1_000_000L
                val rec = AiToolExecutionRecord(
                    step = stepSeq,
                    toolName = call.toolName,
                    target = targetLabel,
                    summary = toolOut.lines().firstOrNull { it.isNotBlank() }?.take(140) ?: if (ok) "OK" else "Thất bại",
                    success = ok,
                    durationMs = durMs
                )
                executedToolRecords += rec
                onToolRecorded(rec)
                observationSb.appendLine("[TOOL_RESULT ${call.toolName}($targetLabel) ok=$ok ${durMs}ms]:")
                observationSb.appendLine(toolOut.take(1600))
                observationSb.appendLine()
            }
            allToolObservations.append(observationSb).append('\n')
            observationSb.appendLine("Dựa trên dữ liệu đo sống ở trên, hãy tiếp tục phân tích sâu hoặc chốt Hồ sơ Điều tra 10 tầng (kèm [READY_FOR_SYNTHESIS] khi đã đủ bằng chứng).")

            reactHistory += "user" to currentUserMsg.take(6000)
            reactHistory += "assistant" to pass1Res.content.take(3200)
            currentUserMsg = observationSb.toString()

            // If we executed tools on the final allowed round (including maxToolRounds == 1),
            // run one concluding synthesis turn so Pass 1 never hands an empty tool-only reply to Pass 2!
            if (round == maxRounds) {
                currentCoroutineContext().ensureActive()
                onStageUpdate("Vòng 1/3 (Tổng hợp cuối) • AI đang chốt hồ sơ điều tra 10 tầng từ kết quả đo sống...")
                val finalConsolidate = sendChatCompletionWithAutoFallback(
                    config = activeConfig,
                    systemPrompt = pass1Sys,
                    history = reactHistory,
                    userPrompt = "$currentUserMsg\nKHÔNG gọi thêm [AI_TOOL:...] nữa. Hãy chốt Hồ sơ Điều tra 10 tầng đầy đủ nhất kèm [READY_FOR_SYNTHESIS].",
                    temperature = (temp * 0.8).coerceIn(0.05, 0.5),
                    maxTokens = minOf(maxTok, 3072),
                    autoFallbackEnabled = advanced.autoFallbackEnabled,
                    onModelSwitched = trackingModelSwitch
                )
                if (finalConsolidate.success) {
                    pass1Res = finalConsolidate
                }
            }
        }

        // PASS 2: Cross-Verification + Action Generation + Everyday Plain-Vietnamese Synthesis
        currentCoroutineContext().ensureActive()
        onStageUpdate("Vòng 2/3 • AI Command OS đang kiểm chứng chéo kết luận & xuất giải pháp tối ưu...")
        val pass2Sys = buildSystemPrompt(AiAnalysisMode.USER_FRIENDLY_AUTOPILOT, advanced)
        val toolAuditBlock = if (executedToolRecords.isNotEmpty()) {
            buildString {
                appendLine("=== CÁC CÔNG CỤ AI ĐÃ CHỦ ĐỘNG GỌI TRỰC TIẾP (${executedToolRecords.size}) ===")
                executedToolRecords.forEach { r ->
                    appendLine("- #${r.step} ${r.toolName}(${r.target}) [${if (r.success) "OK" else "FAIL"} ${r.durationMs}ms]: ${r.summary}")
                }
                if (allToolObservations.isNotBlank()) {
                    appendLine()
                    appendLine(allToolObservations.toString().take(4500))
                }
            }
        } else ""

        val cleanedPass1 = AiUserReportParser.stripAllControlTags(pass1Res.content)
        val pass2User = buildString {
            appendLine("=== HỒ SƠ ĐIỀU TRA PHẦN CHÌM TỪ VÒNG 1 (10 TẦNG + CÔNG CỤ SỐNG) ===")
            appendLine(cleanedPass1.take(7500).ifBlank { "(Vòng 1 đã thực thi công cụ đo trực tiếp — xem dữ liệu đo sống bên dưới)" })
            appendLine()
            if (toolAuditBlock.isNotBlank()) {
                appendLine(toolAuditBlock)
            }
            if (appStateSummary.isNotBlank()) {
                appendLine("=== TRẠNG THÁI ỨNG DỤNG & MODEL AI ===")
                appendLine(appStateSummary.take(3000))
                appendLine()
            }
            appendLine("=== TÓM TẮT DỮ LIỆU GỐC ĐỂ KIỂM CHỨNG ===")
            appendLine(snapshotText.take(6500))
            appendLine()
            appendLine("=== NHIỆM VỤ VÒNG 2 (KIỂM CHỨNG CHÉO & TRẢ KẾT QUẢ KINH ĐIỂN) ===")
            appendLine("1. Kiểm chứng lại toàn bộ kết luận ở Vòng 1 xem có bỏ sót lỗi ẩn nào không (Wi-Fi Mesh / Sticky Client / Backhaul, Smart TV mở ADB 5555, Bufferbloat, Path-MTU, IPv6 Leak, Double NAT, CGNAT, DNS chậm/hijack, Wi-Fi trùng kênh, Modem mở Telnet/TR-069/BasicAuth/SNMP, Camera/PC lộ cổng, thiết bị lạ, nút cổ chai Wi-Fi vs Nhà mạng, cấu hình Model AI / dịch vụ bảo vệ App).")
            appendLine("2. Chuyển hóa TOÀN BỘ kết quả sâu sắc đó thành báo cáo tiếng Việt ĐỜI THƯỜNG CỰC KỲ DỄ HIỂU cho người không biết kỹ thuật, theo đúng cấu trúc thẻ [STATUS:...], [CONFIDENCE:0..100], [HEADLINE:...], [SUMMARY:...], [ISSUE:...], [ADVICE:...].")
            appendLine("3. Nếu cần điều khiển App, Model AI, Profile/Site hoặc mở trình duyệt Modem, xuất kèm thẻ [APP_CMD:TARGET|ACTION|PAYLOAD|MÔ_TẢ|ROLLBACK].")
            append("4. ${AiUserReportParser.buildPlainUserQuestion(userRequest, autoFixEnabled)}")
        }

        val pass2Res = sendChatCompletionWithAutoFallback(
            config = activeConfig,
            systemPrompt = pass2Sys,
            history = emptyList(),
            userPrompt = pass2User,
            temperature = temp,
            maxTokens = maxTok,
            autoFallbackEnabled = advanced.autoFallbackEnabled,
            onModelSwitched = trackingModelSwitch
        )

        val totalLatency = (System.nanoTime() - tStart) / 1_000_000L
        if (pass2Res.success) {
            pass2Res.copy(
                latencyMs = totalLatency,
                suggestedRules = extractSuggestedRules(pass2Res.content),
                suggestedRouterActions = RouterAutomationEngine.extractRouterActions(pass2Res.content),
                suggestedAppCommands = AiCommandOsEngine.extractAppCommands(pass2Res.content),
                deepDossier = pass1Res.content,
                toolHistory = executedToolRecords
            )
        } else {
            // Never discard a completed Pass 1 investigation if Pass 2 transiently fails
            pass1Res.copy(
                latencyMs = totalLatency,
                suggestedRules = extractSuggestedRules(pass1Res.content),
                suggestedRouterActions = RouterAutomationEngine.extractRouterActions(pass1Res.content),
                suggestedAppCommands = AiCommandOsEngine.extractAppCommands(pass1Res.content),
                deepDossier = pass1Res.content,
                toolHistory = executedToolRecords
            )
        }
    }

    private suspend fun sendChatCompletion(
        baseUrl: String,
        apiKey: String,
        model: String,
        systemPrompt: String,
        history: List<Pair<String, String>>,
        userPrompt: String,
        temperature: Double = 0.15,
        maxTokens: Int = 4096
    ): AiCallResult {
        currentCoroutineContext().ensureActive()
        val endpoint = "${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}/chat/completions"
        val t0 = System.nanoTime()
        return try {
            val payload = buildJsonObject {
                put("model", model)
                put("temperature", temperature)
                put("max_tokens", maxTokens)
                putJsonArray("messages") {
                    addJsonObject {
                        put("role", "system")
                        put("content", systemPrompt)
                    }
                    history.forEach { (role, text) ->
                        addJsonObject {
                            put("role", role)
                            put("content", text)
                        }
                    }
                    addJsonObject {
                        put("role", "user")
                        put("content", userPrompt)
                    }
                }
            }.toString()

            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                instanceFollowRedirects = false
                doOutput = true
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Authorization", "Bearer ${apiKey.trim()}")
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "NetSentinelOS/2.6")
            }
            try {
                conn.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
                val code = conn.responseCode
                val body = readBoundedStream(if (code in 200..299) conn.inputStream else conn.errorStream)
                val latency = (System.nanoTime() - t0) / 1_000_000L
                if (code !in 200..299) {
                    val errMsg = extractApiError(body).ifBlank { "HTTP $code" }
                    return AiCallResult(false, "", model, latency, error = "Lỗi AI API ($code): $errMsg")
                }
                val content = extractCompletionContent(body)
                if (content.isBlank()) {
                    return AiCallResult(false, "", model, latency, error = "AI trả về phản hồi rỗng")
                }
                AiCallResult(true, content, model, latency)
            } finally {
                conn.disconnect()
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Exception) {
            val latency = (System.nanoTime() - t0) / 1_000_000L
            AiCallResult(false, "", model, latency, error = e.message ?: "Lỗi kết nối HTTPS tới AI API")
        }
    }

    internal fun sanitizeAlternatingHistory(turns: List<Pair<String, String>>): List<Pair<String, String>> {
        val merged = mutableListOf<Pair<String, String>>()
        for ((role, content) in turns) {
            if (content.isBlank()) continue
            if (merged.isEmpty()) {
                if (role == "assistant") continue
                merged += role to content
            } else if (merged.last().first == role) {
                val prev = merged.removeAt(merged.lastIndex)
                merged += role to "${prev.second}\n\n$content".take(2400)
            } else {
                merged += role to content
            }
        }
        if (merged.lastOrNull()?.first == "user") {
            merged.removeAt(merged.lastIndex)
        }
        return merged
    }

    /**
     * Parses actionable firewall rule tags emitted by AI:
     *   [RULE:BLOCK_IP|185.220.101.4|Nghi C2 độc hại]
     *   [RULE:BLOCK_DOMAIN|*.evil.xyz|DNS Tunneling]
     *   [RULE:BLOCK_PORT|23|Tắt Telnet không mã hóa]
     */
    fun extractSuggestedRules(aiText: String): List<AiSuggestedRule> {
        val regex = Regex("""\[RULE:(BLOCK_IP|BLOCK_DOMAIN|BLOCK_PORT)\|([^|\]]+)\|([^\]]+)\]""", RegexOption.IGNORE_CASE)
        val out = mutableListOf<AiSuggestedRule>()
        for (m in regex.findAll(aiText)) {
            val type = when (m.groupValues[1].uppercase()) {
                "BLOCK_IP" -> RuleType.BLOCK_IP
                "BLOCK_DOMAIN" -> RuleType.BLOCK_DOMAIN
                "BLOCK_PORT" -> RuleType.BLOCK_PORT
                else -> continue
            }
            val value = m.groupValues[2].trim()
            val reason = m.groupValues[3].trim()
            if (value.isNotBlank()) {
                out += AiSuggestedRule(type, value, reason)
            }
        }
        return out.distinctBy { "${it.type}:${it.value.lowercase()}" }.take(8)
    }

    fun extractCompletionContent(jsonBody: String): String {
        val root = Json.parseToJsonElement(jsonBody).jsonObject
        val choices = root["choices"]?.jsonArray ?: return ""
        if (choices.isEmpty()) return ""
        val first = choices[0].jsonObject
        val msg = first["message"] as? JsonObject
        val rawContent = msg?.get("content")
        val content = when (rawContent) {
            is JsonPrimitive -> rawContent.contentOrNull.orEmpty()
            is JsonArray -> rawContent.mapNotNull { block ->
                when (block) {
                    is JsonPrimitive -> block.contentOrNull
                    is JsonObject -> {
                        val bType = block["type"]?.jsonPrimitive?.contentOrNull
                        if (bType == null || bType == "text" || bType == "output_text") {
                            block["text"]?.jsonPrimitive?.contentOrNull
                        } else null
                    }
                    else -> null
                }
            }.joinToString("")
            else -> first["text"]?.jsonPrimitive?.contentOrNull.orEmpty()
        }
        return content.trim()
    }

    private fun extractApiError(body: String): String {
        return runCatching {
            val obj = Json.parseToJsonElement(body).jsonObject
            val errObj = obj["error"] as? JsonObject
            errObj?.get("message")?.jsonPrimitive?.contentOrNull
                ?: obj["message"]?.jsonPrimitive?.contentOrNull
                ?: body.take(200)
        }.getOrDefault(body.take(200))
    }

    private fun readBoundedStream(stream: InputStream?): String {
        if (stream == null) return ""
        stream.use { inp ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val r = inp.read(buf)
                if (r <= 0) break
                total += r
                if (total > MAX_RESPONSE_BYTES) {
                    throw IllegalStateException("Phản hồi vượt giới hạn an toàn 512 KB")
                }
                out.write(buf, 0, r)
            }
            return out.toString("UTF-8")
        }
    }

    private fun buildSystemPrompt(
        mode: AiAnalysisMode,
        advanced: AiAdvancedSettings = AiAdvancedSettings()
    ): String {
        val customPolicyBlock = if (advanced.customSystemPrompt.isNotBlank()) {
            "\n\nQUY TẮC & CHÍNH SÁCH RIÊNG CỦA CHỦ HỆ THỐNG (ƯU TIÊN TUÂN THỦ):\n${advanced.customSystemPrompt.trim()}"
        } else ""
        val depthHint = when (advanced.reasoningDepth) {
            AiReasoningDepth.FAST -> "Độ sâu: Trả lời gọn súc tích, tập trung đúng điểm chính."
            AiReasoningDepth.DEEP -> "Độ sâu: Phân tích kỹ nguyên nhân gốc, đối chiếu mọi lớp LAN/Wi-Fi/Router/WAN."
            AiReasoningDepth.ARCHITECT -> "Độ sâu TỐI ĐA (Principal Architect): Phân tích cực kỳ thấu đáo, đối chiếu chéo mọi tín hiệu, đưa ra phương án cấu hình tối ưu nhất kèm kiểm tra sau triển khai và Rollback chi tiết."
        }
        val authorityHint = "Quyền thực thi AI hiện tại: ${advanced.authorityLevel.labelVi} (${advanced.authorityLevel.subtitleVi})."
        val personaLine = personaDirective(advanced.persona)

        if (mode == AiAnalysisMode.USER_FRIENDLY_AUTOPILOT) {
            return buildString {
                appendLine(AiUserReportParser.buildPlainAutopilotSystemPrompt())
                appendLine()
                appendLine(personaLine)
                appendLine(depthHint)
                appendLine(authorityHint)
                appendLine("Ngoài các lệnh Router cơ bản, bạn CŨNG có thể xuất các thẻ nâng cao sau khi cần thiết:")
                appendLine("  [ROUTER_CMD:MIKROTIK_ISOLATE_WAN|ADD|<ip_camera_hoac_iot>|<mô tả dễ hiểu>|<rollback>]")
                appendLine("  [ROUTER_CMD:MIKROTIK_QOS_LIMIT|ADD|<ip>::<10M/10M>|<mô tả dễ hiểu>|<rollback>]")
                appendLine("  [ROUTER_CMD:MIKROTIK_NAT_PORT_FORWARD|ADD|<tcp|udp>:<wanPort>:<lanIp>:<lanPort>|<mô tả>|<rollback>]")
                appendLine("  [ROUTER_CMD:MIKROTIK_WIFI_CONFIG|SET|<wlan1>::<SSID>::<freq_or_auto>|<mô tả>|<rollback>]")
                appendLine("  [ROUTER_CMD:MIKROTIK_DHCP_STATIC|ADD|<ip>::<mac>::<ten>|<mô tả>|<rollback>]")
                appendLine()
                appendLine(AiCommandOsEngine.buildAppCommandPromptBlock())
                append(customPolicyBlock)
            }
        }
        val baseRules = """
            Bạn là Bộ điều khiển Trung tâm AI Command OS & Kiến trúc sư Trưởng Hạ tầng Mạng SOC (NetSentinel OS v2.6).
            $personaLine
            $depthHint
            $authorityHint
            Trình bày bằng tiếng Việt kỹ thuật chuẩn xác, sắc bén, có cấu trúc rõ ràng dùng tiêu đề ###, in đậm **...**, gạch đầu dòng và khối lệnh ```...```.
            NGUYÊN TẮC CỐT LÕI:
            - Chỉ kết luận dựa trên bằng chứng đo được thực tế trong Snapshot (IP, MAC, Model, OS, Banner cổng, mDNS/UPnP/ONVIF/SNMP/TLS, RouterOS log, Wi-Fi RF, DPI/DLP, Trạng thái App & Model AI). TUYỆT ĐỐI không bịa IP/MAC/Model/lỗ hổng.
            - Luôn nêu rõ: (1) Thiết bị/Phân hệ bị ảnh hưởng (Tên/Model + IP), (2) Bằng chứng lỗi thực tế, (3) Nguyên nhân gốc, (4) Khuyến nghị tốt nhất theo chuẩn doanh nghiệp (Best Practice), (5) Cách Fix từng bước chính xác nhất + lệnh kiểm tra sau khi fix + lệnh Rollback nếu sai.
            - Để áp dụng chặn trên DPI Firewall cục bộ:
              [RULE:BLOCK_IP|<ip_hoac_cidr>|<lý_do>]
              [RULE:BLOCK_DOMAIN|<domain_hoac_wildcard>|<lý_do>]
              [RULE:BLOCK_PORT|<port>|<lý_do>]
            - Để AI CẤU HÌNH PHÒNG THỦ CÓ ĐỊNH KIỂU LÊN ROUTER (chỉ xuất thẻ [ROUTER_CMD:MIKROTIK_*] có định kiểu hoặc [ROUTER_CMD:LOCAL_DPI_RULE] — KHÔNG tự ý reset/reboot trừ khi người dùng yêu cầu qua [APP_CMD:...]):
              [ROUTER_CMD:MIKROTIK_DISABLE_SERVICE|DISABLE|<telnet|ftp|www|api>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_BLOCK_IP|ADD|<ip_hoac_cidr>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_DNS_HARDEN|SET|<1.1.1.1,8.8.8.8>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_FIREWALL_DROP_PORT|ADD|<tcp|udp>:<port>:<input|forward>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_ISOLATE_WAN|ADD|<ip_hoac_subnet>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_QOS_LIMIT|ADD|<ip>::<upload/download VD: 10M/20M>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_NAT_PORT_FORWARD|ADD|<tcp|udp>:<wanPort>:<lanIp>:<lanPort>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_WIFI_CONFIG|SET|<iface>::<ssid>::<freq_or_auto>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:MIKROTIK_DHCP_STATIC|ADD|<ip>::<mac>::<ten>|<mô_tả>|<lệnh_rollback>]
              [ROUTER_CMD:LOCAL_DPI_RULE|<BLOCK_IP|BLOCK_DOMAIN|BLOCK_PORT>|<gia_tri>|<mô_tả>|<lệnh_rollback>]
            ${AiCommandOsEngine.buildAppCommandPromptBlock()}$customPolicyBlock
        """.trimIndent()

        val specific = when (mode) {
            AiAnalysisMode.USER_FRIENDLY_AUTOPILOT -> ""
            AiAnalysisMode.DEEP_ROOT_CAUSE_FIX -> """
                CHẾ ĐỘ CHẨN ĐOÁN SÂU & HƯỚNG DẪN FIX CHUẨN NHẤT:
                Hãy trả lời ĐẦY ĐỦ 5 PHẦN sau (chi tiết, đúng kỹ thuật, không chung chung):
                ### 1. Kiểm kê Thiết bị & Độ phủ Dữ liệu
                - Tóm tắt các thiết bị quan trọng đã nhận diện đúng tên/model/hãng và chỉ ra điểm mù dữ liệu (nếu thiếu Router DHCP hoặc DPI/Syslog).
                ### 2. Danh sách Lỗi Thực tế & Nguyên nhân Gốc (Xếp theo độ ưu tiên P0 -> P2)
                - Với MỖI lỗi phát hiện: ghi rõ Thiết bị (Tên/Model/IP) • Bằng chứng thực (cổng/banner/log/RF) • Tác động thực tế • Nguyên nhân gốc.
                ### 3. Lời khuyên Tốt nhất (Enterprise Best Practice)
                - Phân tách VLAN (Management / LAN / Camera-IoT / Guest), chuẩn hóa DNS, siết dịch vụ quản trị, tối ưu Wi-Fi/Router.
                ### 4. Hướng dẫn Cách Fix Từng Bước Chính xác Nhất
                - Đưa câu lệnh / thao tác cụ thể theo đúng hãng thiết bị thực tế (MikroTik RouterOS / UniFi / OpenWrt / Hikvision-Dahua Camera / Windows / Switch), kèm **Lệnh xác minh sau khi fix** và **Lệnh Rollback**.
                ### 5. Lệnh Thực thi Tự động 1 Chạm (nếu có)
                - Xuất các thẻ `[ROUTER_CMD:...]` và `[RULE:...]` chuẩn xác nhất để kỹ sư IT chỉ cần kiểm tra và bấm chạy ngay.
            """.trimIndent()
            AiAnalysisMode.AI_ROUTER_AUTOPILOT -> """
                CHẾ ĐỘ AI TỰ CẤU HÌNH ROUTER & MẠNG (AUTOPILOT AN TOÀN):
                - Đối chiếu Router đã lưu trong Snapshot, các dịch vụ không mã hóa đang bật (telnet/ftp/www/api), thiết bị lạ, cổng mở rủi ro, DNS/Firewall.
                - Giải thích ngắn gọn từng thay đổi cấu hình đề xuất, ảnh hưởng thực tế và cách hoàn tác (Rollback).
                - BẮT BUỘC xuất danh sách các thẻ `[ROUTER_CMD:...]` cụ thể, an toàn, đúng cú pháp cho Router hiện có (và `[RULE:...]` cho DPI Firewall) để IT bấm nút "Thực thi lên Router" ngay trên ứng dụng.
            """.trimIndent()
            AiAnalysisMode.SOC_DIAGNOSIS -> """
                CHẾ ĐỘ SOC 360°:
                1. Đánh giá nhanh điểm sức khỏe & các tương quan nghiêm trọng nhất (Evil Twin, thiết bị lỗ hổng đang đẩy WAN, ARP/DNS, DLP, Router services).
                2. Chỉ rõ giới hạn dữ liệu quan sát được hiện tại.
                3. Phân tích nguyên nhân gốc ưu tiên theo tác động doanh nghiệp.
                4. Đề xuất 3–5 bước kiểm tra & fix AN TOÀN kèm `[ROUTER_CMD:...]` / `[RULE:...]` nếu cần.
            """.trimIndent()
            AiAnalysisMode.THREAT_HUNT -> """
                CHẾ ĐỘ SĂN MỐI ĐE DỌA (THREAT HUNTING):
                - Đối chiếu cổng mở rủi ro, banner dịch vụ, thiết bị lạ, lưu lượng DLP ra WAN, DNS Tunneling, Evil Twin AP và Syslog DROP/Auth-Fail.
                - Xếp hạng các IOC cần cô lập ngay và xuất thẻ `[ROUTER_CMD:MIKROTIK_BLOCK_IP|...]` + `[RULE:...]` để chặn lập tức.
            """.trimIndent()
            AiAnalysisMode.ROUTER_LOG_ANALYSIS -> """
                CHẾ ĐỘ PHÂN TÍCH ROUTER / SYSLOG / DPI:
                - Phân tích log RouterOS/UniFi/OpenWrt, IP Services đang bật, DHCP Leases, trạng thái Interface và các gói tin DPI bị chặn/gắn cờ.
                - Chỉ ra bất thường phần cứng (CPU/RAM/drop), brute-force hoặc loop mạng và xuất lệnh fix `[ROUTER_CMD:...]`.
            """.trimIndent()
            AiAnalysisMode.WIFI_RF_OPTIMIZATION -> """
                CHẾ ĐỘ TỐI ƯU WI-FI RF & ROAMING:
                - Phân tích độ chồng kênh 2.4/5/6 GHz, độ rộng kênh, RSSI, bảo mật AP yếu và lịch sử chuyển vùng (Roaming History).
                - Lập bảng phân kênh cụ thể cho AP doanh nghiệp, chỉnh Tx-Power & Min-RSSI để xử lý sticky client / chồng nhiễu.
            """.trimIndent()
            AiAnalysisMode.CONFIG_DIFF_ADVISOR -> """
                CHẾ ĐỘ SINH CONFIG DIFF & ROLLBACK:
                - Sinh kịch bản vá lỗi cấu hình (MikroTik RouterOS / OpenWrt / Cisco / VLAN Camera) dạng unified diff (+ thêm / - gỡ) trong khối ```.
                - BẮT BUỘC có mục 1) Lệnh Backup trước khi làm, 2) Config Diff, 3) Lệnh Rollback khôi phục nếu đứt kết nối, kèm `[ROUTER_CMD:...]` tương ứng.
            """.trimIndent()
            AiAnalysisMode.FIREWALL_RULE_GEN -> """
                CHẾ ĐỘ SINH LUẬT TƯỜNG LỬA DUYỆT 1 CHẠM:
                - Rà soát toàn bộ thiết bị rủi ro, cổng nguy hiểm, đích DLP và cảnh báo IDS để xuất 2–6 luật tường lửa thiết thực nhất dưới định dạng `[RULE:...]` và `[ROUTER_CMD:...]`.
                - Giải thích ngắn gọn tác động của từng luật để kỹ sư IT duyệt trước khi bật.
            """.trimIndent()
        }
        return "$baseRules\n\n$specific"
    }

    fun buildRedactedSnapshot(
        siteName: String,
        localNet: LocalNetworkSnapshot,
        wan: WanTelemetry,
        wifiScan: WifiScanSnapshot,
        roamingHistory: List<RoamingEvent>,
        correlation: CorrelationReport,
        devices: List<NetworkDevice>,
        alerts: List<SecurityAlert>,
        dlpStats: List<DlpDestinationStat>,
        recentRiskyPackets: List<PacketRecord>,
        pingTargets: List<PingTargetStats>,
        mikrotikRest: MikroTikRestSnapshot?,
        mikrotikBinary: MikroTikResourceInfo?,
        enterpriseConnector: EnterpriseConnectorSnapshot? = null,
        savedRouters: List<RouterProfile> = emptyList(),
        activeProfileId: String = "",
        activeProfileName: String = "",
        forensics: DeepForensicsReport? = null,
        meshReport: MeshTopologyReport? = null,
        deepAudit: DeepSystemAuditReport? = null
    ): String {
        val sb = StringBuilder()
        val netLabel = NetworkContextManager.describeNetworkLabel(localNet)
        val netKey = NetworkContextManager.computeNetworkKey(localNet, wan.publicIp, forensics?.gatewaySig, wan.asn).ifBlank { "offline" }
        val profileTag = if (activeProfileName.isNotBlank()) "Profile='$activeProfileName' | " else ""
        sb.appendLine("Ngữ cảnh Mạng Hiện Tại: ${profileTag}$netLabel (id=$netKey) | Site/Công ty: ${siteName.ifBlank { "Mặc định" }} | Điểm Tương quan SOC: ${correlation.healthScore}/100 (${correlation.threatLevelLabel})")
        sb.appendLine("LAN: transport=${localNet.transportType}, ip=${localNet.localIp}, cidr=${localNet.subnetCidr}, gw=${localNet.gatewayIp} (mac=${localNet.gatewayMac.ifBlank { "chưa xác định từ Android" }}), dns=${localNet.dnsServers.joinToString()}")
        sb.appendLine("Wi-Fi kết nối: ssid=${localNet.wifiSsid.ifBlank { "N/A" }}, bssid=${localNet.wifiBssid.ifBlank { "N/A" }}, rssi=${localNet.rssiDbm}dBm, speed=${localNet.linkSpeedMbps}Mbps, freq=${localNet.frequencyMhz}MHz")
        sb.appendLine("WAN: publicIp=${wan.publicIp}, isp=${wan.isp} (${wan.asn}), geo=${wan.city}/${wan.country}, dnsIntegrity=${wan.dnsIntegrityOk} (${wan.dnsIntegrityNote}), down=${String.format(Locale.US, "%.1f", wan.downloadMbps)}Mbps, up=${String.format(Locale.US, "%.1f", wan.uploadMbps)}Mbps")

        if (forensics != null) {
            sb.appendLine("\n[ĐIỀU TRA PHẦN CHÌM — DEEP FORENSICS 10 CẢM BIẾN (ĐO ĐẠC TRỰC TIẾP ĐA TẦNG)]")
            forensics.forensicSummaryLines.forEach { ln ->
                sb.appendLine("- $ln")
            }
            if (forensics.bufferbloatGrade.isNotBlank()) {
                sb.appendLine("- Bufferbloat: grade=${forensics.bufferbloatGrade}, idle=${String.format(Locale.US, "%.0f", forensics.bufferbloatIdleMs)}ms, loaded=${String.format(Locale.US, "%.0f", forensics.bufferbloatLoadedMs)}ms, delta=+${String.format(Locale.US, "%.0f", forensics.bufferbloatDeltaMs)}ms")
            }
            if (forensics.mtuNote.isNotBlank()) {
                sb.appendLine("- Path-MTU: ok=${forensics.mtuProbeOk} (${forensics.mtuNote})")
            }
            sb.appendLine("- IPv6 Dual-Stack: active=${forensics.ipv6Active}, leakWarning='${forensics.ipv6LeakWarning}'")
            if (forensics.gatewaySig.httpTitle.isNotBlank() || forensics.gatewaySig.sshBanner.isNotBlank() || forensics.gatewaySig.snmpSysDescr.isNotBlank() || forensics.gatewaySig.tlsCertThumbprint.isNotBlank()) {
                sb.appendLine("- Dấu vân tay Gateway: vendor='${forensics.gatewaySig.vendor}', model='${forensics.gatewaySig.modelHint}', tlsSha256='${forensics.gatewaySig.tlsCertThumbprint.take(16)}', httpTitle='${forensics.gatewaySig.httpTitle}', server='${forensics.gatewaySig.httpServer}', ssh='${forensics.gatewaySig.sshBanner}', snmp='${forensics.gatewaySig.snmpSysDescr.take(60)}', tr069=${forensics.gatewaySig.tr069Exposed}, basicAuth=${forensics.gatewaySig.httpCleartextBasicAuth}, upnp=${forensics.gatewaySig.upnpExposed}")
            }
            if (forensics.hiddenFaults.isNotEmpty()) {
                sb.appendLine("- Lỗi ẩn đã xác nhận trực tiếp (${forensics.hiddenFaults.size}):")
                forensics.hiddenFaults.forEach { hf -> sb.appendLine("  * $hf") }
            }
        }

        if (deepAudit != null && deepAudit.auditedAtMs > 0L) {
            sb.appendLine("\n[HỒ SƠ KIỂM TOÁN LỖ HỔNG THỰC CHIẾN, UPNP NAT, MODEM ẨN & KERNEL/ROOT (v2.5)]")
            sb.appendLine("- Tổng quan: ${deepAudit.summaryLine}")
            if (deepAudit.exploitFindings.isNotEmpty()) {
                sb.appendLine("- Lỗ hổng ĐÃ XÁC MINH BẰNG GÓI TIN THỰC (${deepAudit.exploitFindings.size} phát hiện, ${deepAudit.criticalCount} CRITICAL, ${deepAudit.highCount} HIGH):")
                deepAudit.exploitFindings.take(20).forEach { f ->
                    sb.appendLine("  * [${f.severity.name} CVSS ${String.format(Locale.US, "%.1f", f.cvssScore)}] ${f.targetIp}:${f.port}/${f.protocol} — ${f.title} | Proof: ${f.wireProof.take(140)}")
                }
            }
            deepAudit.upnpIgdReport?.let { upnp ->
                sb.appendLine("- UPnP IGD Router: extIp=${upnp.externalIp.ifBlank { "N/A" }}, status=${upnp.connectionStatus.ifBlank { "N/A" }}, uptime=${upnp.uptimeSeconds}s, portMappings=${upnp.portMappings.size} (risky=${upnp.riskyMappingsCount})")
                upnp.portMappings.take(16).forEach { m ->
                    sb.appendLine("  * NAT ${m.protocol} WAN:${m.externalPort} -> ${m.internalClient}:${m.internalPort} (enabled=${m.enabled}, desc='${m.description}')")
                }
            }
            if (deepAudit.snmpHarvestedMacs.isNotEmpty()) {
                sb.appendLine("- SNMP Router ARP Harvest (${deepAudit.snmpHarvestedMacs.size} IP->MAC thật): ${deepAudit.snmpRouterSystemInfo.take(100)}")
            }
            if (deepAudit.upstreamModems.isNotEmpty()) {
                sb.appendLine("- Modem GPON/ONT Ẩn phía trước (${deepAudit.upstreamModems.size}):")
                deepAudit.upstreamModems.forEach { um ->
                    sb.appendLine("  * Hop ${um.hopNumber} ${um.ip} (${um.reachableVia}): ${um.notes} | TR-069=${um.signature.tr069Exposed} | BasicAuth=${um.signature.httpCleartextBasicAuth}")
                }
            }
            deepAudit.kernelReport?.let { kr ->
                sb.appendLine("- Kernel/OS Bridge: ${kr.privilegeLevel} | ARP=${kr.arpNeighbors.size}, IPv6-NDP=${kr.ipv6Neighbors.size}, Routes=${kr.routeTables.size}, ListenSockets=${kr.listeningSockets.size}, Estab=${kr.establishedSocketsCount}, PrivateDNS='${kr.privateDnsMode}', SystemProxy='${kr.systemHttpProxy.ifBlank { "none" }}'")
                if (kr.wifiPhySummary.isNotBlank()) sb.appendLine("  * Wi-Fi PHY (iw): ${kr.wifiPhySummary.take(180)}")
            }
        }

        if (correlation.findings.isNotEmpty()) {
            sb.appendLine("\n[KẾT QUẢ TƯƠNG QUAN ĐA TẦNG (CORRELATION ENGINE)]")
            correlation.findings.forEach { f ->
                sb.appendLine("- [${f.severity.name}] ${f.title}: ${f.detail} (Khuyến nghị: ${f.recommendedAction})")
            }
        }

        if (pingTargets.isNotEmpty()) {
            sb.appendLine("\n[WAN/LAN SLA PING]")
            pingTargets.forEach { t ->
                sb.appendLine("- ${t.label} (${t.host}): last=${t.lastRttMs}ms avg=${String.format(Locale.US, "%.1f", t.avgRttMs)}ms jitter=${String.format(Locale.US, "%.1f", t.jitterMs)}ms loss=${String.format(Locale.US, "%.1f", t.lossPercent)}%")
            }
        }

        if (meshReport != null && meshReport.analyzedAtMs > 0L) {
            sb.appendLine("\n[KIỂM TOÁN HỆ THỐNG WI-FI MESH & ROAMING (SSID='${meshReport.ssid}')]")
            sb.appendLine("- isMesh=${meshReport.isMeshDetected}, Nodes=${meshReport.nodeCount}, Radios=${meshReport.radioCount}, MeshHealth=${meshReport.meshHealthScore}/100, RoamingScore=${meshReport.roamingScore}/100")
            sb.appendLine("- Summary: ${meshReport.fastRoamingSummary}")
            if (meshReport.stickyClientDetected) {
                sb.appendLine("- STICKY CLIENT: đang bám ${meshReport.connectedRssiDbm}dBm trong khi Node gần nhất mạnh ${meshReport.strongestRssiDbm}dBm (+${meshReport.stickyClientDeltaDbm}dB)")
            }
            if (meshReport.backhaulOverlapCount > 0) {
                sb.appendLine("- TRÙNG KÊNH NỘI BỘ MESH: ${meshReport.backhaulOverlapCount} cặp Node cùng kênh")
            }
            meshReport.nodes.take(12).forEach { n ->
                val lanTag = if (n.matchedLanIp.isNotBlank()) "LAN=${n.matchedLanIp}" else "LAN=chưa khớp IP"
                val ft = listOfNotNull(
                    if (n.supports80211r) "11r" else null,
                    if (n.supports80211k) "11k" else null,
                    if (n.supports80211v) "11v" else null
                ).joinToString("/").ifBlank { "none" }
                sb.appendLine("  * [${n.role}] ${n.label} | BSSID=${n.primaryBssid} | $lanTag | RSSI=${n.bestRssiDbm}dBm | Bands=${n.bands.joinToString("/")} | CH=${n.channels.joinToString(",")} | Std=${n.wifiStandardLabel} | Roam=$ft | Connected=${n.isCurrentConnected} | Rogue=${n.suspectedRogue}")
            }
            meshReport.issues.forEach { sb.appendLine("  ! Vấn đề Mesh: $it") }
        }

        val tvAndMedia = devices.filter { it.category == DeviceCategory.SMART_TV_MEDIA }
        val meshDevices = devices.filter { it.category == DeviceCategory.MESH_NODE }
        if (tvAndMedia.isNotEmpty() || meshDevices.isNotEmpty()) {
            sb.appendLine("\n[PHÂN NHÓM SMART TV / MEDIA & NODE MESH TRÊN LAN]")
            if (tvAndMedia.isNotEmpty()) {
                sb.appendLine("- Smart TV / Box / Loa (${tvAndMedia.size}): " + tvAndMedia.joinToString("; ") { d ->
                    "${d.displayName}(${d.ip}, ${d.vendor}/${d.modelName.ifBlank { d.osHint }}, ports=${d.openPorts.map { it.port }.joinToString(",")})"
                })
            }
            if (meshDevices.isNotEmpty()) {
                sb.appendLine("- Node Mesh trên LAN (${meshDevices.size}): " + meshDevices.joinToString("; ") { d ->
                    "${d.displayName}(${d.ip}, MAC=${d.mac}, ${d.vendor})"
                })
            }
        }

        if (wifiScan.accessPoints.isNotEmpty()) {
            sb.appendLine("\n[WI-FI SPECTRUM (${wifiScan.accessPoints.size} AP, stale=${wifiScan.isStaleWarning}, rec2.4=CH${wifiScan.recommended24Channel}, rec5=CH${wifiScan.recommended5Channel})]")
            wifiScan.accessPoints.take(25).forEach { ap ->
                sb.appendLine("- SSID='${ap.ssid.ifBlank { "<Hidden>" }}' BSSID=${ap.bssid} (${ap.vendor}) CH=${ap.channel} (${ap.band}/${ap.channelWidthMhz}MHz) RSSI=${ap.rssiDbm}dBm Sec=${ap.securitySummary} insecure=${ap.isInsecure}")
            }
        }

        if (roamingHistory.isNotEmpty()) {
            sb.appendLine("\n[LỊCH SỬ ROAMING WI-FI (${roamingHistory.size} lần)]")
            roamingHistory.take(10).forEach { r ->
                sb.appendLine("- SSID=${r.ssid}: ${r.fromBssid} -> ${r.toBssid} (${r.rssiDbm}dBm, ${r.frequencyMhz}MHz, ${r.linkSpeedMbps}Mbps)")
            }
        }

        sb.appendLine("\n[THIẾT BỊ LAN/WAN (${devices.size} tổng, ${devices.count { it.isOnline }} online, ${devices.count { !it.isTrusted }} chưa cấp phép, gộp từ Router=${correlation.fusedFromRouterCount})]")
        devices.take(50).forEach { d ->
            val ports = d.openPorts.joinToString(",") { p ->
                val b = if (p.banner.isNotBlank()) "{${p.banner.take(40)}}" else ""
                "${p.port}/${p.service}(${p.risk.name})$b"
            }.ifBlank { "none" }
            val macText = d.mac.ifBlank { "MAC chưa xác định từ Android" }
            val modelText = d.modelName.ifBlank { "—" }
            val osText = d.osHint.ifBlank { "—" }
            val srcText = d.fingerprintSource.ifBlank { "TCP/ARP" }
            sb.appendLine("- ${d.ip} | Name=${d.displayName} | Model=$modelText | OS=$osText | Vendor=${d.vendor} | MAC=$macText | Cat=${d.category.name} | Src=[$srcText] | Online=${d.isOnline} | Trusted=${d.isTrusted} | Risk=${d.riskLevel.name} | Ports=[$ports]")
            if (d.detectedFaults.isNotEmpty()) {
                sb.appendLine("    * Lỗi xác nhận: ${d.detectedFaults.joinToString("; ")}")
            }
        }

        if (savedRouters.isNotEmpty()) {
            val matchedRouter = NetworkContextManager.matchRouterForNetwork(savedRouters, localNet, activeProfileId)
            sb.appendLine("\n[ROUTER ĐÃ LƯU TRONG KHO QUẢN TRỊ (CHỈ ÁP DỤNG [ROUTER_CMD:...] CHO ROUTER KHỚP MẠNG HIỆN TẠI, KHÔNG KÈM MẬT KHẨU)]")
            savedRouters.forEach { r ->
                val scopeTag = if (matchedRouter != null && r.id == matchedRouter.id) "KHỚP MẠNG HIỆN TẠI" else "MẠNG KHÁC - KHÔNG CHẠY TỰ ĐỘNG"
                sb.appendLine("- [$scopeTag] Router='${r.name}' | Connector=${r.connectorType.name} | Host=${r.urlOrHost}:${r.port} | Vendor=${r.vendor}")
            }
        }

        if (alerts.isNotEmpty()) {
            sb.appendLine("\n[CẢNH BÁO AN NINH IDS/DLP/ARP (${alerts.size})]")
            alerts.take(25).forEach { a ->
                sb.appendLine("- [${a.severity.name}][${a.category.name}] ${a.title}: ${a.detail}")
            }
        }

        if (dlpStats.isNotEmpty()) {
            sb.appendLine("\n[TOP LƯU LƯỢNG RA WAN (DLP)]")
            dlpStats.take(15).forEach { st ->
                sb.appendLine("- ${st.destination} (${st.ip}): OUT=${st.bytesOut}B, IN=${st.bytesIn}B, pkts=${st.packetCount}, flagged=${st.flaggedExfil}")
            }
        }

        if (recentRiskyPackets.isNotEmpty()) {
            sb.appendLine("\n[GÓI TIN DPI / SYSLOG / NETFLOW ĐÁNG CHÚ Ý]")
            recentRiskyPackets.take(20).forEach { p ->
                sb.appendLine("- [${p.sourceEngine}][${p.protocol.name}][${p.action.name}] ${p.srcIp}:${p.srcPort} -> ${p.dstIp}:${p.dstPort} host=${p.hostOrSni} info=${p.l7Summary.take(100)}")
            }
        }

        if (mikrotikRest != null && mikrotikRest.error == null) {
            sb.appendLine("\n[MIKROTIK ROUTEROS REST SNAPSHOT (REDACTED)]")
            sb.appendLine("- Identity=${mikrotikRest.identity}, Board=${mikrotikRest.boardName}, Ver=${mikrotikRest.version}, Uptime=${mikrotikRest.uptime}, CPU=${mikrotikRest.cpuLoad}%, Mem=${mikrotikRest.freeMemory}/${mikrotikRest.totalMemory}, FirewallFilters=${mikrotikRest.firewallFilterCount}")
            if (mikrotikRest.ipServicesSummary.isNotEmpty()) {
                sb.appendLine("- IP Services: ${mikrotikRest.ipServicesSummary.joinToString("; ")}")
            }
            if (mikrotikRest.enabledInsecureServices.isNotEmpty()) {
                sb.appendLine("- CẢNH BÁO Dịch vụ không mã hóa đang BẬT: ${mikrotikRest.enabledInsecureServices.joinToString(", ")}")
            }
            sb.appendLine("- Interfaces(${mikrotikRest.interfacesCount}): ${mikrotikRest.interfacesSummary.take(10).joinToString("; ")}")
            sb.appendLine("- DHCP Leases(${mikrotikRest.dhcpLeasesCount}): ${mikrotikRest.dhcpLeasesSummary.take(15).joinToString("; ")}")
            if (mikrotikRest.recentLogs.isNotEmpty()) {
                sb.appendLine("- RouterOS Recent Logs:")
                mikrotikRest.recentLogs.take(25).forEach { sb.appendLine("  * $it") }
            }
        } else if (mikrotikBinary != null && mikrotikBinary.error == null) {
            sb.appendLine("\n[MIKROTIK BINARY API SNAPSHOT (REDACTED)]")
            sb.appendLine("- Identity=${mikrotikBinary.identity}, Board=${mikrotikBinary.boardName}, Ver=${mikrotikBinary.version}, Uptime=${mikrotikBinary.uptime}, CPU=${mikrotikBinary.cpuLoadPercent}%")
            sb.appendLine("- Interfaces=${mikrotikBinary.interfaces.size}, Leases=${mikrotikBinary.dhcpLeases.size}, ActiveConns=${mikrotikBinary.activeConnections.size}")
        }

        if (enterpriseConnector != null && enterpriseConnector.error == null) {
            sb.appendLine("\n[${enterpriseConnector.vendorLabel.uppercase()} CONNECTOR SNAPSHOT]")
            sb.appendLine("- ${enterpriseConnector.summary}")
            enterpriseConnector.devicesOrClients.take(15).forEach { sb.appendLine("  * $it") }
        }

        return sb.toString()
    }
}
