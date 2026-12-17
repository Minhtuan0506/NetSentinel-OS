package com.lanwan.sentinel.engine.soc

import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.model.AutomationPlaybook
import com.lanwan.sentinel.model.FirewallRule
import com.lanwan.sentinel.model.PlaybookActionType
import com.lanwan.sentinel.model.PlaybookRunRecord
import com.lanwan.sentinel.model.PlaybookTriggerType
import com.lanwan.sentinel.model.RuleType
import com.lanwan.sentinel.model.ShieldPackId
import com.lanwan.sentinel.model.VpnInspectionMode
import java.util.UUID

/**
 * Proactive Fail-Closed Automation Playbook Engine (v3.0.0).
 *
 * Product & Safety Invariants:
 * - Seeds 5 presets per profile: 2 default-ON (`DNS_OR_PROXY_HIJACK`, `WAN_LATENCY_DRIFT`)
 *   and 3 default-OFF (`ROGUE_DEVICE_OFF_HOURS`, `C2_OR_SCAN_BURST`, `MESH_OR_AUDIT_CRITICAL`).
 * - Background VPN Respect Rule: when VPN is manually OFF (or in `DNS_GUARD` while `FULL_DPI`/PCAP
 *   is required), NEVER silently starts/restarts VPN; instead sets `needsVpnPrompt = true` so
 *   Watchdog persists rules/packs and notifies the user with a 1-tap activation prompt.
 * - Structural Fail-Closed: only executes [PlaybookActionType] (SAFE/MODERATE reversible actions).
 * - Profile-scoped 1-tap Undo: [buildUndoPlan] refuses mismatched `profileId` or already-undone runs.
 */
object AutomationPlaybookEngine {

    data class PlaybookEvent(
        val profileId: String,
        val triggerType: PlaybookTriggerType,
        val targetIp: String = "",
        val targetDomain: String = "",
        val summary: String = ""
    )

    data class PlaybookDecision(
        val playbook: AutomationPlaybook,
        val actionType: PlaybookActionType,
        val ttlMinutes: Int,
        val needsVpnPrompt: Boolean,
        val needsFullDpiUpgrade: Boolean,
        val suggestedRule: FirewallRule? = null,
        val enablePack: ShieldPackId? = null,
        val notificationTitle: String,
        val notificationBody: String
    )

    data class PlaybookUndoPlan(
        val runId: String,
        val profileId: String,
        val removeRuleId: String? = null,
        val disablePackId: ShieldPackId? = null,
        val stopPcap: Boolean = false
    )

    fun defaultPresets(profileId: String): List<AutomationPlaybook> = listOf(
        AutomationPlaybook(
            id = "pb-dns-proxy-hijack",
            profileId = profileId,
            name = "Chống chiếm quyền DNS / Proxy MITM",
            description = "Tự động kiểm tra sâu và cảnh báo khẩn cấp khi phát hiện DNS hijack hoặc proxy MITM bất thường.",
            enabled = true,
            triggerType = PlaybookTriggerType.DNS_OR_PROXY_HIJACK,
            actionType = PlaybookActionType.TARGETED_DEEP_AUDIT,
            ttlMinutes = 60,
            cooldownMinutes = 15
        ),
        AutomationPlaybook(
            id = "pb-wan-latency-drift",
            profileId = profileId,
            name = "Cảnh báo suy hao mạng WAN kéo dài",
            description = "Tự động chẩn đoán nguyên nhân khi độ trễ WAN tăng vượt 2.5σ trong 3 chu kỳ liên tiếp.",
            enabled = true,
            triggerType = PlaybookTriggerType.WAN_LATENCY_DRIFT,
            thresholdParams = mapOf("sigma" to "2.5", "consecutiveTicks" to "3"),
            actionType = PlaybookActionType.TARGETED_DEEP_AUDIT,
            ttlMinutes = 60,
            cooldownMinutes = 30
        ),
        AutomationPlaybook(
            id = "pb-rogue-off-hours",
            profileId = profileId,
            name = "Cách ly thiết bị lạ giờ khuya",
            description = "Tạm cách ly trên DPI Firewall trong 60 phút nếu thiết bị lạ xuất hiện từ 00:00–05:30.",
            enabled = false,
            triggerType = PlaybookTriggerType.ROGUE_DEVICE_OFF_HOURS,
            thresholdParams = mapOf("startHour" to "0", "endHour" to "5", "endMinute" to "30"),
            actionType = PlaybookActionType.TEMP_DPI_QUARANTINE_TTL,
            ttlMinutes = 60,
            cooldownMinutes = 30
        ),
        AutomationPlaybook(
            id = "pb-c2-scan-pcap",
            profileId = profileId,
            name = "Tự quay PCAP chứng cứ khi có quét cổng / C2",
            description = "Tự động ghi gói tin .pcap trong 60 giây khi phát hiện quét ngang hoặc dấu hiệu C2.",
            enabled = false,
            triggerType = PlaybookTriggerType.C2_OR_SCAN_BURST,
            actionType = PlaybookActionType.TIMED_PCAP_60S,
            ttlMinutes = 1,
            cooldownMinutes = 15
        ),
        AutomationPlaybook(
            id = "pb-audit-critical-shield",
            profileId = profileId,
            name = "Tự bật Khiên Mã độc khi phát hiện lỗ hổng Critical",
            description = "Tự động bật gói Khiên Mã độc & C2 khi kiểm toán phát hiện lỗ hổng nghiêm trọng.",
            enabled = false,
            triggerType = PlaybookTriggerType.MESH_OR_AUDIT_CRITICAL,
            actionType = PlaybookActionType.SHIELD_PACK_ENABLE,
            actionParams = mapOf("packId" to ShieldPackId.MALWARE_C2.name),
            ttlMinutes = 60,
            cooldownMinutes = 30
        )
    )

    fun targetKeyFor(event: PlaybookEvent): String =
        event.targetIp.trim().lowercase().ifBlank { event.targetDomain.trim().lowercase() }.ifBlank { "__global__" }

    fun recordTargetTrigger(
        targetCooldowns: MutableMap<Pair<String, String>, Long>,
        playbookId: String,
        event: PlaybookEvent,
        nowMs: Long = System.currentTimeMillis()
    ) {
        targetCooldowns[playbookId to targetKeyFor(event)] = nowMs
    }

    fun evaluate(
        playbooks: List<AutomationPlaybook>,
        event: PlaybookEvent,
        vpnActive: Boolean,
        vpnMode: VpnInspectionMode,
        nowMs: Long = System.currentTimeMillis(),
        perTargetLastTriggeredMs: Map<Pair<String, String>, Long>? = null
    ): List<PlaybookDecision> {
        val decisions = mutableListOf<PlaybookDecision>()
        val targetKey = targetKeyFor(event)
        for (pb in playbooks) {
            if (!pb.enabled) continue
            if (pb.triggerType != event.triggerType) continue
            if (pb.profileId.isNotBlank() && event.profileId.isNotBlank() && pb.profileId != event.profileId) {
                continue
            }
            val cooldownMs = pb.cooldownMinutes.coerceAtLeast(0).toLong() * 60_000L
            val effectiveLastTriggeredMs = if (perTargetLastTriggeredMs != null) {
                perTargetLastTriggeredMs[pb.id to targetKey] ?: 0L
            } else {
                pb.lastTriggeredMs
            }
            if (effectiveLastTriggeredMs > 0L && cooldownMs > 0L) {
                val elapsed = nowMs - effectiveLastTriggeredMs
                if (elapsed in 0L until cooldownMs) continue
            }

            val safeTtl = pb.ttlMinutes.coerceIn(1, 1440)
            val scopedProfile = event.profileId.ifBlank { pb.profileId }
            val cleanIp = event.targetIp.trim()
            val cleanDomain = event.targetDomain.trim()

            when (pb.actionType) {
                PlaybookActionType.TEMP_DPI_QUARANTINE_TTL -> {
                    val rule = when {
                        cleanIp.isNotBlank() && SentinelRepository.isValidFirewallRuleValue(RuleType.BLOCK_IP, cleanIp) ->
                            FirewallRule(
                                id = "pb-rule-${UUID.randomUUID().toString().take(8)}",
                                type = RuleType.BLOCK_IP,
                                value = cleanIp,
                                enabled = true,
                                description = "[Playbook] Tạm cách ly ${pb.name}: $cleanIp",
                                createdAtMs = nowMs,
                                profileId = scopedProfile,
                                origin = "PLAYBOOK",
                                expiresAtEpochMs = nowMs + safeTtl.toLong() * 60_000L
                            )
                        cleanDomain.isNotBlank() && SentinelRepository.isValidFirewallRuleValue(RuleType.BLOCK_DOMAIN, cleanDomain) ->
                            FirewallRule(
                                id = "pb-rule-${UUID.randomUUID().toString().take(8)}",
                                type = RuleType.BLOCK_DOMAIN,
                                value = cleanDomain,
                                enabled = true,
                                description = "[Playbook] Tạm chặn ${pb.name}: $cleanDomain",
                                createdAtMs = nowMs,
                                profileId = scopedProfile,
                                origin = "PLAYBOOK",
                                expiresAtEpochMs = nowMs + safeTtl.toLong() * 60_000L
                            )
                        else -> null
                    }
                    if (rule == null) continue
                    val needsUpgrade = vpnMode != VpnInspectionMode.FULL_DPI && rule.type != RuleType.BLOCK_DOMAIN
                    val needsPrompt = !vpnActive || needsUpgrade
                    val vpnHint = when {
                        !vpnActive -> " Đã lưu luật cách ly ${safeTtl}p — chạm để bật Lá chắn VPN DPI bảo vệ ngay."
                        needsUpgrade -> " Đang ở chế độ DNS Guard — chạm để nâng lên Full DPI nhằm thực thi chặn IP."
                        else -> " Đã tự động cách ly ${rule.value} trong ${safeTtl} phút."
                    }
                    decisions += PlaybookDecision(
                        playbook = pb,
                        actionType = pb.actionType,
                        ttlMinutes = safeTtl,
                        needsVpnPrompt = needsPrompt,
                        needsFullDpiUpgrade = needsUpgrade,
                        suggestedRule = rule,
                        notificationTitle = "Playbook: ${pb.name}",
                        notificationBody = (event.summary.ifBlank { "Phát hiện ${event.triggerType.name}" } + vpnHint).trim()
                    )
                }

                PlaybookActionType.TIMED_PCAP_60S -> {
                    val needsUpgrade = vpnMode != VpnInspectionMode.FULL_DPI
                    val needsPrompt = !vpnActive || needsUpgrade
                    val vpnHint = when {
                        !vpnActive -> " Lá chắn VPN đang tắt — chạm để bật Full DPI và quay gói tin chứng cứ 60s."
                        needsUpgrade -> " Đang ở DNS Guard — chạm để chuyển sang Full DPI và quay PCAP 60s."
                        else -> " Đã bật tự động ghi gói tin .pcap trong 60 giây."
                    }
                    decisions += PlaybookDecision(
                        playbook = pb,
                        actionType = pb.actionType,
                        ttlMinutes = 1,
                        needsVpnPrompt = needsPrompt,
                        needsFullDpiUpgrade = needsUpgrade,
                        notificationTitle = "Playbook PCAP: ${pb.name}",
                        notificationBody = (event.summary.ifBlank { "Phát hiện dấu hiệu quét cổng / C2" } + vpnHint).trim()
                    )
                }

                PlaybookActionType.SHIELD_PACK_ENABLE -> {
                    val packId = pb.actionParams["packId"]
                        ?.let { raw -> runCatching { ShieldPackId.valueOf(raw.trim().uppercase()) }.getOrNull() }
                        ?: ShieldPackId.MALWARE_C2
                    val needsPrompt = !vpnActive
                    val vpnHint = if (!vpnActive) {
                        " Đã bật cấu hình ${packId.labelVi} — chạm để kích hoạt Lá chắn VPN."
                    } else {
                        " Đã tự động kích hoạt ${packId.labelVi}."
                    }
                    decisions += PlaybookDecision(
                        playbook = pb,
                        actionType = pb.actionType,
                        ttlMinutes = safeTtl,
                        needsVpnPrompt = needsPrompt,
                        needsFullDpiUpgrade = false,
                        enablePack = packId,
                        notificationTitle = "Playbook Khiên Bảo vệ: ${packId.labelVi}",
                        notificationBody = (event.summary.ifBlank { "Phát hiện lỗ hổng/mối nguy nghiêm trọng" } + vpnHint).trim()
                    )
                }

                PlaybookActionType.TARGETED_DEEP_AUDIT,
                PlaybookActionType.NOTIFY_HIGH_PRIORITY -> {
                    val isHijack = event.triggerType == PlaybookTriggerType.DNS_OR_PROXY_HIJACK
                    val needsPrompt = isHijack && !vpnActive
                    val vpnHint = if (needsPrompt) {
                        " Lá chắn VPN đang tắt — chạm để bật bảo vệ DNS/Proxy ngay."
                    } else ""
                    decisions += PlaybookDecision(
                        playbook = pb,
                        actionType = pb.actionType,
                        ttlMinutes = safeTtl,
                        needsVpnPrompt = needsPrompt,
                        needsFullDpiUpgrade = false,
                        notificationTitle = "Playbook: ${pb.name}",
                        notificationBody = (event.summary.ifBlank { pb.description } + vpnHint).trim()
                    )
                }
            }
        }
        return decisions
    }

    fun buildRunRecord(
        decision: PlaybookDecision,
        event: PlaybookEvent,
        persistedRuleId: String? = decision.suggestedRule?.id,
        packWasAlreadyEnabled: Boolean = false,
        pcapStarted: Boolean = false,
        nowMs: Long = System.currentTimeMillis()
    ): PlaybookRunRecord {
        val tokens = mutableListOf<String>()
        if (!persistedRuleId.isNullOrBlank()) {
            tokens += "RULE:$persistedRuleId"
        }
        if (decision.enablePack != null && !packWasAlreadyEnabled) {
            tokens += "PACK:${decision.enablePack.name}"
        }
        if (decision.actionType == PlaybookActionType.TIMED_PCAP_60S && pcapStarted) {
            tokens += "PCAP:STOP"
        }
        val profileId = event.profileId.ifBlank { decision.playbook.profileId }
        return PlaybookRunRecord(
            id = "pbrun-${UUID.randomUUID().toString().take(8)}",
            playbookId = decision.playbook.id,
            profileId = profileId,
            timestampMs = nowMs,
            triggerSummary = event.summary.ifBlank { event.triggerType.name },
            actionTaken = decision.notificationBody.take(200),
            undoPayload = tokens.joinToString(";"),
            undone = false
        )
    }

    fun buildUndoPlan(run: PlaybookRunRecord, activeProfileId: String): PlaybookUndoPlan? {
        if (run.undone) return null
        if (activeProfileId.isBlank() || run.profileId.isBlank() || run.profileId != activeProfileId) {
            return null
        }
        var removeRuleId: String? = null
        var disablePackId: ShieldPackId? = null
        var stopPcap = false

        val parts = run.undoPayload.split(';', ',')
            .map { it.trim() }
            .filter { it.isNotBlank() }
        for (part in parts) {
            when {
                part.startsWith("RULE:", ignoreCase = true) -> {
                    val rid = part.substringAfter(':').trim()
                    if (rid.isNotBlank()) removeRuleId = rid
                }
                part.startsWith("removeRuleId=", ignoreCase = true) -> {
                    val rid = part.substringAfter('=').trim()
                    if (rid.isNotBlank()) removeRuleId = rid
                }
                part.startsWith("PACK:", ignoreCase = true) -> {
                    val pid = part.substringAfter(':').trim().uppercase()
                    disablePackId = runCatching { ShieldPackId.valueOf(pid) }.getOrNull()
                }
                part.startsWith("disablePackId=", ignoreCase = true) -> {
                    val pid = part.substringAfter('=').trim().uppercase()
                    disablePackId = runCatching { ShieldPackId.valueOf(pid) }.getOrNull()
                }
                part.equals("PCAP:STOP", ignoreCase = true) || part.equals("stopPcap=true", ignoreCase = true) -> {
                    stopPcap = true
                }
            }
        }
        return PlaybookUndoPlan(
            runId = run.id,
            profileId = run.profileId,
            removeRuleId = removeRuleId,
            disablePackId = disablePackId,
            stopPcap = stopPcap
        )
    }
}
