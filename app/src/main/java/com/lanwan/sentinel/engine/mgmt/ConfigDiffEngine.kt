package com.lanwan.sentinel.engine.mgmt

/**
 * Pure-Kotlin Config Snapshot Line-by-Line Diff Engine for IT Router/Firewall Change Auditing & Rollback.
 */
object ConfigDiffEngine {

    data class DiffLine(
        val prefix: Char, // ' ', '+', '-'
        val lineNumber: Int,
        val text: String
    )

    data class DiffSummary(
        val addedCount: Int,
        val removedCount: Int,
        val unchangedCount: Int,
        val lines: List<DiffLine>
    ) {
        fun toUnifiedText(): String = buildString {
            appendLine("--- Diff Summary: +$addedCount thêm / -$removedCount xóa / $unchangedCount giữ nguyên ---")
            lines.forEach { l ->
                if (l.prefix != ' ') {
                    appendLine("${l.prefix} [L${l.lineNumber}] ${l.text}")
                }
            }
            if (addedCount == 0 && removedCount == 0) {
                appendLine("(Không có sự khác biệt nào giữa 2 bản sao lưu cấu hình)")
            }
        }
    }

    /**
     * Computes exact LCS-based line diff (bounded safely for configs up to 1200 lines;
     * falls back to multiset line diff for very large exports).
     */
    fun computeDiff(oldConfig: String, newConfig: String): DiffSummary {
        val oldLines = oldConfig.lines()
        val newLines = newConfig.lines()

        if (oldLines.size.toLong() * newLines.size.toLong() > 400_000L) {
            return fastSetDiff(oldLines, newLines)
        }

        val m = oldLines.size
        val n = newLines.size
        val dp = Array(m + 1) { IntArray(n + 1) }
        for (i in m - 1 downTo 0) {
            for (j in n - 1 downTo 0) {
                dp[i][j] = if (oldLines[i] == newLines[j]) {
                    dp[i + 1][j + 1] + 1
                } else {
                    maxOf(dp[i + 1][j], dp[i][j + 1])
                }
            }
        }

        val result = mutableListOf<DiffLine>()
        var i = 0
        var j = 0
        var added = 0
        var removed = 0
        var unchanged = 0

        while (i < m && j < n) {
            when {
                oldLines[i] == newLines[j] -> {
                    result += DiffLine(' ', j + 1, newLines[j])
                    unchanged++
                    i++; j++
                }
                dp[i + 1][j] >= dp[i][j + 1] -> {
                    result += DiffLine('-', i + 1, oldLines[i])
                    removed++
                    i++
                }
                else -> {
                    result += DiffLine('+', j + 1, newLines[j])
                    added++
                    j++
                }
            }
        }
        while (i < m) {
            result += DiffLine('-', i + 1, oldLines[i])
            removed++; i++
        }
        while (j < n) {
            result += DiffLine('+', j + 1, newLines[j])
            added++; j++
        }

        return DiffSummary(added, removed, unchanged, result)
    }

    private fun fastSetDiff(oldLines: List<String>, newLines: List<String>): DiffSummary {
        val oldCounts = oldLines.groupingBy { it }.eachCount().toMutableMap()
        val newCounts = newLines.groupingBy { it }.eachCount().toMutableMap()
        val out = mutableListOf<DiffLine>()
        var added = 0
        var removed = 0
        var same = 0
        oldLines.forEachIndexed { idx, l ->
            val remNew = newCounts[l] ?: 0
            if (remNew > 0) {
                newCounts[l] = remNew - 1
            } else {
                out += DiffLine('-', idx + 1, l)
                removed++
            }
        }
        newLines.forEachIndexed { idx, l ->
            val remOld = oldCounts[l] ?: 0
            if (remOld > 0) {
                oldCounts[l] = remOld - 1
                same++
            } else {
                out += DiffLine('+', idx + 1, l)
                added++
            }
        }
        return DiffSummary(added, removed, same, out)
    }
}
