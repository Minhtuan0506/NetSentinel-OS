package com.lanwan.sentinel.engine.mgmt

/**
 * Pure-Kotlin Config Snapshot Line-by-Line Diff Engine for IT Router/Firewall Change Auditing & Rollback.
 *
 * Hardening (v2.6.1):
 * - Strips matching prefix and suffix lines in O(n) before diffing changed hunks.
 * - Uses 2-row Hirschberg divide-and-conquer LCS (O(n) memory, zero OOM) for up to 2,000 changed lines.
 * - Explicitly flags order-insensitive multiset fallback when changed slice exceeds positional threshold.
 */
object ConfigDiffEngine {

    const val FALLBACK_INFO_NOTE = "Order-insensitive summary (config too large for positional diff)"
    private const val MAX_POSITIONAL_CHANGED_LINES = 2_000
    private const val MAX_POSITIONAL_CELLS = 4_000_000L

    data class DiffLine(
        val prefix: Char, // ' ', '+', '-', '#' (info note)
        val lineNumber: Int,
        val text: String
    )

    data class DiffSummary(
        val addedCount: Int,
        val removedCount: Int,
        val unchangedCount: Int,
        val lines: List<DiffLine>,
        val isOrderInsensitiveFallback: Boolean = false,
        val infoNote: String = ""
    ) {
        fun toUnifiedText(): String = buildString {
            if (infoNote.isNotBlank()) {
                appendLine(infoNote)
            }
            appendLine("--- Diff Summary: +$addedCount thêm / -$removedCount xóa / $unchangedCount giữ nguyên ---")
            lines.forEach { l ->
                when (l.prefix) {
                    ' ' -> Unit
                    '#' -> if (infoNote.isBlank()) appendLine(l.text)
                    else -> appendLine("${l.prefix} [L${l.lineNumber}] ${l.text}")
                }
            }
            if (addedCount == 0 && removedCount == 0) {
                appendLine("(Không có sự khác biệt nào giữa 2 bản sao lưu cấu hình)")
            }
        }
    }

    /**
     * Computes exact positional LCS line diff using prefix/suffix trimming + 2-row Hirschberg LCS
     * for up to 2,000 changed lines; falls back cleanly to an explicitly-annotated multiset diff
     * for huge diffs beyond that threshold.
     */
    fun computeDiff(oldConfig: String, newConfig: String): DiffSummary {
        val oldLines = oldConfig.lines()
        val newLines = newConfig.lines()

        var prefix = 0
        while (prefix < oldLines.size && prefix < newLines.size && oldLines[prefix] == newLines[prefix]) {
            prefix++
        }
        var suffix = 0
        while (suffix < (oldLines.size - prefix) &&
            suffix < (newLines.size - prefix) &&
            oldLines[oldLines.size - 1 - suffix] == newLines[newLines.size - 1 - suffix]
        ) {
            suffix++
        }

        val midOldLen = oldLines.size - prefix - suffix
        val midNewLen = newLines.size - prefix - suffix

        if (midOldLen == 0 && midNewLen == 0) {
            val allUnchanged = newLines.mapIndexed { idx, s -> DiffLine(' ', idx + 1, s) }
            return DiffSummary(0, 0, newLines.size, allUnchanged)
        }

        if (midOldLen > MAX_POSITIONAL_CHANGED_LINES ||
            midNewLen > MAX_POSITIONAL_CHANGED_LINES ||
            midOldLen.toLong() * midNewLen.toLong() > MAX_POSITIONAL_CELLS
        ) {
            return fastSetDiff(oldLines, newLines, prefix, suffix)
        }

        val result = ArrayList<DiffLine>(oldLines.size + newLines.size)
        for (i in 0 until prefix) {
            result += DiffLine(' ', i + 1, newLines[i])
        }

        val midOut = mutableListOf<DiffLine>()
        hirschbergDiff(
            oldLines = oldLines,
            oldStart = prefix,
            oldLen = midOldLen,
            newLines = newLines,
            newStart = prefix,
            newLen = midNewLen,
            out = midOut
        )
        result.addAll(midOut)

        val suffixNewStart = newLines.size - suffix
        for (k in 0 until suffix) {
            result += DiffLine(' ', suffixNewStart + k + 1, newLines[suffixNewStart + k])
        }

        var added = 0
        var removed = 0
        var unchanged = 0
        for (line in result) {
            when (line.prefix) {
                '+' -> added++
                '-' -> removed++
                ' ' -> unchanged++
            }
        }
        return DiffSummary(added, removed, unchanged, result)
    }

    private fun hirschbergDiff(
        oldLines: List<String>,
        oldStart: Int,
        oldLen: Int,
        newLines: List<String>,
        newStart: Int,
        newLen: Int,
        out: MutableList<DiffLine>
    ) {
        if (oldLen == 0) {
            for (j in 0 until newLen) {
                out += DiffLine('+', newStart + j + 1, newLines[newStart + j])
            }
            return
        }
        if (newLen == 0) {
            for (i in 0 until oldLen) {
                out += DiffLine('-', oldStart + i + 1, oldLines[oldStart + i])
            }
            return
        }
        if (oldLen == 1) {
            val target = oldLines[oldStart]
            var matchJ = -1
            for (j in 0 until newLen) {
                if (newLines[newStart + j] == target) {
                    matchJ = j
                    break
                }
            }
            if (matchJ >= 0) {
                for (j in 0 until matchJ) out += DiffLine('+', newStart + j + 1, newLines[newStart + j])
                out += DiffLine(' ', newStart + matchJ + 1, target)
                for (j in matchJ + 1 until newLen) out += DiffLine('+', newStart + j + 1, newLines[newStart + j])
            } else {
                out += DiffLine('-', oldStart + 1, target)
                for (j in 0 until newLen) out += DiffLine('+', newStart + j + 1, newLines[newStart + j])
            }
            return
        }
        if (newLen == 1) {
            val target = newLines[newStart]
            var matchI = -1
            for (i in 0 until oldLen) {
                if (oldLines[oldStart + i] == target) {
                    matchI = i
                    break
                }
            }
            if (matchI >= 0) {
                for (i in 0 until matchI) out += DiffLine('-', oldStart + i + 1, oldLines[oldStart + i])
                out += DiffLine(' ', newStart + 1, target)
                for (i in matchI + 1 until oldLen) out += DiffLine('-', oldStart + i + 1, oldLines[oldStart + i])
            } else {
                for (i in 0 until oldLen) out += DiffLine('-', oldStart + i + 1, oldLines[oldStart + i])
                out += DiffLine('+', newStart + 1, target)
            }
            return
        }

        val mid = oldLen / 2
        val scoreL = lcsRowForward(oldLines, oldStart, mid, newLines, newStart, newLen)
        val scoreR = lcsRowBackward(oldLines, oldStart + mid, oldLen - mid, newLines, newStart, newLen)

        var bestSplit = 0
        var bestScore = -1
        for (k in 0..newLen) {
            val total = scoreL[k] + scoreR[k]
            if (total > bestScore) {
                bestScore = total
                bestSplit = k
            }
        }

        hirschbergDiff(oldLines, oldStart, mid, newLines, newStart, bestSplit, out)
        hirschbergDiff(oldLines, oldStart + mid, oldLen - mid, newLines, newStart + bestSplit, newLen - bestSplit, out)
    }

    private fun lcsRowForward(
        oldLines: List<String>,
        oldStart: Int,
        oldLen: Int,
        newLines: List<String>,
        newStart: Int,
        newLen: Int
    ): IntArray {
        var prev = IntArray(newLen + 1)
        var curr = IntArray(newLen + 1)
        for (i in 0 until oldLen) {
            val a = oldLines[oldStart + i]
            curr[0] = 0
            for (j in 0 until newLen) {
                curr[j + 1] = if (a == newLines[newStart + j]) {
                    prev[j] + 1
                } else {
                    maxOf(prev[j + 1], curr[j])
                }
            }
            val tmp = prev
            prev = curr
            curr = tmp
        }
        return prev
    }

    private fun lcsRowBackward(
        oldLines: List<String>,
        oldStart: Int,
        oldLen: Int,
        newLines: List<String>,
        newStart: Int,
        newLen: Int
    ): IntArray {
        var next = IntArray(newLen + 1)
        var curr = IntArray(newLen + 1)
        for (i in oldLen - 1 downTo 0) {
            val a = oldLines[oldStart + i]
            curr[newLen] = 0
            for (j in newLen - 1 downTo 0) {
                curr[j] = if (a == newLines[newStart + j]) {
                    next[j + 1] + 1
                } else {
                    maxOf(next[j], curr[j + 1])
                }
            }
            val tmp = next
            next = curr
            curr = tmp
        }
        return next
    }

    private fun fastSetDiff(
        oldLines: List<String>,
        newLines: List<String>,
        prefix: Int,
        suffix: Int
    ): DiffSummary {
        val midOld = oldLines.subList(prefix, oldLines.size - suffix)
        val midNew = newLines.subList(prefix, newLines.size - suffix)
        val oldCounts = midOld.groupingBy { it }.eachCount().toMutableMap()
        val newCounts = midNew.groupingBy { it }.eachCount().toMutableMap()
        val out = mutableListOf<DiffLine>()
        out += DiffLine('#', 0, FALLBACK_INFO_NOTE)
        var added = 0
        var removed = 0
        var same = prefix + suffix
        midOld.forEachIndexed { idx, l ->
            val remNew = newCounts[l] ?: 0
            if (remNew > 0) {
                newCounts[l] = remNew - 1
            } else {
                out += DiffLine('-', prefix + idx + 1, l)
                removed++
            }
        }
        midNew.forEachIndexed { idx, l ->
            val remOld = oldCounts[l] ?: 0
            if (remOld > 0) {
                oldCounts[l] = remOld - 1
                same++
            } else {
                out += DiffLine('+', prefix + idx + 1, l)
                added++
            }
        }
        return DiffSummary(
            addedCount = added,
            removedCount = removed,
            unchangedCount = same,
            lines = out,
            isOrderInsensitiveFallback = true,
            infoNote = FALLBACK_INFO_NOTE
        )
    }
}
