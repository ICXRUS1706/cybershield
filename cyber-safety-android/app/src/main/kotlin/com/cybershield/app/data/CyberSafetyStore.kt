package com.cybershield.app.data

import android.content.Context
import com.cybershield.app.domain.AnalysisResult
import com.cybershield.app.domain.FraudEngine
import com.cybershield.app.domain.RiskLevel
import kotlin.math.roundToInt

data class RecentScan(
  val riskScore: Int,
  val riskLevel: RiskLevel,
  val snippet: String,
)

data class CyberSafetySnapshot(
  val completedChecklistIds: Set<String>,
  val bestQuizPct: Int,
  val totalScans: Int,
  val recentScans: List<RecentScan>,
) {
  val hygieneCompleted: Int
    get() = completedChecklistIds.size

  val hygieneTotal: Int
    get() = FraudEngine.hygieneItems.size

  val readinessScore: Int
    get() {
      val hygienePct = if (hygieneTotal > 0) (hygieneCompleted * 100f) / hygieneTotal else 0f
      return (hygienePct * 0.6f + bestQuizPct * 0.4f).roundToInt()
    }
}

class CyberSafetyStore(context: Context) {
  private val prefs = context.applicationContext.getSharedPreferences("cybershield_prefs", Context.MODE_PRIVATE)

  fun loadSnapshot(): CyberSafetySnapshot {
    val completed = prefs.getStringSet(KEY_CHECKLIST, emptySet()).orEmpty().toSet()
    val bestQuiz = prefs.getInt(KEY_BEST_QUIZ, 0)
    val totalScans = prefs.getInt(KEY_TOTAL_SCANS, 0)
    val recent = decodeScans(prefs.getString(KEY_RECENT_SCANS, "").orEmpty())
    return CyberSafetySnapshot(completed, bestQuiz, totalScans, recent)
  }

  fun toggleChecklistItem(itemId: String, checked: Boolean): CyberSafetySnapshot {
    val current = prefs.getStringSet(KEY_CHECKLIST, emptySet()).orEmpty().toMutableSet()
    if (checked) current.add(itemId) else current.remove(itemId)
    prefs.edit().putStringSet(KEY_CHECKLIST, current).apply()
    return loadSnapshot()
  }

  fun recordQuizScore(correct: Int, total: Int): CyberSafetySnapshot {
    val pct = if (total > 0) ((correct * 100f) / total).roundToInt() else 0
    val best = maxOf(prefs.getInt(KEY_BEST_QUIZ, 0), pct)
    prefs.edit().putInt(KEY_BEST_QUIZ, best).apply()
    return loadSnapshot()
  }

  fun recordScan(rawText: String, result: AnalysisResult): CyberSafetySnapshot {
    val snippet = rawText.trim().replace("\n", " ").take(90)
    val existing = decodeScans(prefs.getString(KEY_RECENT_SCANS, "").orEmpty())
    val updated = (listOf(RecentScan(result.riskScore, result.riskLevel, snippet)) + existing).take(5)
    val totalScans = prefs.getInt(KEY_TOTAL_SCANS, 0) + 1
    prefs.edit()
      .putInt(KEY_TOTAL_SCANS, totalScans)
      .putString(KEY_RECENT_SCANS, encodeScans(updated))
      .apply()
    return loadSnapshot()
  }

  private fun encodeScans(scans: List<RecentScan>): String =
    scans.joinToString("\n") { scan ->
      val safeSnippet = scan.snippet.replace("|", " ").replace("\n", " ")
      "${scan.riskScore}|${scan.riskLevel.name}|$safeSnippet"
    }

  private fun decodeScans(raw: String): List<RecentScan> {
    if (raw.isBlank()) return emptyList()
    return raw.lines().mapNotNull { line ->
      val parts = line.split("|", limit = 3)
      if (parts.size < 3) return@mapNotNull null
      val score = parts[0].toIntOrNull() ?: return@mapNotNull null
      val level = runCatching { RiskLevel.valueOf(parts[1]) }.getOrNull() ?: return@mapNotNull null
      RecentScan(score, level, parts[2])
    }
  }

  private companion object {
    const val KEY_CHECKLIST = "checklist_done"
    const val KEY_BEST_QUIZ = "best_quiz_pct"
    const val KEY_TOTAL_SCANS = "total_scans"
    const val KEY_RECENT_SCANS = "recent_scans"
  }
}
