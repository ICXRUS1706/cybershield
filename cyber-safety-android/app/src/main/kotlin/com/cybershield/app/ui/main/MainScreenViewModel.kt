package com.cybershield.app.ui.main

import androidx.lifecycle.ViewModel
import com.cybershield.app.data.CyberSafetySnapshot
import com.cybershield.app.data.CyberSafetyStore
import com.cybershield.app.domain.AnalysisResult
import com.cybershield.app.domain.FraudEngine
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class AppTab(val label: String, val shortIconText: String) {
  OVERVIEW("Overview", "🛡️"),
  ANALYZER("Analyzer", "🔍"),
  QUIZ("Quiz", "🎯"),
  GUIDE("Guide", "📚"),
  SOS("SOS 1930", "🚨"),
}

data class CyberUiState(
  val activeTab: AppTab = AppTab.OVERVIEW,
  val snapshot: CyberSafetySnapshot = CyberSafetySnapshot(emptySet(), 0, 0, emptyList()),
  val analyzerInput: String = "",
  val analyzerError: String? = null,
  val analysisResult: AnalysisResult? = null,
  val quizIndex: Int = 0,
  val quizCorrectCount: Int = 0,
  val quizSelectedOption: Int? = null,
  val quizFinished: Boolean = false,
  val guideSearchQuery: String = "",
  val guideSelectedCategory: String = "All",
)

interface SafetyPersistence {
  fun loadSnapshot(): CyberSafetySnapshot
  fun toggleChecklistItem(itemId: String, checked: Boolean): CyberSafetySnapshot
  fun recordQuizScore(correct: Int, total: Int): CyberSafetySnapshot
  fun recordScan(rawText: String, result: AnalysisResult): CyberSafetySnapshot
}

class StorePersistence(private val store: CyberSafetyStore) : SafetyPersistence {
  override fun loadSnapshot(): CyberSafetySnapshot = store.loadSnapshot()
  override fun toggleChecklistItem(itemId: String, checked: Boolean): CyberSafetySnapshot =
    store.toggleChecklistItem(itemId, checked)
  override fun recordQuizScore(correct: Int, total: Int): CyberSafetySnapshot =
    store.recordQuizScore(correct, total)
  override fun recordScan(rawText: String, result: AnalysisResult): CyberSafetySnapshot =
    store.recordScan(rawText, result)
}

class MainScreenViewModel(private val persistence: SafetyPersistence) : ViewModel() {
  private val _uiState = MutableStateFlow(CyberUiState(snapshot = persistence.loadSnapshot()))
  val uiState: StateFlow<CyberUiState> = _uiState.asStateFlow()

  fun selectTab(tab: AppTab) {
    _uiState.update { it.copy(activeTab = tab) }
  }

  fun updateAnalyzerInput(text: String) {
    _uiState.update { it.copy(analyzerInput = text, analyzerError = null) }
  }

  fun applySampleAndAnalyze(sampleText: String) {
    _uiState.update { it.copy(analyzerInput = sampleText, analyzerError = null) }
    runAnalyzer()
  }

  fun clearAnalyzer() {
    _uiState.update { it.copy(analyzerInput = "", analyzerError = null, analysisResult = null) }
  }

  fun runAnalyzer() {
    val text = _uiState.value.analyzerInput.trim()
    if (text.isEmpty()) {
      _uiState.update { it.copy(analyzerError = "Please paste a message, phone prompt, or URL to analyze.") }
      return
    }
    val result = FraudEngine.analyzeContent(text)
    val updatedSnapshot = persistence.recordScan(text, result)
    _uiState.update {
      it.copy(
        analyzerError = null,
        analysisResult = result,
        snapshot = updatedSnapshot,
      )
    }
  }

  fun answerQuiz(optionIndex: Int) {
    val current = _uiState.value
    if (current.quizSelectedOption != null || current.quizFinished) return
    val scenarios = FraudEngine.quizScenarios
    val scenario = scenarios.getOrNull(current.quizIndex) ?: return
    val isCorrect = optionIndex == scenario.correctOption
    _uiState.update {
      it.copy(
        quizSelectedOption = optionIndex,
        quizCorrectCount = if (isCorrect) it.quizCorrectCount + 1 else it.quizCorrectCount,
      )
    }
  }

  fun nextQuizStep() {
    val current = _uiState.value
    val scenarios = FraudEngine.quizScenarios
    if (current.quizIndex + 1 < scenarios.size) {
      _uiState.update {
        it.copy(quizIndex = it.quizIndex + 1, quizSelectedOption = null)
      }
    } else {
      val updatedSnapshot = persistence.recordQuizScore(current.quizCorrectCount, scenarios.size)
      _uiState.update {
        it.copy(quizFinished = true, snapshot = updatedSnapshot)
      }
    }
  }

  fun restartQuiz() {
    _uiState.update {
      it.copy(
        quizIndex = 0,
        quizCorrectCount = 0,
        quizSelectedOption = null,
        quizFinished = false,
      )
    }
  }

  fun updateGuideSearch(query: String) {
    _uiState.update { it.copy(guideSearchQuery = query) }
  }

  fun selectGuideCategory(category: String) {
    _uiState.update { it.copy(guideSelectedCategory = category) }
  }

  fun toggleHygieneItem(itemId: String, checked: Boolean) {
    val updatedSnapshot = persistence.toggleChecklistItem(itemId, checked)
    _uiState.update { it.copy(snapshot = updatedSnapshot) }
  }
}
