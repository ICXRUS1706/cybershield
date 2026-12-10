package com.cybershield.app.ui.main

import com.cybershield.app.data.CyberSafetySnapshot
import com.cybershield.app.data.RecentScan
import com.cybershield.app.domain.AnalysisResult
import com.cybershield.app.domain.FraudEngine
import com.cybershield.app.domain.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MainScreenViewModelTest {
  private class InMemoryPersistence : SafetyPersistence {
    private var completed = mutableSetOf<String>()
    private var bestQuiz = 0
    private var totalScans = 0
    private var recent = mutableListOf<RecentScan>()

    override fun loadSnapshot(): CyberSafetySnapshot =
      CyberSafetySnapshot(completed.toSet(), bestQuiz, totalScans, recent.toList())

    override fun toggleChecklistItem(itemId: String, checked: Boolean): CyberSafetySnapshot {
      if (checked) completed.add(itemId) else completed.remove(itemId)
      return loadSnapshot()
    }

    override fun recordQuizScore(correct: Int, total: Int): CyberSafetySnapshot {
      val pct = if (total > 0) (correct * 100) / total else 0
      bestQuiz = maxOf(bestQuiz, pct)
      return loadSnapshot()
    }

    override fun recordScan(rawText: String, result: AnalysisResult): CyberSafetySnapshot {
      totalScans += 1
      recent.add(0, RecentScan(result.riskScore, result.riskLevel, rawText.take(90)))
      return loadSnapshot()
    }
  }

  @Test
  fun phishingSms_isFlaggedCritical() {
    val result = FraudEngine.analyzeContent(
      "URGENT: Your SBI account will be suspended today. Update KYC at http://sbi-kyc-verify.xyz/login and share OTP."
    )
    assertEquals(RiskLevel.CRITICAL, result.riskLevel)
    assertTrue(result.riskScore >= 70)
    val codes = result.findings.map { it.code }.toSet()
    assertTrue("credential_request" in codes)
    assertTrue("suspicious_tld" in codes)
    assertTrue("brand_spoof_sbi" in codes)
  }

  @Test
  fun legitimateAlert_isLowRisk() {
    val result = FraudEngine.analyzeContent(
      "Rs 1,249.00 spent on HDFC Bank Card xx4821 at METRO GROCERS. Not you? Call 18002586161."
    )
    assertEquals(RiskLevel.LOW, result.riskLevel)
    assertEquals(0, result.riskScore)
    assertTrue(result.findings.isEmpty())
  }

  @Test
  fun viewModel_updatesReadinessOnChecklistAndScan() {
    val vm = MainScreenViewModel(InMemoryPersistence())
    vm.applySampleAndAnalyze(FraudEngine.sampleMessages.first().second)
    assertNotNull(vm.uiState.value.analysisResult)
    assertEquals(1, vm.uiState.value.snapshot.totalScans)

    vm.toggleHygieneItem("mfa-enabled", true)
    assertEquals(1, vm.uiState.value.snapshot.hygieneCompleted)
    assertTrue(vm.uiState.value.snapshot.readinessScore > 0)
  }
}
