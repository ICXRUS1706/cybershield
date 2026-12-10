package com.cybershield.app.ui.main

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/** UI tests for [CyberShieldAppContent]. */
class MainScreenTest {

  @get:Rule val composeTestRule = createAndroidComposeRule<ComponentActivity>()

  @Before
  fun setup() {
    composeTestRule.setContent {
      CyberShieldAppContent(
        uiState = CyberUiState(),
        onSelectTab = {},
        onAnalyzerInputChange = {},
        onSampleClick = {},
        onRunAnalyzer = {},
        onClearAnalyzer = {},
        onAnswerQuiz = {},
        onNextQuizStep = {},
        onRestartQuiz = {},
        onGuideSearchChange = {},
        onGuideCategorySelect = {},
        onToggleHygieneItem = { _, _ -> },
      )
    }
  }

  @Test
  fun headerAndOverview_displayed() {
    composeTestRule.onNodeWithText("CyberShield").assertExists()
    composeTestRule.onNodeWithText("Golden Rules of Digital Safety").assertExists()
  }
}
