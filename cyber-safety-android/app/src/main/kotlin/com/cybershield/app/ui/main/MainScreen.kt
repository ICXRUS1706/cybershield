package com.cybershield.app.ui.main

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation3.runtime.NavKey
import com.cybershield.app.data.CyberSafetySnapshot
import com.cybershield.app.data.CyberSafetyStore
import com.cybershield.app.domain.AnalysisResult
import com.cybershield.app.domain.FraudEngine
import com.cybershield.app.domain.RiskLevel
import com.cybershield.app.ui.theme.CyberAccent
import com.cybershield.app.ui.theme.CyberAmber
import com.cybershield.app.ui.theme.CyberBg
import com.cybershield.app.ui.theme.CyberCard
import com.cybershield.app.ui.theme.CyberCrimson
import com.cybershield.app.ui.theme.CyberEmerald
import com.cybershield.app.ui.theme.CyberInput
import com.cybershield.app.ui.theme.CyberMuted
import com.cybershield.app.ui.theme.CyberOrange
import com.cybershield.app.ui.theme.CyberShieldTheme
import com.cybershield.app.ui.theme.CyberSurface
import com.cybershield.app.ui.theme.CyberText

@Composable
fun MainScreen(
  onItemClick: (NavKey) -> Unit,
  modifier: Modifier = Modifier,
) {
  val context = LocalContext.current
  val viewModel: MainScreenViewModel = viewModel {
    MainScreenViewModel(StorePersistence(CyberSafetyStore(context)))
  }
  val uiState by viewModel.uiState.collectAsStateWithLifecycle()

  CyberShieldAppContent(
    uiState = uiState,
    onSelectTab = viewModel::selectTab,
    onAnalyzerInputChange = viewModel::updateAnalyzerInput,
    onSampleClick = viewModel::applySampleAndAnalyze,
    onRunAnalyzer = viewModel::runAnalyzer,
    onClearAnalyzer = viewModel::clearAnalyzer,
    onAnswerQuiz = viewModel::answerQuiz,
    onNextQuizStep = viewModel::nextQuizStep,
    onRestartQuiz = viewModel::restartQuiz,
    onGuideSearchChange = viewModel::updateGuideSearch,
    onGuideCategorySelect = viewModel::selectGuideCategory,
    onToggleHygieneItem = viewModel::toggleHygieneItem,
    modifier = modifier,
  )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun CyberShieldAppContent(
  uiState: CyberUiState,
  onSelectTab: (AppTab) -> Unit,
  onAnalyzerInputChange: (String) -> Unit,
  onSampleClick: (String) -> Unit,
  onRunAnalyzer: () -> Unit,
  onClearAnalyzer: () -> Unit,
  onAnswerQuiz: (Int) -> Unit,
  onNextQuizStep: () -> Unit,
  onRestartQuiz: () -> Unit,
  onGuideSearchChange: (String) -> Unit,
  onGuideCategorySelect: (String) -> Unit,
  onToggleHygieneItem: (String, Boolean) -> Unit,
  modifier: Modifier = Modifier,
) {
  Scaffold(
    modifier = modifier.fillMaxSize(),
    containerColor = CyberBg,
    topBar = {
      TopAppBar(
        colors = TopAppBarDefaults.topAppBarColors(
          containerColor = CyberSurface,
          titleContentColor = CyberText,
        ),
        title = {
          Column {
            Text("CyberShield", fontWeight = FontWeight.Bold, fontSize = 19.sp)
            Text("Fraud Defense & Cyber Safety", color = CyberMuted, fontSize = 12.sp)
          }
        },
        actions = {
          Surface(
            color = CyberCrimson.copy(alpha = 0.18f),
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, CyberCrimson.copy(alpha = 0.55f)),
            modifier = Modifier
              .padding(end = 12.dp)
              .clickable { onSelectTab(AppTab.SOS) },
          ) {
            Text(
              text = "SOS · 1930",
              color = Color(0xFFFCA5A5),
              fontWeight = FontWeight.Bold,
              fontSize = 12.sp,
              modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            )
          }
        },
      )
    },
    bottomBar = {
      NavigationBar(containerColor = CyberSurface) {
        AppTab.entries.forEach { tab ->
          NavigationBarItem(
            selected = uiState.activeTab == tab,
            onClick = { onSelectTab(tab) },
            icon = { Text(tab.shortIconText, fontSize = 18.sp) },
            label = {
              Text(
                text = tab.label,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
              )
            },
            colors = NavigationBarItemDefaults.colors(
              selectedIconColor = CyberAccent,
              selectedTextColor = CyberAccent,
              indicatorColor = CyberAccent.copy(alpha = 0.16f),
              unselectedTextColor = CyberMuted,
            ),
          )
        }
      }
    },
  ) { innerPadding ->
    Box(
      modifier = Modifier
        .fillMaxSize()
        .padding(innerPadding),
    ) {
      when (uiState.activeTab) {
        AppTab.OVERVIEW -> OverviewScreen(
          snapshot = uiState.snapshot,
          onOpenAnalyzer = { onSelectTab(AppTab.ANALYZER) },
          onOpenQuiz = { onSelectTab(AppTab.QUIZ) },
        )
        AppTab.ANALYZER -> AnalyzerScreen(
          uiState = uiState,
          onInputChange = onAnalyzerInputChange,
          onSampleClick = onSampleClick,
          onAnalyzeClick = onRunAnalyzer,
          onClearClick = onClearAnalyzer,
        )
        AppTab.QUIZ -> QuizScreen(
          uiState = uiState,
          onAnswer = onAnswerQuiz,
          onNext = onNextQuizStep,
          onRestart = onRestartQuiz,
          onGoHygiene = { onSelectTab(AppTab.SOS) },
        )
        AppTab.GUIDE -> GuideScreen(
          searchQuery = uiState.guideSearchQuery,
          selectedCategory = uiState.guideSelectedCategory,
          onSearchChange = onGuideSearchChange,
          onCategorySelect = onGuideCategorySelect,
        )
        AppTab.SOS -> SosAndHygieneScreen(
          snapshot = uiState.snapshot,
          onToggleHygiene = onToggleHygieneItem,
        )
      }
    }
  }
}

@Composable
private fun OverviewScreen(
  snapshot: CyberSafetySnapshot,
  onOpenAnalyzer: () -> Unit,
  onOpenQuiz: () -> Unit,
) {
  LazyColumn(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    item { Spacer(Modifier.height(4.dp)) }

    item {
      CyberCardBox {
        Row(
          modifier = Modifier.fillMaxWidth(),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.SpaceBetween,
        ) {
          Column(modifier = Modifier.weight(1f)) {
            StatusPill("LIVE PROTECTION READINESS", CyberAccent)
            Spacer(Modifier.height(6.dp))
            Text(
              "Verify before you click or pay.",
              style = MaterialTheme.typography.titleLarge,
              fontWeight = FontWeight.Bold,
              color = CyberText,
            )
            Spacer(Modifier.height(6.dp))
            Text(
              "Inspect suspicious SMS, WhatsApp texts, and links 100% offline on your phone.",
              color = CyberMuted,
              fontSize = 13.sp,
            )
          }
          Spacer(Modifier.width(12.dp))
          Box(contentAlignment = Alignment.Center, modifier = Modifier.size(86.dp)) {
            CircularProgressIndicator(
              progress = { snapshot.readinessScore / 100f },
              modifier = Modifier.fillMaxSize(),
              strokeWidth = 8.dp,
              color = when {
                snapshot.readinessScore >= 75 -> CyberEmerald
                snapshot.readinessScore >= 40 -> CyberAmber
                else -> CyberAccent
              },
              trackColor = Color.White.copy(alpha = 0.1f),
            )
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
              Text("${snapshot.readinessScore}%", fontWeight = FontWeight.Bold, fontSize = 18.sp, color = CyberText)
              Text("Ready", fontSize = 10.sp, color = CyberMuted)
            }
          }
        }

        Spacer(Modifier.height(14.dp))
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          StatMiniBox("${snapshot.hygieneCompleted}/${snapshot.hygieneTotal}", "Hygiene", Modifier.weight(1f))
          StatMiniBox("${snapshot.bestQuizPct}%", "Best Quiz", Modifier.weight(1f))
          StatMiniBox("${snapshot.totalScans}", "Scans Run", Modifier.weight(1f))
        }

        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
          Button(
            onClick = onOpenAnalyzer,
            modifier = Modifier.weight(1f),
            colors = ButtonDefaults.buttonColors(containerColor = CyberAccent, contentColor = Color(0xFF06131F)),
          ) {
            Text("Scan Message", fontWeight = FontWeight.Bold)
          }
          OutlinedButton(
            onClick = onOpenQuiz,
            modifier = Modifier.weight(1f),
            border = BorderStroke(1.dp, Color.White.copy(alpha = 0.2f)),
          ) {
            Text("Scam Quiz", color = CyberText)
          }
        }
      }
    }

    item {
      Text(
        "Golden Rules of Digital Safety",
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
        color = CyberText,
      )
    }

    val goldenRules = listOf(
      Triple("01", "No PIN Needed to Receive Money", "Entering a UPI PIN or scanning a QR code ALWAYS sends money out—never receives refunds or payments."),
      Triple("02", "\"Digital Arrest\" Is Always Fake", "Police, CBI, customs, and RBI never conduct arrests on video calls or ask for verification transfers."),
      Triple("03", "Zero APKs & Screen Sharing", "Never install .apk files sent over WhatsApp (fake wedding invites/couriers) or share AnyDesk codes."),
    )
    items(goldenRules) { (num, title, desc) ->
      CyberCardBox {
        Text(num, color = CyberAccent, fontWeight = FontWeight.Bold, fontSize = 12.sp)
        Spacer(Modifier.height(2.dp))
        Text(title, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, color = CyberText)
        Spacer(Modifier.height(4.dp))
        Text(desc, color = CyberMuted, fontSize = 13.sp)
      }
    }

    if (snapshot.recentScans.isNotEmpty()) {
      item {
        Text(
          "Recent Scans",
          style = MaterialTheme.typography.titleMedium,
          fontWeight = FontWeight.Bold,
          color = CyberText,
        )
      }
      items(snapshot.recentScans) { scan ->
        CyberCardBox {
          Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Text(
              text = scan.snippet,
              color = CyberText,
              fontSize = 13.sp,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
              modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            RiskBadge(scan.riskLevel, "${scan.riskLevel.label} (${scan.riskScore})")
          }
        }
      }
    }

    item { Spacer(Modifier.height(8.dp)) }
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AnalyzerScreen(
  uiState: CyberUiState,
  onInputChange: (String) -> Unit,
  onSampleClick: (String) -> Unit,
  onAnalyzeClick: () -> Unit,
  onClearClick: () -> Unit,
) {
  LazyColumn(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    item { Spacer(Modifier.height(4.dp)) }

    item {
      Text("Scam & Link Analyzer", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = CyberText)
      Spacer(Modifier.height(4.dp))
      Text(
        "Paste any suspicious SMS, WhatsApp forward, email, or link. Analysis runs offline on your device.",
        color = CyberMuted,
        fontSize = 13.sp,
      )
    }

    item {
      CyberCardBox {
        OutlinedTextField(
          value = uiState.analyzerInput,
          onValueChange = onInputChange,
          modifier = Modifier.fillMaxWidth(),
          minLines = 4,
          maxLines = 7,
          placeholder = { Text("Paste suspicious SMS, WhatsApp text, or URL...", color = CyberMuted) },
          colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = CyberInput,
            unfocusedContainerColor = CyberInput,
            focusedTextColor = CyberText,
            unfocusedTextColor = CyberText,
            focusedBorderColor = CyberAccent,
            unfocusedBorderColor = Color.White.copy(alpha = 0.16f),
          ),
        )

        Spacer(Modifier.height(10.dp))
        Text("Try sample:", color = CyberMuted, fontSize = 12.sp)
        Spacer(Modifier.height(6.dp))
        FlowRow(
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          FraudEngine.sampleMessages.forEach { (label, msg) ->
            AssistChip(
              onClick = { onSampleClick(msg) },
              label = { Text(label, fontSize = 12.sp) },
              colors = AssistChipDefaults.assistChipColors(
                containerColor = CyberInput,
                labelColor = CyberText,
              ),
            )
          }
        }

        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
          Button(
            onClick = onAnalyzeClick,
            modifier = Modifier.weight(1f),
            colors = ButtonDefaults.buttonColors(containerColor = CyberAccent, contentColor = Color(0xFF06131F)),
          ) {
            Text("Analyze Risk", fontWeight = FontWeight.Bold)
          }
          OutlinedButton(onClick = onClearClick) {
            Text("Clear", color = CyberMuted)
          }
        }

        uiState.analyzerError?.let { err ->
          Spacer(Modifier.height(10.dp))
          Text(err, color = Color(0xFFFCA5A5), fontSize = 13.sp)
        }
      }
    }

    uiState.analysisResult?.let { res ->
      item {
        CyberCardBox {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            RiskBadge(res.riskLevel, res.riskLevel.label)
            Text("${res.riskScore} / 100", fontWeight = FontWeight.Bold, fontSize = 18.sp, color = CyberText)
          }
          Spacer(Modifier.height(10.dp))
          LinearProgressIndicator(
            progress = { res.riskScore / 100f },
            modifier = Modifier
              .fillMaxWidth()
              .height(8.dp)
              .clip(RoundedCornerShape(999.dp)),
            color = riskColor(res.riskLevel),
            trackColor = Color.White.copy(alpha = 0.14f),
          )
          Spacer(Modifier.height(10.dp))
          Text(res.verdict, fontWeight = FontWeight.SemiBold, color = CyberText, fontSize = 14.sp)

          if (res.urlsDetected.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text("Detected URLs", color = CyberMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            res.urlsDetected.forEach { url ->
              Text("• $url", color = Color(0xFFFCA5A5), fontSize = 13.sp)
            }
          }

          Spacer(Modifier.height(12.dp))
          Text("Red Flags & Signals", color = CyberMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          Spacer(Modifier.height(6.dp))
          if (res.findings.isEmpty()) {
            Text(
              "No known phishing links, credential traps, or coercion patterns matched.",
              color = CyberMuted,
              fontSize = 13.sp,
            )
          } else {
            res.findings.forEach { finding ->
              Surface(
                color = CyberInput,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, riskColor(finding.severity).copy(alpha = 0.5f)),
                modifier = Modifier
                  .fillMaxWidth()
                  .padding(bottom = 8.dp),
              ) {
                Column(modifier = Modifier.padding(10.dp)) {
                  Text("${finding.title} (+${finding.weight})", fontWeight = FontWeight.SemiBold, color = CyberText, fontSize = 13.sp)
                  Spacer(Modifier.height(2.dp))
                  Text(finding.detail, color = CyberMuted, fontSize = 12.sp)
                }
              }
            }
          }

          Spacer(Modifier.height(8.dp))
          Text("Recommended Next Steps", color = CyberMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
          Spacer(Modifier.height(4.dp))
          res.recommendations.forEach { rec ->
            Text("• $rec", color = CyberText, fontSize = 13.sp, modifier = Modifier.padding(bottom = 3.dp))
          }
        }
      }
    }

    item { Spacer(Modifier.height(8.dp)) }
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun QuizScreen(
  uiState: CyberUiState,
  onAnswer: (Int) -> Unit,
  onNext: () -> Unit,
  onRestart: () -> Unit,
  onGoHygiene: () -> Unit,
) {
  val scenarios = FraudEngine.quizScenarios
  val scenario = scenarios.getOrNull(uiState.quizIndex) ?: return

  LazyColumn(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    item { Spacer(Modifier.height(4.dp)) }
    item {
      Text("Spot-the-Scam Simulator", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = CyberText)
      Text("Practice responding safely to real-world fraud messages and calls.", color = CyberMuted, fontSize = 13.sp)
    }

    if (uiState.quizFinished) {
      val total = scenarios.size
      val pct = (uiState.quizCorrectCount * 100) / total
      item {
        CyberCardBox {
          StatusPill(if (pct >= 80) "SCAM SPOTTER PRO" else "KEEP PRACTICING", CyberEmerald)
          Spacer(Modifier.height(8.dp))
          Text(
            "You scored ${uiState.quizCorrectCount} / $total ($pct%)",
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            color = CyberText,
          )
          Spacer(Modifier.height(6.dp))
          Text(
            if (pct >= 80) {
              "Great instincts! Share these patterns with family members—especially elders."
            } else {
              "Review the Threat Guide to sharpen your eye for QR traps, APK files, and digital arrest calls."
            },
            color = CyberMuted,
            fontSize = 13.sp,
          )
          Spacer(Modifier.height(14.dp))
          Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
              onClick = onRestart,
              colors = ButtonDefaults.buttonColors(containerColor = CyberAccent, contentColor = Color(0xFF06131F)),
            ) {
              Text("Play Again", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(onClick = onGoHygiene) {
              Text("Hygiene & SOS", color = CyberText)
            }
          }
        }
      }
    } else {
      item {
        CyberCardBox {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            StatusPill("Scenario ${uiState.quizIndex + 1} of ${scenarios.size}", CyberAccent)
            Text("Score: ${uiState.quizCorrectCount}", color = CyberMuted, fontWeight = FontWeight.SemiBold)
          }

          Spacer(Modifier.height(10.dp))
          Surface(
            color = CyberInput,
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, Color.White.copy(alpha = 0.12f)),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(modifier = Modifier.padding(14.dp)) {
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusPill(scenario.channel, CyberAccent)
                Text(scenario.sender, color = CyberMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
              }
              Spacer(Modifier.height(8.dp))
              Text(scenario.message, color = CyberText, fontSize = 15.sp)
            }
          }

          Spacer(Modifier.height(14.dp))
          scenario.options.forEachIndexed { idx, optText ->
            val selected = uiState.quizSelectedOption
            val borderColor = when {
              selected == null -> Color.White.copy(alpha = 0.16f)
              idx == scenario.correctOption -> CyberEmerald
              idx == selected -> CyberCrimson
              else -> Color.White.copy(alpha = 0.1f)
            }
            val bgColor = when {
              selected == null -> CyberSurface
              idx == scenario.correctOption -> CyberEmerald.copy(alpha = 0.16f)
              idx == selected -> CyberCrimson.copy(alpha = 0.16f)
              else -> CyberSurface
            }

            Surface(
              color = bgColor,
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, borderColor),
              modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 8.dp)
                .clickable(enabled = selected == null) { onAnswer(idx) },
            ) {
              Text(
                text = optText,
                color = CyberText,
                fontSize = 14.sp,
                modifier = Modifier.padding(13.dp),
              )
            }
          }

          uiState.quizSelectedOption?.let { chosen ->
            val isCorrect = chosen == scenario.correctOption
            Spacer(Modifier.height(8.dp))
            Surface(
              color = CyberInput,
              shape = RoundedCornerShape(12.dp),
              border = BorderStroke(1.dp, Color.White.copy(alpha = 0.16f)),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Column(modifier = Modifier.padding(14.dp)) {
                Text(
                  text = if (isCorrect) "✅ Smart call! That's the safest response." else "❌ Risky choice — here is why:",
                  fontWeight = FontWeight.Bold,
                  color = CyberText,
                )
                Spacer(Modifier.height(6.dp))
                Text(scenario.explanation, color = CyberMuted, fontSize = 13.sp)
                if (scenario.redFlags.isNotEmpty()) {
                  Spacer(Modifier.height(8.dp))
                  FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    scenario.redFlags.forEach { flag ->
                      StatusPill("🚩 $flag", CyberCrimson)
                    }
                  }
                }
                Spacer(Modifier.height(12.dp))
                Button(
                  onClick = onNext,
                  colors = ButtonDefaults.buttonColors(containerColor = CyberAccent, contentColor = Color(0xFF06131F)),
                ) {
                  Text(
                    text = if (uiState.quizIndex + 1 < scenarios.size) "Next Scenario →" else "Finish & Save Score",
                    fontWeight = FontWeight.Bold,
                  )
                }
              }
            }
          }
        }
      }
    }

    item { Spacer(Modifier.height(8.dp)) }
  }
}

@Composable
private fun GuideScreen(
  searchQuery: String,
  selectedCategory: String,
  onSearchChange: (String) -> Unit,
  onCategorySelect: (String) -> Unit,
) {
  val categories = listOf("All") + FraudEngine.scamEncyclopedia.map { it.category }.distinct()
  val q = searchQuery.trim().lowercase()
  val filtered = FraudEngine.scamEncyclopedia.filter { scam ->
    val matchesCat = selectedCategory == "All" || scam.category == selectedCategory
    val haystack = "${scam.title} ${scam.summary} ${scam.howItWorks} ${scam.redFlags.joinToString(" ")}".lowercase()
    matchesCat && (q.isEmpty() || haystack.contains(q))
  }

  LazyColumn(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    item { Spacer(Modifier.height(4.dp)) }
    item {
      Text("Digital Fraud Guide", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = CyberText)
      Spacer(Modifier.height(8.dp))
      OutlinedTextField(
        value = searchQuery,
        onValueChange = onSearchChange,
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
        placeholder = { Text("Search threats (e.g., UPI, APK, arrest)...", color = CyberMuted) },
        colors = OutlinedTextFieldDefaults.colors(
          focusedContainerColor = CyberCard,
          unfocusedContainerColor = CyberCard,
          focusedTextColor = CyberText,
          unfocusedTextColor = CyberText,
          focusedBorderColor = CyberAccent,
          unfocusedBorderColor = Color.White.copy(alpha = 0.16f),
        ),
      )
      Spacer(Modifier.height(8.dp))
      Row(
        modifier = Modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        categories.forEach { cat ->
          FilterChip(
            selected = selectedCategory == cat,
            onClick = { onCategorySelect(cat) },
            label = { Text(cat, fontSize = 12.sp) },
            colors = FilterChipDefaults.filterChipColors(
              containerColor = CyberCard,
              labelColor = CyberMuted,
              selectedContainerColor = CyberAccent.copy(alpha = 0.2f),
              selectedLabelColor = CyberText,
            ),
          )
        }
      }
    }

    if (filtered.isEmpty()) {
      item {
        Text("No fraud guides match your search.", color = CyberMuted)
      }
    } else {
      items(filtered, key = { it.id }) { scam ->
        CyberCardBox {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Text(scam.category, color = CyberAccent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            RiskBadge(scam.severity, scam.severity.label)
          }
          Spacer(Modifier.height(6.dp))
          Text(scam.title, fontWeight = FontWeight.Bold, fontSize = 16.sp, color = CyberText)
          Spacer(Modifier.height(4.dp))
          Text(scam.summary, color = CyberMuted, fontSize = 13.sp)
          Spacer(Modifier.height(10.dp))
          Text("HOW IT WORKS", color = CyberMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
          Text(scam.howItWorks, color = CyberText, fontSize = 13.sp)
          Spacer(Modifier.height(8.dp))
          Text("RED FLAGS", color = CyberMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
          scam.redFlags.forEach { rf -> Text("• $rf", color = CyberText, fontSize = 13.sp) }
          Spacer(Modifier.height(8.dp))
          Text("HOW TO STAY SAFE", color = CyberMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
          scam.prevention.forEach { prev -> Text("• $prev", color = CyberText, fontSize = 13.sp) }
        }
      }
    }

    item { Spacer(Modifier.height(8.dp)) }
  }
}

@Composable
private fun SosAndHygieneScreen(
  snapshot: CyberSafetySnapshot,
  onToggleHygiene: (String, Boolean) -> Unit,
) {
  val context = LocalContext.current

  LazyColumn(
    modifier = Modifier
      .fillMaxSize()
      .padding(horizontal = 16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    item { Spacer(Modifier.height(4.dp)) }

    item {
      CyberCardBox(borderColor = CyberCrimson.copy(alpha = 0.45f)) {
        StatusPill("EMERGENCY GOLDEN HOUR", CyberCrimson)
        Spacer(Modifier.height(6.dp))
        Text("Got Scammed? Act Within 60 Minutes", fontWeight = FontWeight.Bold, fontSize = 18.sp, color = CyberText)
        Spacer(Modifier.height(4.dp))
        Text(
          "Immediate reporting lets banks freeze fraudulent destination accounts before funds are withdrawn.",
          color = CyberMuted,
          fontSize = 13.sp,
        )
        Spacer(Modifier.height(12.dp))
        FraudEngine.helplines.forEach { h ->
          Surface(
            color = CyberInput,
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, Color.White.copy(alpha = 0.12f)),
            modifier = Modifier
              .fillMaxWidth()
              .padding(bottom = 8.dp),
          ) {
            Column(modifier = Modifier.padding(12.dp)) {
              Text(h.region, color = CyberMuted, fontSize = 12.sp)
              Text(h.number, color = Color(0xFFFCA5A5), fontWeight = FontWeight.Bold, fontSize = 17.sp)
              Text(h.note, color = CyberMuted, fontSize = 12.sp)
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (h.dialNumber != null) {
                  TextButton(onClick = {
                    val intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:${h.dialNumber}"))
                    context.startActivity(intent)
                  }) {
                    Text("Call ${h.dialNumber}", color = Color(0xFFFCA5A5), fontWeight = FontWeight.Bold)
                  }
                }
                TextButton(onClick = {
                  val intent = Intent(Intent.ACTION_VIEW, Uri.parse(h.portal))
                  context.startActivity(intent)
                }) {
                  Text("Open Portal", color = CyberAccent)
                }
              }
            }
          }
        }

        HorizontalDivider(color = Color.White.copy(alpha = 0.12f), modifier = Modifier.padding(vertical = 8.dp))
        Text("5-Step Recovery Playbook", fontWeight = FontWeight.Bold, color = CyberText, fontSize = 15.sp)
        Spacer(Modifier.height(8.dp))
        FraudEngine.goldenHourSteps.forEach { step ->
          Text("${step.step}. ${step.title}", fontWeight = FontWeight.SemiBold, color = CyberText, fontSize = 13.sp)
          Text(step.detail, color = CyberMuted, fontSize = 12.sp, modifier = Modifier.padding(bottom = 8.dp))
        }
      }
    }

    item {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text("Cyber Hygiene Checklist", fontWeight = FontWeight.Bold, fontSize = 17.sp, color = CyberText)
        StatusPill("${snapshot.hygieneCompleted} / ${snapshot.hygieneTotal} done", CyberEmerald)
      }
    }

    items(FraudEngine.hygieneItems, key = { it.id }) { item ->
      val checked = item.id in snapshot.completedChecklistIds
      Surface(
        color = CyberCard,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, Color.White.copy(alpha = 0.12f)),
        modifier = Modifier
          .fillMaxWidth()
          .clickable { onToggleHygiene(item.id, !checked) },
      ) {
        Row(
          modifier = Modifier.padding(12.dp),
          verticalAlignment = Alignment.Top,
        ) {
          Checkbox(
            checked = checked,
            onCheckedChange = { onToggleHygiene(item.id, it) },
            colors = CheckboxDefaults.colors(checkedColor = CyberEmerald, checkmarkColor = Color(0xFF052E16)),
          )
          Column(modifier = Modifier.padding(start = 4.dp)) {
            Text(item.title, fontWeight = FontWeight.SemiBold, color = CyberText, fontSize = 14.sp)
            Text(item.detail, color = CyberMuted, fontSize = 12.sp)
          }
        }
      }
    }

    item { Spacer(Modifier.height(8.dp)) }
  }
}

@Composable
private fun CyberCardBox(
  borderColor: Color = Color.White.copy(alpha = 0.12f),
  content: @Composable () -> Unit,
) {
  Card(
    modifier = Modifier.fillMaxWidth(),
    shape = RoundedCornerShape(14.dp),
    colors = CardDefaults.cardColors(containerColor = CyberCard),
    border = BorderStroke(1.dp, borderColor),
  ) {
    Column(modifier = Modifier.padding(16.dp)) {
      content()
    }
  }
}

@Composable
private fun StatusPill(text: String, accent: Color) {
  Surface(
    color = accent.copy(alpha = 0.16f),
    shape = RoundedCornerShape(999.dp),
    border = BorderStroke(1.dp, accent.copy(alpha = 0.38f)),
  ) {
    Text(
      text = text,
      color = accent,
      fontWeight = FontWeight.Bold,
      fontSize = 11.sp,
      modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
    )
  }
}

@Composable
private fun StatMiniBox(value: String, label: String, modifier: Modifier = Modifier) {
  Column(
    modifier = modifier
      .background(CyberInput, RoundedCornerShape(10.dp))
      .padding(vertical = 10.dp, horizontal = 8.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
  ) {
    Text(value, fontWeight = FontWeight.Bold, fontSize = 16.sp, color = CyberText)
    Text(label, fontSize = 11.sp, color = CyberMuted)
  }
}

@Composable
private fun RiskBadge(level: RiskLevel, text: String) {
  val c = riskColor(level)
  Surface(
    color = c.copy(alpha = 0.2f),
    shape = RoundedCornerShape(999.dp),
  ) {
    Text(
      text = text.uppercase(),
      color = c,
      fontWeight = FontWeight.Bold,
      fontSize = 11.sp,
      modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
    )
  }
}

private fun riskColor(level: RiskLevel): Color = when (level) {
  RiskLevel.LOW -> CyberEmerald
  RiskLevel.MEDIUM -> CyberAmber
  RiskLevel.HIGH -> CyberOrange
  RiskLevel.CRITICAL -> CyberCrimson
}

@Preview(showBackground = true)
@Composable
fun CyberShieldPreview() {
  CyberShieldTheme {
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
