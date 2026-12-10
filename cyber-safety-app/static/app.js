(() => {
  const SAMPLE_MESSAGES = {
    kyc: "URGENT: Your SBI YONO account will be suspended today due to pending PAN KYC. Update immediately at http://sbi-kyc-verify-now.xyz/login or share OTP to avoid block.",
    upi: "I am buying your item for Rs 4,500. Please scan this QR code and enter your UPI PIN to receive the refund/payment in your account.",
    arrest: "This is Mumbai Cyber Cell. A FedEx parcel with illegal passports was seized in your name. You are under digital arrest. Stay on Skype and transfer Rs 85,000 to RBI verification account.",
    safe: "Rs 1,249.00 spent on HDFC Bank Card xx4821 at METRO GROCERS on 03-12-26. Not you? Call 18002586161 or block card via HDFC MobileBanking App.",
  };

  let dashboardState = null;
  let scamsData = [];
  let activeCategory = "All";
  let quizScenarios = [];
  let quizIndex = 0;
  let quizCorrect = 0;
  let quizAnswered = false;

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Request failed");
    }
    return data;
  }

  function switchTab(tabName) {
    $$(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    $$(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
  }

  function renderDashboard(state) {
    dashboardState = state;
    const score = state.readiness_score || 0;
    $("#readinessScore").textContent = `${score}%`;
    $("#statHygiene").textContent = `${state.hygiene_completed}/${state.hygiene_total}`;
    $("#statQuiz").textContent = `${state.best_quiz_pct}%`;
    $("#statScans").textContent = `${state.total_scans}`;

    const ring = $("#readinessRing");
    const circumference = 314.16;
    ring.style.strokeDashoffset = String(circumference - (score / 100) * circumference);
    ring.style.stroke = score >= 75 ? "#10b981" : score >= 40 ? "#f59e0b" : "#38bdf8";

    const badge = $("#readinessBadge");
    if (score >= 80) {
      badge.textContent = "Cyber Resilient";
    } else if (score >= 45) {
      badge.textContent = "Building Defenses";
    } else {
      badge.textContent = "Getting Started";
    }

    renderRecentScans(state.recent_scans || []);
    renderChecklist(state.checklist || [], state.hygiene_completed, state.hygiene_total);
  }

  function renderRecentScans(scans) {
    const container = $("#recentScansList");
    container.textContent = "";
    if (!scans.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No scans recorded yet. Try testing a sample in the Scam Analyzer.";
      container.appendChild(p);
      return;
    }

    scans.forEach((scan) => {
      const row = document.createElement("div");
      row.className = "recent-scan-row";

      const snippet = document.createElement("span");
      snippet.className = "recent-scan-snippet";
      snippet.textContent = scan.snippet;

      const badge = document.createElement("span");
      badge.className = `risk-level-badge risk-${scan.risk_level}`;
      badge.textContent = `${scan.risk_level} (${scan.risk_score})`;

      row.append(snippet, badge);
      container.appendChild(row);
    });
  }

  // Analyzer
  async function runAnalyzer() {
    const input = $("#analyzerInput").value.trim();
    const errEl = $("#analyzerError");
    errEl.classList.add("hidden");

    if (!input) {
      errEl.textContent = "Please paste a message, phone prompt, or URL to analyze.";
      errEl.classList.remove("hidden");
      return;
    }

    try {
      const result = await apiFetch("/api/analyze", {
        method: "POST",
        body: JSON.stringify({ text: input }),
      });
      renderAnalysisResult(result);
      const refreshed = await apiFetch("/api/state");
      renderDashboard(refreshed);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  }

  function renderAnalysisResult(res) {
    $("#analyzerPlaceholder").classList.add("hidden");
    $("#analyzerResultBody").classList.remove("hidden");

    const badge = $("#riskLevelBadge");
    badge.className = `risk-level-badge risk-${res.risk_level}`;
    badge.textContent = res.risk_level;

    $("#riskScoreText").textContent = `${res.risk_score} / 100`;
    const bar = $("#riskBarFill");
    bar.style.width = `${res.risk_score}%`;
    const colorMap = {
      Low: "#10b981",
      Medium: "#f59e0b",
      High: "#f97316",
      Critical: "#ef4444",
    };
    bar.style.background = colorMap[res.risk_level] || "#38bdf8";

    $("#riskVerdict").textContent = res.verdict;

    const urlWrap = $("#urlsDetectedWrap");
    const urlList = $("#urlsDetectedList");
    urlList.textContent = "";
    if (res.urls_detected && res.urls_detected.length) {
      urlWrap.classList.remove("hidden");
      res.urls_detected.forEach((u) => {
        const li = document.createElement("li");
        li.textContent = u;
        urlList.appendChild(li);
      });
    } else {
      urlWrap.classList.add("hidden");
    }

    const findingsList = $("#findingsList");
    findingsList.textContent = "";
    if (!res.findings.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No known phishing links, credential traps, or coercion patterns matched.";
      findingsList.appendChild(empty);
    } else {
      res.findings.forEach((f) => {
        const item = document.createElement("div");
        item.className = `finding-item sev-${f.severity}`;

        const title = document.createElement("div");
        title.className = "finding-title";
        title.textContent = `${f.title} (+${f.weight})`;

        const detail = document.createElement("p");
        detail.className = "finding-detail";
        detail.textContent = f.detail;

        item.append(title, detail);
        findingsList.appendChild(item);
      });
    }

    const recsList = $("#recommendationsList");
    recsList.textContent = "";
    res.recommendations.forEach((rec) => {
      const li = document.createElement("li");
      li.textContent = rec;
      recsList.appendChild(li);
    });
  }

  // Quiz
  function renderQuizQuestion() {
    if (!quizScenarios.length) return;
    $("#quizContainer").classList.remove("hidden");
    $("#quizSummary").classList.add("hidden");
    $("#quizFeedback").classList.add("hidden");
    quizAnswered = false;

    const q = quizScenarios[quizIndex];
    $("#quizCounter").textContent = `Scenario ${quizIndex + 1} of ${quizScenarios.length}`;
    $("#quizScoreLive").textContent = `Score: ${quizCorrect}`;
    $("#quizChannel").textContent = q.channel;
    $("#quizSender").textContent = q.sender;
    $("#quizMessage").textContent = q.message;

    const optionsWrap = $("#quizOptions");
    optionsWrap.textContent = "";
    q.options.forEach((optText, idx) => {
      const btn = document.createElement("button");
      btn.className = "quiz-opt-btn";
      btn.textContent = optText;
      btn.addEventListener("click", () => handleQuizAnswer(idx));
      optionsWrap.appendChild(btn);
    });
  }

  function handleQuizAnswer(selectedIdx) {
    if (quizAnswered) return;
    quizAnswered = true;
    const q = quizScenarios[quizIndex];
    const isCorrect = selectedIdx === q.correct_option;
    if (isCorrect) quizCorrect += 1;

    $$(".quiz-opt-btn").forEach((btn, idx) => {
      btn.disabled = true;
      if (idx === q.correct_option) btn.classList.add("correct");
      else if (idx === selectedIdx && !isCorrect) btn.classList.add("wrong");
    });

    $("#quizScoreLive").textContent = `Score: ${quizCorrect}`;
    const titleEl = $("#quizFeedbackTitle");
    titleEl.textContent = isCorrect ? "✅ Smart call! That's the safest response." : "❌ Risky choice — here is why:";
    $("#quizFeedbackExplanation").textContent = q.explanation;

    const tagsEl = $("#quizRedFlags");
    tagsEl.textContent = "";
    (q.red_flags || []).forEach((flag) => {
      const span = document.createElement("span");
      span.className = "redflag-tag";
      span.textContent = `🚩 ${flag}`;
      tagsEl.appendChild(span);
    });

    $("#quizNextBtn").textContent =
      quizIndex + 1 < quizScenarios.length ? "Next Scenario →" : "Finish & Save Score";
    $("#quizFeedback").classList.remove("hidden");
  }

  async function advanceQuiz() {
    if (quizIndex + 1 < quizScenarios.length) {
      quizIndex += 1;
      renderQuizQuestion();
      return;
    }

    $("#quizContainer").classList.add("hidden");
    $("#quizSummary").classList.remove("hidden");

    const total = quizScenarios.length;
    const pct = Math.round((quizCorrect / total) * 100);
    $("#quizSummaryHeading").textContent = `You scored ${quizCorrect} / ${total} (${pct}%)`;
    $("#quizSummaryBadge").textContent = pct >= 80 ? "Scam Spotter Pro" : "Keep Practicing";
    $("#quizSummaryNote").textContent =
      pct >= 80
        ? "Great instincts! Share these patterns with family members—especially elders—who may be targeted by urgent calls."
        : "Review the Threat Guide to sharpen your eye for QR traps, APK files, and digital arrest intimidation.";

    try {
      const updated = await apiFetch("/api/quiz/score", {
        method: "POST",
        body: JSON.stringify({ correct_count: quizCorrect, total_count: total }),
      });
      renderDashboard(updated);
    } catch (err) {
      console.error("Failed to save quiz score:", err);
    }
  }

  // Encyclopedia
  function renderEncyclopedia() {
    const query = $("#scamSearchInput").value.trim().toLowerCase();
    const filtered = scamsData.filter((scam) => {
      const matchesCat = activeCategory === "All" || scam.category === activeCategory;
      const haystack = `${scam.title} ${scam.summary} ${scam.how_it_works} ${scam.red_flags.join(" ")}`.toLowerCase();
      return matchesCat && (!query || haystack.includes(query));
    });

    const grid = $("#scamsGrid");
    grid.textContent = "";

    if (!filtered.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No fraud guides match your current search or filter.";
      grid.appendChild(empty);
      return;
    }

    filtered.forEach((scam) => {
      const card = document.createElement("article");
      card.className = "card scam-card";

      const top = document.createElement("div");
      top.className = "scam-card-top";

      const cat = document.createElement("span");
      cat.className = "scam-category";
      cat.textContent = scam.category;

      const sev = document.createElement("span");
      sev.className = `risk-level-badge risk-${scam.severity}`;
      sev.textContent = scam.severity;
      top.append(cat, sev);

      const h3 = document.createElement("h3");
      h3.textContent = scam.title;

      const summary = document.createElement("p");
      summary.className = "muted";
      summary.textContent = scam.summary;

      const howHead = document.createElement("div");
      howHead.className = "scam-subhead";
      howHead.textContent = "How It Works";

      const howText = document.createElement("p");
      howText.textContent = scam.how_it_works;

      const rfHead = document.createElement("div");
      rfHead.className = "scam-subhead";
      rfHead.textContent = "Red Flags";

      const rfList = document.createElement("ul");
      rfList.className = "scam-list";
      scam.red_flags.forEach((r) => {
        const li = document.createElement("li");
        li.textContent = r;
        rfList.appendChild(li);
      });

      const prevHead = document.createElement("div");
      prevHead.className = "scam-subhead";
      prevHead.textContent = "How To Stay Safe";

      const prevList = document.createElement("ul");
      prevList.className = "scam-list";
      scam.prevention.forEach((p) => {
        const li = document.createElement("li");
        li.textContent = p;
        prevList.appendChild(li);
      });

      card.append(top, h3, summary, howHead, howText, rfHead, rfList, prevHead, prevList);
      grid.appendChild(card);
    });
  }

  function renderCategoryPills() {
    const categories = ["All", ...new Set(scamsData.map((s) => s.category))];
    const wrap = $("#scamCategories");
    wrap.textContent = "";
    categories.forEach((cat) => {
      const btn = document.createElement("button");
      btn.className = `cat-pill ${cat === activeCategory ? "active" : ""}`;
      btn.textContent = cat;
      btn.addEventListener("click", () => {
        activeCategory = cat;
        renderCategoryPills();
        renderEncyclopedia();
      });
      wrap.appendChild(btn);
    });
  }

  // Hygiene & Emergency
  function renderChecklist(items, completedCount, totalCount) {
    $("#checklistCounter").textContent = `${completedCount} / ${totalCount} done`;
    const wrap = $("#checklistItems");
    wrap.textContent = "";

    items.forEach((item) => {
      const label = document.createElement("label");
      label.className = "checklist-item";

      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = Boolean(item.completed);
      checkbox.addEventListener("change", async () => {
        try {
          const updated = await apiFetch("/api/checklist", {
            method: "POST",
            body: JSON.stringify({ item_id: item.id, completed: checkbox.checked }),
          });
          renderDashboard(updated);
        } catch (err) {
          checkbox.checked = !checkbox.checked;
        }
      });

      const textWrap = document.createElement("div");
      const title = document.createElement("div");
      title.className = "checklist-title";
      title.textContent = item.title;

      const detail = document.createElement("div");
      detail.className = "checklist-detail";
      detail.textContent = item.detail;

      textWrap.append(title, detail);
      label.append(checkbox, textWrap);
      wrap.appendChild(label);
    });
  }

  function renderEmergency(playbook) {
    const helplinesGrid = $("#helplinesGrid");
    helplinesGrid.textContent = "";
    (playbook.helplines || []).forEach((h) => {
      const box = document.createElement("div");
      box.className = "helpline-box";

      const reg = document.createElement("div");
      reg.className = "helpline-region";
      reg.textContent = h.region;

      const num = document.createElement("div");
      num.className = "helpline-number";
      num.textContent = h.number;

      const link = document.createElement("a");
      link.className = "helpline-portal";
      link.href = h.portal;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = h.portal;

      const note = document.createElement("p");
      note.className = "muted";
      note.style.fontSize = "0.8rem";
      note.style.margin = "6px 0 0";
      note.textContent = h.note;

      box.append(reg, num, link, note);
      helplinesGrid.appendChild(box);
    });

    const playbookList = $("#playbookList");
    playbookList.textContent = "";
    (playbook.golden_hour_steps || []).forEach((s) => {
      const li = document.createElement("li");
      const strong = document.createElement("strong");
      strong.textContent = s.title;
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent = s.detail;
      li.append(strong, span);
      playbookList.appendChild(li);
    });
  }

  function wireEvents() {
    $$(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $$("[data-nav]").forEach((el) => {
      el.addEventListener("click", () => switchTab(el.dataset.nav));
    });

    $("#sosQuickBtn").addEventListener("click", () => switchTab("hygiene"));

    $$(".chip[data-sample]").forEach((chip) => {
      chip.addEventListener("click", () => {
        $("#analyzerInput").value = SAMPLE_MESSAGES[chip.dataset.sample] || "";
        runAnalyzer();
      });
    });

    $("#analyzeBtn").addEventListener("click", runAnalyzer);
    $("#clearAnalyzerBtn").addEventListener("click", () => {
      $("#analyzerInput").value = "";
      $("#analyzerError").classList.add("hidden");
      $("#analyzerPlaceholder").classList.remove("hidden");
      $("#analyzerResultBody").classList.add("hidden");
    });

    $("#quizNextBtn").addEventListener("click", advanceQuiz);
    $("#quizRestartBtn").addEventListener("click", () => {
      quizIndex = 0;
      quizCorrect = 0;
      renderQuizQuestion();
    });

    $("#scamSearchInput").addEventListener("input", renderEncyclopedia);
  }

  async function init() {
    wireEvents();
    try {
      const [state, scamsRes, quizRes, emergencyRes] = await Promise.all([
        apiFetch("/api/state"),
        apiFetch("/api/scams"),
        apiFetch("/api/quiz"),
        apiFetch("/api/emergency"),
      ]);
      renderDashboard(state);

      scamsData = scamsRes.scams || [];
      renderCategoryPills();
      renderEncyclopedia();

      quizScenarios = quizRes.scenarios || [];
      renderQuizQuestion();

      renderEmergency(emergencyRes);
    } catch (err) {
      console.error("Initialization error:", err);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
