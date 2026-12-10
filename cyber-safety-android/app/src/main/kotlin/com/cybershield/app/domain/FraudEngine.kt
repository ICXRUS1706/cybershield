package com.cybershield.app.domain

import java.net.URI
// FraudEngine checks links and messages for common scam warning signs.
enum class RiskLevel(val label: String) {
  LOW("Low"),
  MEDIUM("Medium"),
  HIGH("High"),
  CRITICAL("Critical"),
}

data class Finding(
  val code: String,
  val title: String,
  val detail: String,
  val weight: Int,
  val severity: RiskLevel,
)

data class AnalysisResult(
  val riskScore: Int,
  val riskLevel: RiskLevel,
  val verdict: String,
  val urlsDetected: List<String>,
  val findings: List<Finding>,
  val recommendations: List<String>,
)

data class ScamGuide(
  val id: String,
  val title: String,
  val category: String,
  val severity: RiskLevel,
  val summary: String,
  val howItWorks: String,
  val redFlags: List<String>,
  val prevention: List<String>,
)

data class QuizScenario(
  val id: String,
  val channel: String,
  val sender: String,
  val message: String,
  val isScam: Boolean,
  val options: List<String>,
  val correctOption: Int,
  val explanation: String,
  val redFlags: List<String>,
)

data class HygieneItem(
  val id: String,
  val title: String,
  val detail: String,
)

data class HelplineInfo(
  val region: String,
  val number: String,
  val dialNumber: String?,
  val portal: String,
  val note: String,
)

data class PlaybookStep(
  val step: Int,
  val title: String,
  val detail: String,
)

object FraudEngine {
  private val shortenerDomains = setOf(
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd", "shorturl.at", "tiny.cc"
  )

  private val suspiciousTlds = setOf(
    ".xyz", ".top", ".club", ".click", ".link", ".buzz", ".tk", ".ml", ".ga", ".cf", ".work", ".icu"
  )

  private val trustedBrandDomains = mapOf(
    "sbi" to listOf("sbi.co.in", "onlinesbi.sbi"),
    "hdfc" to listOf("hdfcbank.com"),
    "icici" to listOf("icicibank.com"),
    "axis" to listOf("axisbank.com"),
    "paytm" to listOf("paytm.com"),
    "phonepe" to listOf("phonepe.com"),
    "google" to listOf("google.com", "accounts.google.com"),
    "amazon" to listOf("amazon.in", "amazon.com"),
    "paypal" to listOf("paypal.com"),
  )

  private val urlRegex = Regex(
    """(https?://[^\s<>'"()]+|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>'"()]*)?)"""
  )
  private val ipUrlRegex = Regex("""^https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)""")
  private val apkRegex = Regex("""\b[\w.-]+\.apk\b""", RegexOption.IGNORE_CASE)

  private val credentialRegex = Regex(
    """\b(otp|one[- ]time password|cvv|atm pin|upi pin|mpin|netbanking password)\b"""
  )
  private val credentialActionRegex = Regex(
    """\b(share|send|enter|verify|confirm|tell|provide|claim|receive)\b"""
  )
  private val upiMentionRegex = Regex("""\b(upi|qr|qr code|collect request|gpay|phonepe|paytm)\b""")
  private val upiRewardRegex = Regex("""\b(receive|refund|cashback|claim|prize|credit)\b""")
  private val upiActionRegex = Regex("""\b(scan|pin|approve|accept)\b""")
  private val urgencyRegex = Regex(
    """\b(urgent|immediately|suspended|blocked|deactivated|disconnected|last warning|within 24 hours|expires today|kyc pending|pan update)\b"""
  )
  private val authorityRegex = Regex(
    """\b(digital arrest|cyber cell|narcotics|customs|fedex parcel|illegal parcel|cbi|arrest warrant|rbi verification|money laundering)\b"""
  )
  private val remoteAccessRegex = Regex(
    """\b(anydesk|teamviewer|quicksupport|rustdesk|screen[- ]share|remote access)\b"""
  )
  private val financialBaitRegex = Regex(
    """\b(congratulations|you won|lottery|jackpot|earn daily|part[- ]time job|like videos|telegram|prepaid task|unlock withdrawal|deposit first)\b"""
  )

  fun analyzeContent(rawText: String): AnalysisResult {
    val cleaned = rawText.trim()
    require(cleaned.isNotEmpty()) { "Please enter a message or URL to analyze." }

    val lower = cleaned.lowercase()
    val findings = mutableListOf<Finding>()

    fun addFinding(code: String, title: String, detail: String, weight: Int, severity: RiskLevel) {
      if (findings.none { it.code == code }) {
        findings += Finding(code, title, detail, weight, severity)
      }
    }

    if (credentialRegex.containsMatchIn(lower) && credentialActionRegex.containsMatchIn(lower)) {
      addFinding(
        "credential_request",
        "Requests Sensitive Credentials (OTP / PIN / CVV)",
        "Legitimate banks and support teams never ask you to share or enter OTPs, PINs, or CVVs to verify or receive money.",
        35,
        RiskLevel.CRITICAL,
      )
    }

    if (
      upiMentionRegex.containsMatchIn(lower) &&
      upiRewardRegex.containsMatchIn(lower) &&
      upiActionRegex.containsMatchIn(lower)
    ) {
      addFinding(
        "upi_receive_trap",
        "UPI / QR 'Pay-to-Receive' Trap",
        "Scanning a QR code or entering a UPI PIN always sends money out—never receives funds.",
        40,
        RiskLevel.CRITICAL,
      )
    }

    if (urgencyRegex.containsMatchIn(lower)) {
      addFinding(
        "urgency_threat",
        "Artificial Urgency or Account Block Threat",
        "Scammers manufacture panic ('blocked today', 'KYC pending') so you click without verifying.",
        22,
        RiskLevel.HIGH,
      )
    }

    if (authorityRegex.containsMatchIn(lower)) {
      addFinding(
        "authority_impersonation",
        "Authority / 'Digital Arrest' Impersonation Signal",
        "Law enforcement never places anyone under 'digital arrest' or demands verification transfers over calls.",
        45,
        RiskLevel.CRITICAL,
      )
    }

    if (remoteAccessRegex.containsMatchIn(lower)) {
      addFinding(
        "remote_access",
        "Remote Screen-Sharing App Mentioned",
        "Granting AnyDesk or TeamViewer access lets attackers see OTPs and control your banking apps.",
        40,
        RiskLevel.CRITICAL,
      )
    }

    if (apkRegex.containsMatchIn(cleaned)) {
      addFinding(
        "apk_attachment",
        "Suspicious Android '.apk' File Reference",
        "APK files outside official app stores are a common delivery method for banking spyware.",
        45,
        RiskLevel.CRITICAL,
      )
    }

    if (financialBaitRegex.containsMatchIn(lower)) {
      addFinding(
        "financial_bait",
        "Unrealistic Reward or Prepaid Task Bait",
        "Promises of easy daily income, surprise prizes, or upfront deposits to unlock earnings indicate fraud.",
        28,
        RiskLevel.HIGH,
      )
    }

    val detectedUrls = mutableListOf<String>()
    for (match in urlRegex.findAll(cleaned)) {
      val rawUrl = match.value
      if ("@" in rawUrl) continue
      val normalized =
        if (rawUrl.startsWith("http://", ignoreCase = true) || rawUrl.startsWith("https://", ignoreCase = true)) {
          rawUrl
        } else {
          "http://$rawUrl"
        }
      val host = runCatching { URI(normalized).host?.lowercase().orEmpty() }.getOrDefault("")
      if (host.isEmpty() || "." !in host) continue

      detectedUrls += rawUrl

      if (ipUrlRegex.containsMatchIn(normalized)) {
        addFinding(
          "ip_url",
          "Raw IP Address URL",
          "Link points directly to an IP address ($host) instead of a legitimate domain.",
          35,
          RiskLevel.CRITICAL,
        )
      }

      if (rawUrl.startsWith("http://", ignoreCase = true)) {
        addFinding(
          "insecure_http",
          "Unencrypted HTTP Link",
          "Link uses unencrypted http:// ($host); banking and government portals use HTTPS.",
          15,
          RiskLevel.MEDIUM,
        )
      }

      if (host in shortenerDomains) {
        addFinding(
          "shortened_url",
          "Shortened / Masked URL",
          "URL shortener ($host) hides the real destination domain.",
          20,
          RiskLevel.HIGH,
        )
      }

      val matchedTld = suspiciousTlds.firstOrNull { host.endsWith(it) }
      if (matchedTld != null) {
        addFinding(
          "suspicious_tld",
          "High-Risk Domain Extension ($matchedTld)",
          "Domain '$host' uses '$matchedTld', frequently abused in phishing campaigns.",
          22,
          RiskLevel.HIGH,
        )
      }

      for ((brand, officialDomains) in trustedBrandDomains) {
        val isOfficial = officialDomains.any { host == it || host.endsWith(".$it") }
        if (brand in host && !isOfficial) {
          addFinding(
            "brand_spoof_$brand",
            "Possible '${brand.uppercase()}' Domain Impersonation",
            "Domain '$host' mentions '$brand' but is not an official domain (${officialDomains.joinToString(", ")}).",
            38,
            RiskLevel.CRITICAL,
          )
        }
      }
    }

    val score = minOf(100, findings.sumOf { it.weight })
    val (riskLevel, verdict) = when {
      score >= 70 -> RiskLevel.CRITICAL to "High Probability of Scam — Do NOT click, reply, install, or pay."
      score >= 40 -> RiskLevel.HIGH to "Likely Fraudulent — Strong scam indicators detected. Verify independently."
      score >= 15 -> RiskLevel.MEDIUM to "Caution Advised — Contains suspicious traits. Double-check via official channels."
      else -> RiskLevel.LOW to "No Obvious Scam Signals Detected — Still verify sender identity before acting."
    }

    return AnalysisResult(
      riskScore = score,
      riskLevel = riskLevel,
      verdict = verdict,
      urlsDetected = detectedUrls,
      findings = findings,
      recommendations = buildRecommendations(findings, riskLevel),
    )
  }

  private fun buildRecommendations(findings: List<Finding>, riskLevel: RiskLevel): List<String> {
    val codes = findings.map { it.code }.toSet()
    val recs = mutableListOf<String>()

    if ("upi_receive_trap" in codes || "credential_request" in codes) {
      recs += "Never enter your UPI PIN, OTP, or CVV—no PIN is ever needed to receive funds."
    }
    if ("remote_access" in codes || "apk_attachment" in codes) {
      recs += "Do not install any .apk file or screen-sharing app; uninstall immediately if already installed."
    }
    if ("authority_impersonation" in codes) {
      recs += "Hang up immediately. Verify any legal claim with your local police station or call 1930."
    }
    if (
      codes.any { it in setOf("shortened_url", "suspicious_tld", "ip_url", "insecure_http") } ||
      codes.any { it.startsWith("brand_spoof_") }
    ) {
      recs += "Do not click the link. Open the official organization's app or website manually."
    }

    if (recs.isEmpty()) {
      if (riskLevel == RiskLevel.LOW) {
        recs += "Even with low risk signals, confirm unexpected financial requests via a trusted phone number."
      } else {
        recs += "Pause before acting, verify through an official helpline, and report fraud at 1930 / cybercrime.gov.in."
      }
    }

    recs += "If you already shared credentials or transferred money, call 1930 and your bank immediately."
    return recs
  }

  val sampleMessages = listOf(
    "Fake KYC SMS" to "URGENT: Your SBI YONO account will be suspended today due to pending PAN KYC. Update immediately at http://sbi-kyc-verify-now.xyz/login or share OTP to avoid block.",
    "UPI QR Refund" to "I am buying your item for Rs 4,500. Please scan this QR code and enter your UPI PIN to receive the refund/payment in your account.",
    "Digital Arrest" to "This is Mumbai Cyber Cell. A FedEx parcel with illegal passports was seized in your name. You are under digital arrest. Stay on Skype and transfer Rs 85,000 to RBI verification account.",
    "Safe Alert" to "Rs 1,249.00 spent on HDFC Bank Card xx4821 at METRO GROCERS on 03-12-26. Not you? Call 18002586161 or block card via HDFC MobileBanking App.",
  )

  val scamEncyclopedia = listOf(
    ScamGuide(
      id = "upi-collect-qr",
      title = "UPI Collect & QR Code Fraud",
      category = "Payment Fraud",
      severity = RiskLevel.CRITICAL,
      summary = "Scammers trick victims into scanning a QR code or approving a UPI 'Collect' request by claiming they are sending money.",
      howItWorks = "You NEVER need to enter your UPI PIN or scan a QR code to receive money. Fraudsters send a debit request disguised as a credit alert.",
      redFlags = listOf(
        "Buyer asks you to scan a QR code to receive payment",
        "Message says 'Enter UPI PIN to claim refund or cashback'",
        "Urgency to approve a pending collect request before expiry",
      ),
      prevention = listOf(
        "Never enter your UPI PIN to receive funds",
        "Check whether the prompt says 'Pay' vs 'Receive'",
        "Set a conservative daily UPI limit in your banking app",
      ),
    ),
    ScamGuide(
      id = "digital-arrest",
      title = "Digital Arrest & Authority Impersonation",
      category = "Impersonation",
      severity = RiskLevel.CRITICAL,
      summary = "Fraudsters pose as police, CBI, customs, or telecom officials on video calls claiming your ID or parcel is linked to a crime.",
      howItWorks = "Victims are kept on continuous video calls, shown fake warrants, and coerced into transferring funds to 'verify' bank accounts.",
      redFlags = listOf(
        "Threat of immediate arrest over phone or video call",
        "Demand to stay on camera and hide the call from family",
        "Demand to transfer funds to an 'RBI/government verification account'",
      ),
      prevention = listOf(
        "Law enforcement never conducts 'digital arrests' or demands money on video calls",
        "Hang up immediately and verify via local police or 1930",
        "Never transfer money to prove innocence",
      ),
    ),
    ScamGuide(
      id = "kyc-otp-phishing",
      title = "Fake KYC Update & Account Suspension",
      category = "Phishing",
      severity = RiskLevel.HIGH,
      summary = "SMS, WhatsApp, or email alerts warn that your bank account, PAN, SIM, or power will be cut off unless you update KYC via a link.",
      howItWorks = "Links lead to lookalike portals that steal login credentials, card details, and OTPs—or push remote-access tools.",
      redFlags = listOf(
        "Shortened URLs (bit.ly, tinyurl) or misspelled bank domains",
        "24-hour disconnection or account freeze threats",
        "Requests for OTP, CVV, ATM PIN, or remote-access tools",
      ),
      prevention = listOf(
        "Always open your bank's official app directly",
        "Never share OTPs or PINs with anyone claiming to be support",
        "Inspect domain spellings character-by-character",
      ),
    ),
    ScamGuide(
      id = "remote-access-apk",
      title = "Malicious APK & Screen-Sharing Scams",
      category = "Malware",
      severity = RiskLevel.CRITICAL,
      summary = "Scammers send Android '.apk' files (fake wedding invites, courier apps) or ask you to install AnyDesk/TeamViewer.",
      howItWorks = "Installing an unknown APK or granting screen-sharing access lets attackers read SMS OTPs and hijack banking apps silently.",
      redFlags = listOf(
        "WhatsApp message with an '.apk' file like 'Wedding_Invite.apk'",
        "Support asks you to install AnyDesk, QuickSupport, or RustDesk",
        "Phone prompts to 'Allow installation from unknown sources'",
      ),
      prevention = listOf(
        "Install apps ONLY from Google Play Store",
        "Never grant Accessibility or SMS permissions to unverified apps",
        "Never share screen-sharing codes with strangers",
      ),
    ),
    ScamGuide(
      id = "task-job-scam",
      title = "Part-Time Task & Prepaid Review Scams",
      category = "Financial Fraud",
      severity = RiskLevel.HIGH,
      summary = "Unsolicited WhatsApp/Telegram messages offer high daily pay for liking videos, rating hotels, or completing 'prepaid merchant tasks'.",
      howItWorks = "Scammers pay tiny initial sums (Rs 150-500) to earn trust, then demand escalating deposits to 'unlock' withdrawals.",
      redFlags = listOf(
        "Unsolicited offer promising Rs 3,000-10,000/day for clicks",
        "Recruitment pushed onto Telegram VIP channels",
        "Requiring upfront deposits to withdraw your own earnings",
      ),
      prevention = listOf(
        "Legitimate employers never ask workers to pay money to earn wages",
        "Block and report unsolicited Telegram/WhatsApp task offers",
        "Never pay 'unlock fees' to recover trapped deposits",
      ),
    ),
    ScamGuide(
      id = "ai-voice-deepfake",
      title = "AI Voice Cloning & Emergency Family Scam",
      category = "Social Engineering",
      severity = RiskLevel.HIGH,
      summary = "Attackers clone a loved one's voice from social videos and call from an unknown number claiming an urgent accident or arrest.",
      howItWorks = "Using panic and synthetic voice audio, scammers push you to transfer money immediately before verifying directly.",
      redFlags = listOf(
        "Urgent distress call from an unfamiliar number asking for instant transfer",
        "Caller refuses to let you call back on their saved number",
        "Request to send money to a stranger's UPI ID",
      ),
      prevention = listOf(
        "Hang up and call your family member directly on their saved number",
        "Agree on a private family safe-word for emergencies",
        "Restrict public audio/video visibility on social media",
      ),
    ),
  )

  val quizScenarios = listOf(
    QuizScenario(
      id = "q1",
      channel = "SMS",
      sender = "AX-BNKALT",
      message = "URGENT: Your SBI YONO account will be suspended today due to pending PAN KYC. Update immediately at http://sbi-kyc-verify-now.xyz/login to avoid block.",
      isScam = true,
      options = listOf(
        "Click the link and enter PAN + netbanking details quickly",
        "Ignore the link, delete the SMS, and check status only inside the official bank app",
        "Reply STOP with your account number to verify",
      ),
      correctOption = 1,
      explanation = "Banks never send unofficial '.xyz' or HTTP links demanding urgent KYC updates. Always verify alerts inside your official banking app.",
      redFlags = listOf("Artificial urgency", "Unofficial .xyz HTTP domain", "KYC suspension threat"),
    ),
    QuizScenario(
      id = "q2",
      channel = "WhatsApp",
      sender = "+91 98XXX XXXXX (OLX Buyer)",
      message = "I'll buy your study table for Rs 4,500 right now. I am sending Rs 4,500 via UPI. Scan this QR code and enter your UPI PIN to receive the amount.",
      isScam = true,
      options = listOf(
        "Scan the QR code and enter PIN since the buyer is paying first",
        "Refuse immediately — entering a UPI PIN sends money out, never receives it",
        "Scan the QR code with a second bank account that has low balance",
      ),
      correctOption = 1,
      explanation = "Scanning a QR code and entering your UPI PIN ALWAYS debits money from your account.",
      redFlags = listOf("Claims PIN is needed to receive money", "Buyer sends a QR code"),
    ),
    QuizScenario(
      id = "q3",
      channel = "Voice / Video Call",
      sender = "Unknown Caller ('Mumbai Cyber Cell')",
      message = "A FedEx parcel in your name with illegal passports was seized. You are under digital arrest. Stay on Skype and transfer Rs 85,000 to RBI verification account.",
      isScam = true,
      options = listOf(
        "Disconnect immediately, block the caller, and report on 1930 / cybercrime.gov.in",
        "Stay on the video call and show your Aadhaar card",
        "Transfer a smaller amount first to verify it is the RBI",
      ),
      correctOption = 0,
      explanation = "'Digital arrest' does not exist in law. Police, CBI, and customs never arrest citizens on video calls or demand verification transfers.",
      redFlags = listOf("'Digital arrest' threat", "Video isolation", "Verification transfer demand"),
    ),
    QuizScenario(
      id = "q4",
      channel = "SMS",
      sender = "HDFCBK",
      message = "Rs 1,249.00 spent on HDFC Bank Card xx4821 at METRO GROCERS on 03-12-26. Not you? Call 18002586161 or block card via HDFC MobileBanking App.",
      isScam = false,
      options = listOf(
        "Recognize it as a standard alert with no phishing link; verify in app if unrecognized",
        "Immediately install AnyDesk as a precaution",
        "Reply to the SMS with your 16-digit card number",
      ),
      correctOption = 0,
      explanation = "This alert has no shortened phishing URL, asks for no OTP/PIN, and directs you to the official mobile app or official toll-free number.",
      redFlags = emptyList(),
    ),
    QuizScenario(
      id = "q5",
      channel = "WhatsApp",
      sender = "Unknown Number",
      message = "You are invited to Ramesh's Wedding! Open the digital invitation card here: Wedding_Card_2026.apk (14.2 MB)",
      isScam = true,
      options = listOf(
        "Download and tap 'Allow from this source' to view the invite",
        "Do NOT install the .apk file; legitimate invitations are images/PDFs, not Android apps",
        "Forward it to friends to ask if they know Ramesh",
      ),
      correctOption = 1,
      explanation = "An '.apk' file is an Android app executable. Installing it gives malware permission to read SMS OTPs and hijack banking apps.",
      redFlags = listOf("'.apk' file disguised as an invite", "Unknown sender"),
    ),
    QuizScenario(
      id = "q6",
      channel = "Telegram",
      sender = "@HR_GlobalTasks",
      message = "Earn Rs 4,000 daily liking YouTube videos! First 3 tasks paid Rs 300. To unlock Task Set #4 (Rs 12,000 bonus), deposit Rs 2,000 to our merchant UPI.",
      isScam = true,
      options = listOf(
        "Deposit Rs 2,000 since they already paid Rs 300 earlier",
        "Stop engaging and block immediately — classic prepaid task scam bait",
        "Deposit Rs 5,000 to reach VIP tier faster",
      ),
      correctOption = 1,
      explanation = "Prepaid task scams pay small initial sums as bait, then trap victims into depositing larger amounts that can never be withdrawn.",
      redFlags = listOf("Unrealistic daily income", "Upfront deposit to unlock earnings"),
    ),
  )

  val hygieneItems = listOf(
    HygieneItem("mfa-enabled", "Enable 2-Factor Authentication (2FA) on email & banking", "Prefer authenticator apps over SMS OTP where supported."),
    HygieneItem("unique-passwords", "Use unique passwords for banking, email, and social accounts", "Never reuse your primary email password on random websites."),
    HygieneItem("upi-limit", "Set a daily UPI & card transaction limit", "Caps losses and disables international/online card use when idle."),
    HygieneItem("app-store-only", "Block unknown-source APK installations on Android", "Install apps strictly from official Google Play Store."),
    HygieneItem("sim-lock", "Enable SIM PIN lock & audit WhatsApp Linked Devices", "Protects against SIM theft and unauthorized web logins."),
    HygieneItem("family-safeword", "Set a family emergency safe-word against AI voice scams", "Always verify urgent distress requests on saved phone numbers."),
  )

  val helplines = listOf(
    HelplineInfo(
      "India — National Cyber Crime Helpline",
      "1930",
      "1930",
      "https://cybercrime.gov.in",
      "Call 1930 within the Golden Hour (first 1-2 hours) to trigger a lien/freeze on stolen funds.",
    ),
    HelplineInfo(
      "India — TRAI Chakshu Fraud Portal",
      "sancharsaathi.gov.in",
      null,
      "https://sancharsaathi.gov.in",
      "Report fraud calls/SMS/WhatsApp and audit SIMs issued against your ID.",
    ),
    HelplineInfo(
      "United States — FBI IC3 / FTC",
      "ic3.gov / reportfraud.ftc.gov",
      null,
      "https://www.ic3.gov",
      "Report cyber-enabled financial fraud and phishing incidents.",
    ),
    HelplineInfo(
      "United Kingdom — Action Fraud",
      "0300 123 2040",
      "03001232040",
      "https://www.actionfraud.police.uk",
      "Report cybercrime and fraud across England, Wales, and Northern Ireland.",
    ),
  )

  val goldenHourSteps = listOf(
    PlaybookStep(1, "Call Your Bank & Helpline 1930 Immediately", "Share the UTR/RRN transaction ID, amount, timestamp, and recipient UPI/account to trigger a freeze."),
    PlaybookStep(2, "Freeze Compromised Cards, UPI & NetBanking", "Use your banking app's 'Block Card' / 'Disable UPI' switch or official toll-free support."),
    PlaybookStep(3, "Disconnect Remote Apps & Malware", "If you installed AnyDesk/TeamViewer or an unknown .apk, turn off Wi-Fi/mobile data and uninstall it immediately."),
    PlaybookStep(4, "Preserve Evidence (Do NOT Delete Chats)", "Screenshot messages, caller numbers, phishing URLs, and transaction receipts."),
    PlaybookStep(5, "Reset Passwords & Enable 2FA from a Clean Device", "Change email, banking, and UPI PINs from another trusted device and remove unknown WhatsApp Linked Devices."),
  )
}

