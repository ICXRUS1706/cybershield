"""Core fraud detection heuristics, educational dataset, and quiz scenarios."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

SCAM_ENCYCLOPEDIA: list[dict[str, Any]] = [
    {
        "id": "upi-collect-qr",
        "title": "UPI Collect & QR Code Fraud",
        "category": "Payment Fraud",
        "severity": "Critical",
        "summary": (
            "Scammers trick victims into scanning a QR code or approving a UPI 'Collect' "
            "request by claiming they are sending money (refund, OLX purchase, prize)."
        ),
        "how_it_works": (
            "You NEVER need to enter your UPI PIN or scan a QR code to receive money. "
            "Fraudsters send a payment request disguised as a credit notification and pressure "
            "you to enter your PIN quickly."
        ),
        "red_flags": [
            "Buyer asks you to scan a QR code to receive payment",
            "Message says 'Enter UPI PIN to claim refund or cashback'",
            "Urgency to approve a pending collect request before it expires",
        ],
        "prevention": [
            "Never enter your UPI PIN to receive funds",
            "Read the payment prompt carefully: 'Pay' vs 'Receive'",
            "Set a conservative daily UPI transaction limit in your banking app",
        ],
    },
    {
        "id": "digital-arrest",
        "title": "Digital Arrest & Authority Impersonation",
        "category": "Impersonation",
        "severity": "Critical",
        "summary": (
            "Fraudsters pose as police, CBI, customs, or telecom officials over video/voice "
            "calls, claiming your Aadhaar or parcel is linked to illegal activity."
        ),
        "how_it_works": (
            "Victims are kept on continuous Skype/WhatsApp video calls ('digital arrest'), "
            "shown fake warrants or IDs, and coerced into transferring money to 'verify' or "
            "'clear' their bank accounts."
        ),
        "red_flags": [
            "Threat of immediate arrest over a phone or video call",
            "Demand to stay on camera and not inform family or friends",
            "Demand to transfer funds to a 'RBI/government verification account'",
        ],
        "prevention": [
            "Law enforcement in India never conducts 'digital arrests' or demands money on video calls",
            "Hang up immediately and verify via official local police or 1930",
            "Never share bank balances or transfer money to prove innocence",
        ],
    },
    {
        "id": "kyc-otp-phishing",
        "title": "Fake KYC Update & Account Suspension",
        "category": "Phishing",
        "severity": "High",
        "summary": (
            "SMS, WhatsApp, or email alerts warn that your bank account, PAN, SIM, or "
            "electricity connection will be blocked unless you update KYC via a link."
        ),
        "how_it_works": (
            "Links lead to lookalike banking/utility pages that harvest login credentials, "
            "card details, and OTPs—or prompt you to install remote-access apps."
        ),
        "red_flags": [
            "Shortened URLs (bit.ly, tinyurl) or misspelled bank domains",
            "24-hour or immediate disconnection/freeze threats",
            "Requests for OTP, CVV, ATM PIN, or remote-access tools",
        ],
        "prevention": [
            "Always open your bank's official app or type its official URL directly",
            "Never share OTPs or PINs with anyone claiming to be bank support",
            "Check sender IDs and domain spellings character-by-character",
        ],
    },
    {
        "id": "remote-access-apk",
        "title": "Malicious APK & Screen-Sharing Scams",
        "category": "Malware",
        "severity": "Critical",
        "summary": (
            "Scammers send Android '.apk' files (e.g., fake wedding invites, courier apps, "
            "bank updates) or ask you to install AnyDesk/TeamViewer to 'fix' an issue."
        ),
        "how_it_works": (
            "Installing an unknown APK or granting screen-sharing access lets attackers read "
            "SMS OTPs, observe banking PINs, and initiate transfers silently."
        ),
        "red_flags": [
            "WhatsApp message with an '.apk' file named 'Wedding_Invite.apk' or 'Support.apk'",
            "Customer care asks you to download AnyDesk, QuickSupport, or RustDesk",
            "Phone asks to 'Allow installation from unknown sources'",
        ],
        "prevention": [
            "Install apps ONLY from Google Play Store or Apple App Store",
            "Never grant Accessibility or SMS permissions to unverified apps",
            "Never share screen-sharing codes with strangers or support callers",
        ],
    },
    {
        "id": "task-job-scam",
        "title": "Part-Time Task, Review & Crypto Scams",
        "category": "Financial Fraud",
        "severity": "High",
        "summary": (
            "Unsolicited WhatsApp/Telegram messages offer high daily pay for liking videos, "
            "rating hotels, or completing 'prepaid merchant tasks'."
        ),
        "how_it_works": (
            "Scammers pay small initial amounts (Rs 150-500) to build trust, then move you "
            "to Telegram VIP groups requiring upfront deposits to 'unlock' bigger withdrawals."
        ),
        "red_flags": [
            "Unsolicited job offer promising Rs 3,000-10,000/day for simple clicks",
            "Recruitment pushed onto Telegram channels",
            "Asking you to deposit money first to withdraw your own earnings",
        ],
        "prevention": [
            "Legitimate employers never ask candidates to pay money to earn wages",
            "Block and report unsolicited Telegram/WhatsApp task offers",
            "Sunk-cost warning: never pay 'taxes' or 'unlock fees' to recover trapped deposits",
        ],
    },
    {
        "id": "ai-voice-deepfake",
        "title": "AI Voice Cloning & Emergency Family Scam",
        "category": "Social Engineering",
        "severity": "High",
        "summary": (
            "Attackers clone a loved one's voice from social media videos and call from an "
            "unknown number claiming an accident, arrest, or urgent hospital bill."
        ),
        "how_it_works": (
            "Using panic and realistic voice synthesis, scammers push you to send money "
            "immediately before checking with the person directly."
        ),
        "red_flags": [
            "Urgent distress call from an unfamiliar number asking for instant transfer",
            "Caller refuses to let you call back on their known number",
            "Request to send funds to a third-party UPI ID or friend's account",
        ],
        "prevention": [
            "Hang up and call the family member directly on their saved number",
            "Establish a private family safe-word for real emergencies",
            "Limit public audio/video visibility on social media profiles",
        ],
    },
]

QUIZ_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "q1",
        "channel": "SMS",
        "sender": "AX-BNKALT",
        "message": (
            "URGENT: Your SBI YONO account will be suspended today due to pending PAN KYC. "
            "Update immediately at http://sbi-kyc-verify-now.xyz/login to avoid block."
        ),
        "is_scam": True,
        "options": [
            "Click the link and enter PAN + netbanking details quickly",
            "Ignore the link, delete the SMS, and check status only inside the official bank app",
            "Reply STOP with your account number to verify",
        ],
        "correct_option": 1,
        "explanation": (
            "Banks never send unofficial '.xyz' or HTTP links demanding urgent KYC updates. "
            "Always verify account alerts directly inside your official banking app."
        ),
        "red_flags": ["Artificial urgency ('suspended today')", "Unofficial .xyz domain over HTTP", "KYC suspension threat"],
    },
    {
        "id": "q2",
        "channel": "WhatsApp",
        "sender": "+91 98XXX XXXXX (OLX Buyer)",
        "message": (
            "I'll buy your study table for Rs 4,500 right now. I am sending Rs 4,500 via UPI. "
            "Scan this QR code and enter your UPI PIN to receive the amount in your account."
        ),
        "is_scam": True,
        "options": [
            "Scan the QR code and enter PIN since the buyer is paying first",
            "Refuse immediately — entering a UPI PIN sends money out, never receives it",
            "Scan the QR code with a second bank account that has low balance",
        ],
        "correct_option": 1,
        "explanation": (
            "Scanning a QR code and entering your UPI PIN ALWAYS debits money from your account. "
            "Receiving money only requires sharing your UPI ID or letting the sender scan your QR."
        ),
        "red_flags": ["Claims PIN is needed to receive money", "Sends a QR code as a 'buyer'"],
    },
    {
        "id": "q3",
        "channel": "Voice / Video Call",
        "sender": "Unknown Caller ('Mumbai Cyber Cell')",
        "message": (
            "A FedEx parcel in your name containing illegal passports was seized. You are under "
            "digital arrest. Stay on this Skype video call and transfer Rs 85,000 to RBI verification "
            "account to prove innocence."
        ),
        "is_scam": True,
        "options": [
            "Disconnect the call immediately, block the caller, and report on 1930 / cybercrime.gov.in",
            "Stay on the video call and show your Aadhaar card to clear your name",
            "Transfer a smaller amount first to verify it is the RBI",
        ],
        "correct_option": 0,
        "explanation": (
            "'Digital arrest' does not exist in Indian law. Police, CBI, and customs never arrest "
            "people on video calls or ask for money transfers to verify accounts."
        ),
        "red_flags": ["'Digital arrest' threat", "Isolation on video call", "Demand to transfer money to 'clear' your name"],
    },
    {
        "id": "q4",
        "channel": "SMS",
        "sender": "HDFCBK",
        "message": (
            "Rs 1,249.00 spent on HDFC Bank Card xx4821 at METRO GROCERS on 03-12-26. "
            "Not you? Call 18002586161 or block card via HDFC MobileBanking App."
        ),
        "is_scam": False,
        "options": [
            "Recognize it as a standard transaction alert with no suspicious link; verify in app if unrecognized",
            "Immediately install AnyDesk as a precaution",
            "Reply to the SMS with your 16-digit card number",
        ],
        "correct_option": 0,
        "explanation": (
            "This is a legitimate-style alert: it contains no shortened phishing URL, does not ask "
            "for OTP/PIN, and directs you to the official mobile app or official toll-free number."
        ),
        "red_flags": [],
    },
    {
        "id": "q5",
        "channel": "WhatsApp",
        "sender": "Unknown Number",
        "message": (
            "You are invited to Ramesh's Wedding! Open the digital invitation card here: "
            "Wedding_Card_2026.apk (14.2 MB)"
        ),
        "is_scam": True,
        "options": [
            "Download and tap 'Allow from this source' to see who is getting married",
            "Do NOT download or install the .apk file; legitimate invitations are images/PDFs, not Android apps",
            "Forward it to friends to ask if they know Ramesh",
        ],
        "correct_option": 1,
        "explanation": (
            "An '.apk' file is an Android executable app, not an invitation card. Installing it gives "
            "malware permission to steal SMS OTPs and hijack banking apps."
        ),
        "red_flags": ["'.apk' attachment disguised as a document/invite", "Unknown sender"],
    },
    {
        "id": "q6",
        "channel": "Telegram",
        "sender": "@HR_GlobalTasks",
        "message": (
            "Earn Rs 4,000 daily liking YouTube videos from home! First 3 tasks paid Rs 300 instantly. "
            "To unlock Task Set #4 (Rs 12,000 bonus), deposit Rs 2,000 to our merchant UPI."
        ),
        "is_scam": True,
        "options": [
            "Deposit Rs 2,000 since they already paid Rs 300 earlier",
            "Stop engaging and block immediately — classic prepaid task scam bait",
            "Deposit Rs 5,000 to reach VIP tier faster",
        ],
        "correct_option": 1,
        "explanation": (
            "Prepaid task scams pay tiny amounts at first as bait, then trap victims into depositing "
            "ever-larger sums that can never be withdrawn."
        ),
        "red_flags": ["Unrealistic easy daily income", "Requires upfront deposit to unlock earnings"],
    },
]

CYBER_HYGIENE_ITEMS: list[dict[str, str]] = [
    {
        "id": "mfa-enabled",
        "title": "Enable 2-Factor Authentication (2FA) on email & banking",
        "detail": "Prefer authenticator apps or hardware keys over SMS OTP where supported.",
    },
    {
        "id": "unique-passwords",
        "title": "Use unique passwords for banking, email, and social accounts",
        "detail": "Never reuse your email password on shopping or random websites.",
    },
    {
        "id": "upi-limit",
        "title": "Set a daily UPI & card transaction limit",
        "detail": "Caps potential losses and disables international/online card use when idle.",
    },
    {
        "id": "app-store-only",
        "title": "Block unknown-source APK installations on your phone",
        "detail": "Install apps only from official Play Store / App Store.",
    },
    {
        "id": "sim-lock",
        "title": "Enable SIM PIN lock & check linked devices regularly",
        "detail": "Protects against physical SIM theft and unauthorized WhatsApp Web logins.",
    },
    {
        "id": "family-safeword",
        "title": "Set a family emergency safe-word against AI voice scams",
        "detail": "Always verify urgent distress money requests by calling the saved contact.",
    },
]

EMERGENCY_PLAYBOOK: dict[str, Any] = {
    "helplines": [
        {
            "region": "India (National Cyber Crime Helpline)",
            "number": "1930",
            "portal": "https://cybercrime.gov.in",
            "note": "Call 1930 immediately within the Golden Hour (first 1-2 hours) to freeze fraudulent fund trails.",
        },
        {
            "region": "India (TRAI / Chakshu Fraud Reporting)",
            "number": "sancharsaathi.gov.in",
            "portal": "https://sancharsaathi.gov.in",
            "note": "Report suspected fraud calls, SMS, WhatsApp messages, and check SIMs issued in your ID.",
        },
        {
            "region": "United States (FBI IC3 / FTC)",
            "number": "reportfraud.ftc.gov",
            "portal": "https://www.ic3.gov",
            "note": "File cyber-enabled financial fraud reports with IC3 and FTC.",
        },
        {
            "region": "United Kingdom (Action Fraud)",
            "number": "0300 123 2040",
            "portal": "https://www.actionfraud.police.uk",
            "note": "Report cybercrime and fraud across England, Wales, and Northern Ireland.",
        },
    ],
    "golden_hour_steps": [
        {
            "step": 1,
            "title": "Call Your Bank & Cyber Helpline (1930) Immediately",
            "detail": "Report the exact transaction ID (UTR/RRN), amount, time, and recipient account/UPI ID to trigger a lien/freeze before funds are withdrawn.",
        },
        {
            "step": 2,
            "title": "Freeze Compromised Cards, UPI & NetBanking",
            "detail": "Use your banking app's 'Block Card' / 'Disable UPI' switch or call official customer care.",
        },
        {
            "step": 3,
            "title": "Disconnect Remote Apps & Malware",
            "detail": "If you installed AnyDesk/TeamViewer or an unknown .apk, turn off mobile data/Wi-Fi immediately, uninstall the app, and run a security scan.",
        },
        {
            "step": 4,
            "title": "Preserve Evidence (Do NOT Delete Chats)",
            "detail": "Take screenshots of messages, caller phone numbers, phishing URLs, transaction receipts, and bank statements.",
        },
        {
            "step": 5,
            "title": "Reset Passwords & Enable 2FA from a Clean Device",
            "detail": "Change email, banking, and UPI PINs from another trusted device and check WhatsApp 'Linked Devices' for unknown sessions.",
        },
    ],
}

_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "shorturl.at",
    "tiny.cc",
}

_SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".club",
    ".click",
    ".link",
    ".buzz",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".work",
    ".icu",
}

_TRUSTED_BRAND_DOMAINS = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "google": ("google.com", "accounts.google.com"),
    "amazon": ("amazon.in", "amazon.com"),
    "paypal": ("paypal.com",),
}

_URL_RE = re.compile(r"(https?://[^\s<>'\"()]+|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>'\"()]*)?)")
_IP_URL_RE = re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)")
_APK_RE = re.compile(r"\b[\w.-]+\.apk\b", re.IGNORECASE)


def _add_finding(
    findings: list[dict[str, Any]],
    code: str,
    title: str,
    detail: str,
    weight: int,
    severity: str,
) -> None:
    if any(f["code"] == code for f in findings):
        return
    findings.append(
        {
            "code": code,
            "title": title,
            "detail": detail,
            "weight": weight,
            "severity": severity,
        }
    )


def analyze_content(text: str) -> dict[str, Any]:
    """Analyze a pasted SMS, email, WhatsApp message, or URL for fraud signals."""
    cleaned = (text or "").strip()
    if not cleaned:
        raise ValueError("Please enter a message or URL to analyze.")

    lower = cleaned.lower()
    findings: list[dict[str, Any]] = []

    # 1. Credential / OTP / PIN harvesting
    if re.search(r"\b(otp|one[- ]time password|cvv|atm pin|upi pin|mpin|netbanking password)\b", lower):
        if re.search(r"\b(share|send|enter|verify|confirm|tell|provide|claim|receive)\b", lower):
            _add_finding(
                findings,
                "credential_request",
                "Requests Sensitive Credentials (OTP / PIN / CVV)",
                "Legitimate banks and support teams never ask you to share or enter OTPs, PINs, or CVVs to verify or receive money.",
                35,
                "Critical",
            )

    # 2. QR / UPI PIN to receive money trap
    if re.search(r"\b(upi|qr|qr code|collect request|gpay|phonepe|paytm)\b", lower) and re.search(
        r"\b(receive|refund|cashback|claim|prize|credit)\b", lower
    ) and re.search(r"\b(scan|pin|approve|accept)\b", lower):
        _add_finding(
            findings,
            "upi_receive_trap",
            "UPI / QR 'Pay-to-Receive' Trap",
            "Scanning a QR code or entering a UPI PIN always sends money out—never receives funds.",
            40,
            "Critical",
        )

    # 3. Urgency & account suspension threats
    if re.search(
        r"\b(urgent|immediately|suspended|blocked|deactivated|disconnected|last warning|within 24 hours|expires today|kyc pending|pan update)\b",
        lower,
    ):
        _add_finding(
            findings,
            "urgency_threat",
            "Artificial Urgency or Account Block Threat",
            "Scammers manufacture panic ('blocked today', 'KYC pending') so you click without verifying.",
            22,
            "High",
        )

    # 4. Digital arrest / fake law enforcement / customs
    if re.search(
        r"\b(digital arrest|cyber cell|narcotics|customs|fedex parcel|illegal parcel|cbi|arrest warrant|rbi verification|money laundering)\b",
        lower,
    ):
        _add_finding(
            findings,
            "authority_impersonation",
            "Authority / 'Digital Arrest' Impersonation Signal",
            "Law enforcement never places anyone under 'digital arrest' or demands verification transfers over calls.",
            45,
            "Critical",
        )

    # 5. Remote access apps & malicious APK
    if re.search(r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen[- ]share|remote access)\b", lower):
        _add_finding(
            findings,
            "remote_access",
            "Remote Screen-Sharing App Mentioned",
            "Granting AnyDesk or TeamViewer access lets attackers see OTPs and control your banking apps.",
            40,
            "Critical",
        )

    if _APK_RE.search(cleaned):
        _add_finding(
            findings,
            "apk_attachment",
            "Suspicious Android '.apk' File Reference",
            "APK files outside official app stores are a common delivery method for banking spyware.",
            45,
            "Critical",
        )

    # 6. Unrealistic job / lottery / task deposit scams
    if re.search(
        r"\b(congratulations|you won|lottery|jackpot|earn daily|part[- ]time job|like videos|telegram|prepaid task|unlock withdrawal|deposit first)\b",
        lower,
    ):
        _add_finding(
            findings,
            "financial_bait",
            "Unrealistic Reward or Prepaid Task Bait",
            "Promises of easy daily income, surprise prizes, or upfront deposits to unlock earnings indicate fraud.",
            28,
            "High",
        )

    # 7. URL inspection
    urls_found = _URL_RE.findall(cleaned)
    analyzed_urls: list[str] = []
    for raw_url in urls_found:
        if "@" in raw_url:
            continue
        normalized = raw_url if raw_url.startswith(("http://", "https://")) else f"http://{raw_url}"
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        if not host or "." not in host:
            continue
        analyzed_urls.append(raw_url)

        if _IP_URL_RE.match(normalized):
            _add_finding(
                findings,
                "ip_url",
                "Raw IP Address URL",
                f"Link points directly to an IP address ({host}) instead of a legitimate domain.",
                35,
                "Critical",
            )

        if raw_url.lower().startswith("http://"):
            _add_finding(
                findings,
                "insecure_http",
                "Unencrypted HTTP Link",
                f"Link uses unencrypted http:// ({host}); banking and government portals use HTTPS.",
                15,
                "Medium",
            )

        if host in _SHORTENER_DOMAINS:
            _add_finding(
                findings,
                "shortened_url",
                "Shortened / Masked URL",
                f"URL shortener ({host}) hides the real destination domain.",
                20,
                "High",
            )

        for tld in _SUSPICIOUS_TLDS:
            if host.endswith(tld):
                _add_finding(
                    findings,
                    "suspicious_tld",
                    f"High-Risk Domain Extension ({tld})",
                    f"Domain '{host}' uses '{tld}', frequently abused in phishing campaigns.",
                    22,
                    "High",
                )
                break

        # Brand spoofing / typosquatting check
        for brand, official_domains in _TRUSTED_BRAND_DOMAINS.items():
            if brand in host and not any(
                host == official or host.endswith(f".{official}") for official in official_domains
            ):
                _add_finding(
                    findings,
                    f"brand_spoof_{brand}",
                    f"Possible '{brand.upper()}' Domain Impersonation",
                    f"Domain '{host}' mentions '{brand}' but is not an official domain ({', '.join(official_domains)}).",
                    38,
                    "Critical",
                )

    score = min(100, sum(f["weight"] for f in findings))

    if score >= 70:
        risk_level = "Critical"
        verdict = "High Probability of Scam — Do NOT click, reply, install, or pay."
    elif score >= 40:
        risk_level = "High"
        verdict = "Likely Fraudulent — Strong scam indicators detected. Verify independently."
    elif score >= 15:
        risk_level = "Medium"
        verdict = "Caution Advised — Contains suspicious traits. Double-check via official channels."
    else:
        risk_level = "Low"
        verdict = "No Obvious Scam Signals Detected — Still verify sender identity before acting."

    recommendations = _build_recommendations(findings, risk_level)

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "verdict": verdict,
        "urls_detected": analyzed_urls,
        "findings": findings,
        "recommendations": recommendations,
    }


def _build_recommendations(findings: list[dict[str, Any]], risk_level: str) -> list[str]:
    codes = {f["code"] for f in findings}
    recs: list[str] = []

    if "upi_receive_trap" in codes or "credential_request" in codes:
        recs.append("Never enter your UPI PIN, OTP, or CVV—no PIN is ever needed to receive funds.")
    if "remote_access" in codes or "apk_attachment" in codes:
        recs.append("Do not install any .apk file or screen-sharing app; uninstall immediately if already installed.")
    if "authority_impersonation" in codes:
        recs.append("Hang up immediately. Verify any legal claim with your local police station or call 1930.")
    if any(c in codes for c in ("shortened_url", "suspicious_tld", "ip_url", "insecure_http")) or any(
        c.startswith("brand_spoof_") for c in codes
    ):
        recs.append("Do not click the link. Open the official organization's app or website manually.")

    if not recs:
        if risk_level == "Low":
            recs.append("Even with low risk signals, confirm unexpected financial requests via a trusted phone number.")
        else:
            recs.append("Pause before acting, verify through an official helpline, and report fraud at 1930 / cybercrime.gov.in.")

    recs.append("If you already shared credentials or transferred money, call 1930 and your bank immediately.")
    return recs
