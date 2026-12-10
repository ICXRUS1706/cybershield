# CyberShield — Web App (Digital Fraud Awareness & Cyber Safety)

Offline-capable local web application built with Python 3 (`http.server`, `sqlite3`) and vanilla HTML/CSS/JavaScript.

## Features
- **Suspicious Message & URL Analyzer**: Flags OTP/PIN requests, UPI QR traps, urgency threats, "digital arrest" scams, `.apk`/AnyDesk references, shortened links, raw IP URLs, and brand spoofing.
- **Spot-the-Scam Simulator**: Interactive quiz with immediate red-flag explanations.
- **Digital Fraud Encyclopedia**: Searchable, category-filtered scam guides.
- **Cyber Hygiene & 1930 SOS**: Persistent readiness checklist and Golden Hour emergency recovery playbook.

## Run Locally
```bash
python3 server.py --port 8080
```
Then open `http://127.0.0.1:8080`.

## Run Tests
```bash
python3 -m unittest discover -s tests -v
```
