# CyberShield — Android App (Jetpack Compose)

Offline native Android application (`com.cybershield.app`) built with Kotlin and Jetpack Compose Material 3.

## Features
- On-device **Scam & Link Analyzer** with sample fraud messages
- **Spot-the-Scam Quiz** with persistent best score
- **Digital Fraud Guide** with search and category filters
- **SOS 1930 & Cyber Hygiene** checklist (`SharedPreferences` persistence, 1-tap `tel:1930` dialer, and official reporting portals)

## Build & Test
Requires JDK 17/21 and Android SDK (Platform 36 / Build-Tools 36.0.0).
```bash
./gradlew testDebugUnitTest assembleDebug
```
The debug APK is generated at `app/build/outputs/apk/debug/app-debug.apk`.
