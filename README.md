# CyberShield: Cyber Safety and Digital Fraud Awareness App

CyberShield is an Android app that helps people spot, check and report online fraud. It was built as a community project for 1BCP308 at HNN College of Engineering, Department of Computer Science & Engineering.

## What it does
- Checks suspicious links and messages using a fraud detection engine
- Gives safety tips and awareness content about common scams
- Guides users to report fraud (helpline 1930, cybercrime.gov.in)

## Project structure
| Folder | What it is |
| --- | --- |
| `cyber-safety-android/` | The Android app, written in Kotlin |
| `cyber-safety-app/` | Companion web version of the fraud checker (Python and HTML) |

## How to run the Android app

**Option 1: Android Studio**
1. Install Android Studio.
2. Open the `cyber-safety-android` folder and wait for Gradle to finish syncing.
3. Connect an Android phone with USB debugging on, or create an emulator in Device Manager.
4. Click the green Run button.

**Option 2: Build the APK from the terminal**
```
cd cyber-safety-android
./gradlew assembleDebug
```
The APK is created at `app/build/outputs/apk/debug/app-debug.apk`. Copy it to your phone and install it. You may need to allow installs from unknown sources.

**Option 3: Install the ready-made APK**
Download `app-debug.apk` from the Releases page of this repository and install it on your phone.

## Team
Team 1: Preethi C M, Shrisha S Shetty, Shwetha A, Surya S M
Guide: Vinaya Singh

## Note
The checker shows warning signs only. A "safe" result is never a guarantee. If you lose money, call 1930 or report at cybercrime.gov.in.
