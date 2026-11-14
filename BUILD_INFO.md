# NetShield v4.0.0 — Build Details & Release Specification

This document provides exact build details, toolchain specifications, and cryptographic provenance for **NetShield Cyber Defense** (`com.netshield.defense`, version `4.0.0`).

---

## 1. Release Identification & Cryptographic Digest

| Parameter | Value |
| :--- | :--- |
| **Application Name** | NetShield |
| **Package Name / Application ID** | `com.netshield.defense` |
| **Version Name** | `4.0.0` |
| **Version Code** | `4` (`version: 4.0.0+4` in `pubspec.yaml`) |
| **Release Artifact** | `NetShield_Trustworthy_Release_v4.apk` |
| **Release APK SHA-256** | `df267296494a6a17bee28b79f05788a950812389803b36a90a84fcfb15ac9d00` |
| **Source Git Commit** | `d462a97ca317fcbbbc0773f850a4e300514fe02d` |
| **Git Branch** | `master` |
| **Verification State** | 435 / 435 automated tests passing; 8/8 cryptographic verifier checks PASS |

---

## 2. Toolchain & Runtime Environment

The production release `v4.0.0` was built and validated with the following exact toolchain:

- **Flutter SDK:** Flutter 3.47.7 (Channel stable, revision `abaf9c5237`)
- **Dart SDK:** Dart 3.13.5
- **Java / JDK:** OpenJDK / Java SE 17+ (Build environment: Java 26.0.1 LTS runtime; Gradle JVM target compatibility `JavaVersion.VERSION_17`)
- **Android Gradle Plugin (AGP):** 8.7.0
- **Gradle Wrapper:** Gradle 8.3 (`gradle-8.3-all.zip`)
- **Android SDK Platform:**
  - `compileSdk`: 35 (Android 15)
  - `targetSdk`: 35
  - `minSdk`: 26 (Android 8.0 Oreo)
  - `build-tools`: 34.0.0 / 35.0.0
  - `ndkVersion`: 28.2.13676358
  - Supported ABIs: `armeabi-v7a`, `arm64-v8a`

---

## 3. Exact Build Commands Executed for v4

### Production Universal Release APK (Command run for `NetShield_Trustworthy_Release_v4.apk`)
```bash
flutter clean
flutter pub get
flutter build apk --release
```
**Output location:**
`build/app/outputs/flutter-apk/app-release.apk`

To produce the official release filename:
```bash
cp build/app/outputs/flutter-apk/app-release.apk NetShield_Trustworthy_Release_v4.apk
```

### Architecture-Targeted APK (ARM64-v8a only)
```bash
flutter build apk --release --target-platform android-arm64
```

### Production Android App Bundle (AAB for Google Play)
```bash
flutter build appbundle --release
```
**Output location:**
`build/app/outputs/bundle/release/app-release.aab`

### Build Arguments & Flavors:
- **Entry point:** Default `lib/main.dart`
- **Flavors:** None (Single unified production codebase)
- **Minification & Shrinking:** Enabled via R8/ProGuard (`minifyEnabled true`, `shrinkResources true`)
- **Signature Schemes:** APK Signature Schemes v2 and v3 enforced.

---

## 4. Keystore & Signing Configuration

Per strict security practices, private signing keys (`.jks`), passwords, and credential property files (`key.properties`, `local.properties`) are excluded from public source archives.

The build configuration in `android/app/build.gradle` is designed to be fully self-contained:
- If `android/key.properties` is **present**, Gradle signs with the production release keystore using APK Signature Schemes v2/v3.
- If `android/key.properties` is **absent**, Gradle automatically falls back to `signingConfigs.debug`, allowing the project to compile cleanly without manual configuration.

A template `android/key.properties.example` is included for custom release signing setups:
```properties
storePassword=<YOUR_STORE_PASSWORD>
keyPassword=<YOUR_KEY_PASSWORD>
keyAlias=<YOUR_KEY_ALIAS>
storeFile=app/netshield-release.jks
```

---

## 5. Automated Test Suite Breakdown (435 Total Tests)

### Flutter Test Suites (360 tests)
- **Unit Tests (155 tests):**
  ```bash
  flutter test test/unit/
  ```
- **Widget Tests (101 tests):**
  ```bash
  flutter test test/widget/
  ```
- **End-to-End Tests (75 tests):**
  ```bash
  flutter test test/e2e/
  ```
- **Adversarial M2 Dart Stress Test (29 tests):**
  ```bash
  flutter test test/adversarial_m2_iter3_dart_stress_test.dart
  ```

### Python E2E & Forensic Harnesses (35 tests)
```bash
python test/e2e/run_all_e2e_tests.py
```

### Android Native Kotlin / Robolectric Unit Tests (40 tests)
```bash
cd android && ./gradlew testDebugUnitTest
```
- `WifiDisconnectReceiverTest`: 5 tests
- `ArpScannerTest`: 6 tests
- `NetworkBaselineManagerTest`: 6 tests
- `DnsIntegrityCheckerTest`: 5 tests
- `NotificationHelperTest`: 4 tests
- `DetectorSweepCoordinatorTest`: 4 tests
- `TieredVerdictEngineTest`: 10 tests

### Standalone Forensic Ledger Verification (8/8 Checks)
```bash
pip install -r requirements.txt
python verify.py report.json
```
Verifies RFC 5280 / NIST P-256 ECDSA hardware signatures, SHA-256 hash chaining, and canonical JSON invariants with zero mobile dependencies.
