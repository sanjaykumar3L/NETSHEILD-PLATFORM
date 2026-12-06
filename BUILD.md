# NetShield Build & Compilation Instructions

This document provides exact, reproducible instructions for compiling and packaging the **NetShield Cyber Defense** application from source code into a signed, release-ready Android APK (`NetShield_Trustworthy_Release_v4.apk`).

---

## 1. Prerequisites & Toolchain Requirements

- **Flutter SDK:** Flutter 3.24+ (Channel stable, Dart 3.5+)
- **Java Development Kit (JDK):** OpenJDK 17 (LTS)
- **Android SDK:**
  - `compileSdk`: 35 (Android 15)
  - `targetSdk`: 35
  - `minSdk`: 26 (Android 8.0 Oreo)
  - `build-tools`: 34.0.0+
  - `NDK Version`: 28.2.13676358
- **Operating System:** Windows, macOS, or Linux with standard shell access.

---

## 2. Compilation Steps

Execute the following commands from the root directory of the repository:

### Step 1: Clean previous build artifacts
```bash
flutter clean
```

### Step 2: Resolve and download project dependencies
```bash
flutter pub get
```

### Step 3: Compile the production Release APK

Copy `android/key.properties.example` to `android/key.properties` and configure the original release keystore. A production build requires these credentials. For the manual GitHub Actions release build, select `production` and configure the repository secrets `NETSHIELD_KEYSTORE_BASE64`, `NETSHIELD_STORE_PASSWORD`, `NETSHIELD_KEY_ALIAS`, `NETSHIELD_KEY_PASSWORD`, and `NETSHIELD_CERT_SHA256`. Use the original release or Play upload certificate fingerprint as appropriate for the distribution channel.

```bash
flutter build apk --release
```

*Note: For building specifically targeting 64-bit ARM architecture:*
```bash
flutter build apk --release --target-platform android-arm64
```

---

## 3. Build Artifact & Verification

Upon successful compilation, the built release binary is generated at:
```text
build/app/outputs/flutter-apk/app-release.apk
```

To copy the artifact to the canonical release deliverable name:
```bash
cp build/app/outputs/flutter-apk/app-release.apk NetShield_Trustworthy_Release_v4.apk
```

### Checksum Verification

Verify the SHA-256 cryptographic digest of the built APK:

**Linux / macOS:**
```bash
sha256sum NetShield_Trustworthy_Release_v4.apk
```

**Windows PowerShell:**
```powershell
Get-FileHash -Algorithm SHA256 NetShield_Trustworthy_Release_v4.apk
```

### Badging & Icon Verification (Android Asset Packaging Tool)

Inspect the manifest badging, permissions, and non-default application icon:
```bash
aapt dump badging NetShield_Trustworthy_Release_v4.apk | grep -E "application-icon|uses-permission"
```

### Signing Scheme Verification

Verify APK signature schemes using the Android SDK `apksigner` tool:
```bash
apksigner verify --verbose --print-certs NetShield_Trustworthy_Release_v4.apk
```
*Note on v1 Signing:* The release APK is signed using APK Signature Scheme v2 and v3. The legacy v1 JAR signing scheme is intentionally disabled because NetShield's `minSdkVersion` is 26 (`minSdkVersion >= 24`), and modern Android runtimes strictly require and enforce whole-file v2/v3 signature blocks while ignoring legacy v1 JAR digests.

---

## 4. Google Play Foreground Service Policy Justification

- **Permission:** `android.permission.FOREGROUND_SERVICE_SPECIAL_USE`
- **FGS Type:** `specialUse`
- **Subtype Property:** `network_security_monitoring`
- **Operational Justification:**
  NetShield operates continuous, unprivileged network intrusion detection. It maintains an active ServerSocket decoy canary trap (`PortCanaryServer`) listening on loopback/LAN ports and monitors kernel network state callbacks (`NetworkCallback`) and Wi-Fi disconnect events in real time. Continuous background execution is required to intercept hostile probes and reconnaissance sweeps directed at the device while the screen is locked or while other applications are in the foreground.

