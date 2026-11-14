# Project: NetShield Cyber Defense Suite (v4.0.0)

## Architecture
NetShield is a production-grade, zero-trust mobile Intrusion Detection System (IDS) and cryptographic forensic recorder engineered for the unprivileged Android application sandbox. It delivers 6 native detection engines and an unforgeable hardware-backed audit ledger:

### 1. The 6 Native Detection Engines
1. **Inbound Port Canary (`PortCanaryServer.kt`)**: Decoy `ServerSocket` honeypot trap listening on ports 5555/8080 to detect hostile network reconnaissance and port enumeration.
2. **Local Subnet & ARP Spoofing Scanner (`ArpScanner.kt`)**: Subnet discovery, `/proc/net/arp` / Netlink table ingestion, and live multi-IP collision detection flagging ARP poisoners.
3. **Active BadSSL & Rogue CA Prober (`BadSslProber.kt`)**: Active cryptographic canary probes against known-broken BadSSL endpoints and `AndroidCAStore` user-installed root CA auditing.
4. **DNS Integrity & Anti-Hijacking Verifier (`DnsIntegrityChecker.kt`)**: Dual-path DNS cross-validation (Local resolver vs Cloudflare/Google DoH) with RFC 1918 bogon detection and CGNAT classification.
5. **Wi-Fi Disconnect Anomaly Monitor (`WifiDisconnectReceiver.kt`)**: Native 60-second sliding window tracking link-drop frequency and RSSI signal stability to infer 802.11 deauthentication attacks.
6. **Evil-Twin & BSSID Invariant Detector (`EvilTwinDetector.kt` & `NetworkBaselineManager.kt`)**: Persistent baseline monitoring detecting cipher suite downgrades, gateway MAC discrepancies, and unrecognized OUI prefixes.

---

## System Layers
- **Native Android Security Layer (Kotlin)**:
  - Low-level networking: `ServerSocket`, `Socket`, `HttpsURLConnection`, `ConnectivityManager.NetworkCallback`.
  - Coordinated sweeps & verdict: `DetectorSweepCoordinator.kt`, `TieredVerdictEngine.kt` (`TRUSTED`, `CAUTION`, `UNSAFE`).
  - Intrusion response: `GuardService.kt` (`specialUse` foreground service), `ThreatAlertActivity.kt` (lock-screen overlay), `EmergencyDisconnectManager.kt`.
  - Hardware Cryptography: `AndroidKeyStore` hardware-isolated NIST P-256 (`secp256r1`) ECDSA keypairs, `SHA256withECDSA`, `HmacSHA256`, `MessageDigest`.
- **Platform Channel Bridge**:
  - `MethodChannel` (`com.netshield.defense/security_channel`): Imperative commands (start/stop canary, scan subnet, probe BadSSL, run sweep, export keys, get statuses).
  - `EventChannel` (`com.netshield.defense/security_events`): Asynchronous streaming of real-time security events (`PORT_CANARY_PROBE`, `ARP_SPOOF_ALERT`, `ROGUE_CA_ALERT`, `DISCONNECT_ANOMALY`, `EVIL_TWIN_ALERT`, `DETECTOR_SWEEP_COMPLETED`, `CONNECTIVITY_CHANGED`).
  - `EventChannel` (`com.netshield.defense/connectivity_events`): Real-time network transport state updates (`WIFI`, `CELLULAR`, `NONE`).
- **Application Logic & State Management (Dart/Provider)**:
  - Immutable SHA-256 hash-chained cryptographic audit ledger (`CryptoLedgerService`).
  - Central state providers (`ThreatCenterProvider`, `PortCanaryProvider`, `NetworkDiscoveryProvider`, `MitmTesterProvider`, `WifiDeauthProvider`, `ForensicsProvider`).
- **User Interface (Flutter/Material 3 - Option A)**:
  - Navigation suite: `DashboardScreen`, `HistoryScreen`, `SettingsScreen`, `LimitationsScreen`.
  - Audit & export: `ForensicScreen`, `PrintScreen`.
  - Dedicated sub-screens: `PortCanaryScreen`, `NetworkScannerScreen`, `MitmWifiScreen`.
- **Independent Forensic Audit Tool (Python)**:
  - `verify.py`: Validates `report.json` containers and raw `ledger_blocks.json` lists with zero Flutter/Android dependencies (requires `cryptography>=41.0.0` from `requirements.txt`).

---

## Code Layout
```text
C:\Users\lsk87\OneDrive\Desktop\CRYPTO\CAPSTONE\
├── pubspec.yaml
├── analysis_options.yaml
├── verify.py                                # Standalone forensic validator script
├── requirements.txt                         # Python dependencies for verify.py
├── report.json                              # Exported forensic ledger deliverable
├── BUILD.md                                 # Reproducible build instructions
├── lib/
│   ├── main.dart
│   ├── core/
│   │   ├── constants/security_constants.dart
│   │   └── theme/app_theme.dart
│   ├── models/
│   │   ├── threat_event.dart
│   │   ├── network_device.dart
│   │   ├── ledger_block.dart
│   │   ├── forensic_report.dart
│   │   ├── detector_result.dart
│   │   └── block_severity.dart
│   ├── services/
│   │   ├── platform_channels.dart
│   │   ├── crypto_ledger_service.dart
│   │   └── forensic_exporter_service.dart
│   ├── providers/
│   │   ├── threat_center_provider.dart
│   │   ├── port_canary_provider.dart
│   │   ├── network_discovery_provider.dart
│   │   ├── mitm_tester_provider.dart
│   │   ├── wifi_deauth_provider.dart
│   │   └── forensics_provider.dart
│   └── ui/
│       ├── screens/
│       │   ├── dashboard_screen.dart
│       │   ├── history_screen.dart
│       │   ├── settings_screen.dart
│       │   ├── limitations_screen.dart
│       │   ├── forensic_screen.dart
│       │   ├── print_screen.dart
│       │   ├── port_canary_screen.dart
│       │   ├── network_scanner_screen.dart
│       │   └── mitm_wifi_screen.dart
│       └── widgets/
│           ├── threat_badge.dart
│           ├── posture_meter.dart
│           └── block_item_card.dart
├── android/
│   ├── app/
│   │   ├── build.gradle
│   │   ├── src/main/
│   │   │   ├── AndroidManifest.xml
│   │   │   ├── res/mipmap-*/ic_launcher.png
│   │   │   └── kotlin/com/netshield/defense/
│   │   │       ├── MainActivity.kt
│   │   │       ├── canary/PortCanaryServer.kt
│   │   │       ├── discovery/ArpScanner.kt
│   │   │       ├── discovery/NetworkBaselineManager.kt
│   │   │       ├── mitm/BadSslProber.kt
│   │   │       ├── mitm/BadSslCache.kt
│   │   │       ├── dns/DnsIntegrityChecker.kt
│   │   │       ├── evil/EvilTwinDetector.kt
│   │   │       ├── deauth/WifiDisconnectReceiver.kt
│   │   │       ├── crypto/ForensicCryptoManager.kt
│   │   │       ├── service/DetectorSweepCoordinator.kt
│   │   │       ├── service/GuardService.kt
│   │   │       ├── verdict/TieredVerdictEngine.kt
│   │   │       ├── disconnect/EmergencyDisconnectManager.kt
│   │   │       └── ui/ThreatAlertActivity.kt
│   └── key.properties
└── test/
    ├── unit/
    ├── widget/
    └── e2e/
```

---

## Feature Inventory (14 Features Aligned with `TEST_INFRA.md`)
| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | Inbound Port Canary (R1) | Native ServerSocket honeypot on port 5555/8080, client IP capture, instant socket close, threat alert dispatch | M2, M3 | ORIGINAL_REQUEST §R1 |
| 2 | Subnet Discovery & ARP Scanner (R2) | Subnet /24 non-blocking sweeps, kernel neighbor cache parsing with Android 10+ fallbacks, OUI vendor lookup | M2, M3 | ORIGINAL_REQUEST §R2 |
| 3 | Live ARP Spoofing Detection (R2) | Multimap MAC-to-IP evaluation flagging confirmed live ARP spoofing when multiple IPs share the same MAC | M2, M3 | ORIGINAL_REQUEST §R2 |
| 4 | BadSSL MITM Probes (R3) | Live probes to self-signed.badssl.com and untrusted-root.badssl.com; verifying SSLHandshakeException | M2, M3 | ORIGINAL_REQUEST §R3 |
| 5 | Rogue CA Injection Alert (R3) | Immediate alert when untrusted/self-signed endpoint handshake succeeds, plus AndroidCAStore user CA audit | M2, M3 | ORIGINAL_REQUEST §R3 |
| 6 | Standalone Forensic Exporter (R4) | Generates report.json with KeyStore ECDSA public key, SHA-256 block hash chain, and HMAC signatures | M1, M3 | ORIGINAL_REQUEST §R4 |
| 7 | Standalone verify.py (R4) | Zero-dependency Python script validating report.json cryptographic signatures and hash chain continuity | M1 | ORIGINAL_REQUEST §R4 |
| 8 | Wi-Fi Disconnect Anomaly Monitor (R5) | Native BroadcastReceiver monitoring supplicant disassociations and RSSI stability in sliding 60s window | M2, M3 | ORIGINAL_REQUEST §R5 |
| 9 | 802.11 Disconnect Anomaly Detection (R5) | Triggering anomaly alert when >= 3 disconnects occur within 60s while prior signal was robust (>= -65 dBm) | M2, M3 | ORIGINAL_REQUEST §R5 |
| 10 | Codebase Safety Backup (R6) | Baseline snapshot in `.backup_baseline/` with SHA-256 checksum manifest before modifications | M1 | ORIGINAL_REQUEST §R6 |
| 11 | Full UI Integration (R6) | Complete Material 3 cyber-defense interface across Dashboard, History, Settings, Limitations, and Forensic views | M3 | ORIGINAL_REQUEST §R6 |
| 12 | Genuine Execution (R7) | Real sockets, real TLS probes, real KeyStore crypto, honest Android 10+ limitation disclosures | M1, M2, M3, M4 | ORIGINAL_REQUEST §R7 |
| 13 | 100% Automated Test Pass Rate (R7) | Unit, widget, and E2E test suites covering all features achieving 100% pass rate under `flutter test` | M4, E2E Track | ORIGINAL_REQUEST §R7 |
| 14 | Clean Release APK Build (R7) | Production release APK signed with release keystore under v2 and v3 schemes (`NetShield_Trustworthy_Release_v4.apk`) | M4 | ORIGINAL_REQUEST §R7 |

---

## Milestones
| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Project Foundation, Safety Backup & Cryptographic Core | Project scaffolding (`pubspec.yaml`, Gradle, AndroidManifest), safety backup, KeyStore ECDSA key generation, SHA-256 hash-chained ledger, and standalone `verify.py` | none | DONE |
| M2 | Native Network Security Services & Platform Channels | 6 Native Detectors (Port Canary, ARP Scanner, BadSSL Prober, DNS Integrity, Wi-Fi Disconnect, Evil-Twin) and Method/Event channel bridges | M1 | DONE |
| M3 | UI Integration, Dashboards & Forensic Exporter | Option A Material 3 interface, state management providers, report.json export flow, and live threat feed integration | M1, M2 | DONE |
| M4 | Final Milestone: 100% E2E Test Pass, Security Hardening & Release Build | Passing 100% test suites (360 Flutter tests [156 unit + 58 widget + 120 e2e + 26 root stress] + 35 Python E2E tests + 40 Kotlin JUnit tests = 435 total tests), specialUse FGS compliance, and release APK compilation | M3, E2E Track | DONE |

---

## Interface Contracts

### 1. Platform Channel: Imperative Commands (`MethodChannel`)
- Channel name: `com.netshield.defense/security_channel`
- Methods:
  - `getForensicPublicKey` -> `{"pem": String, "rawBase64": String, "algorithm": "EC", "curve": "secp256r1"}`
  - `signLedgerBlock(blockHashHex: String)` -> `{"ecdsaSignatureBase64": String}`
  - `startPortCanary(port: Int)` -> `{"status": "LISTENING", "port": Int}`
  - `stopPortCanary()` -> `{"status": "STOPPED"}`
  - `scanSubnet(timeoutMs: Int)` -> `{"arpSpoofDetected": Boolean, "spoofedMac": String?, "collidingIps": List<String>?, "couldNotRun": Boolean, "devices": List<Map<String, Any>>}`
  - `testBadSslMitm()` -> `List<{"endpoint": String, "isSecure": Boolean, "mitmDetected": Boolean, "responseCode": Int?, "details": String}>`
  - `startDisconnectMonitor()` / `startDeauthMonitor()` -> `{"isMonitoring": Boolean, "disconnectsInLast60s": Int, "threshold": Int}`
  - `stopDisconnectMonitor()` / `stopDeauthMonitor()` -> `{"isMonitoring": Boolean}`
  - `startGuardService()` -> `{"isGuardRunning": Boolean}`
  - `stopGuardService()` -> `{"isGuardRunning": Boolean}`
  - `isGuardServiceRunning()` -> `{"isGuardRunning": Boolean}`
  - `emergencyDisconnectWifi()` -> `{"action": String, "settingsOpened": Boolean, "timestamp": Long}`
  - `runDetectorSweep()` -> `{"verdict": String, "results": List<Map<String, Any>>}`
  - `getNetworkVerdict()` -> `{"verdict": String, "results": List<Map<String, Any>>}`
  - `getConnectivityStatus()` -> `{"transport": String, "label": String, "isConnected": Boolean}`
  - `isIgnoringBatteryOptimizations()` -> `{"isIgnoring": Boolean}`
  - `requestBatteryExemption()` -> `{"launched": Boolean}`
  - `persistLedgerBlock(block: Map<String, Any>)` -> `{"success": Boolean}`
  - `loadPersistedLedger()` -> `List<Map<String, Any>>`
  - `verifyChainIntegrity()` -> `{"isIntact": Boolean}`
  - `setDetectorEnabled(detector: String, enabled: Boolean)` -> `{"success": Boolean}`

### 2. Platform Channel: Asynchronous Threat Stream (`EventChannel`)
- Channel name: `com.netshield.defense/security_events`
- Event types:
  - `PORT_CANARY_PROBE`: `{"type": "PORT_CANARY_PROBE", "severity": "HIGH", "attackerIp": String, "attackerPort": Int, "targetPort": Int, "timestamp": Long}`
  - `ARP_SPOOF_ALERT`: `{"type": "ARP_SPOOF_ALERT", "severity": "CRITICAL", "spoofedMac": String, "collidingIps": List<String>, "timestamp": Long}`
  - `BADSSL_MITM_PROBE`: `{"type": "BADSSL_MITM_PROBE", "severity": "CRITICAL", "endpoint": String, "timestamp": Long}`
  - `ROGUE_CA_ALERT`: `{"type": "ROGUE_CA_ALERT", "severity": "CRITICAL", "endpoint": String, "responseCode": Int, "timestamp": Long}`
  - `DISCONNECT_ANOMALY`: `{"type": "DISCONNECT_ANOMALY", "severity": "HIGH", "disconnectCount": Int, "windowSeconds": 60, "timestamp": Long}`
  - `EVIL_TWIN_ALERT`: `{"type": "EVIL_TWIN_ALERT", "severity": "CRITICAL", "bssid": String, "ssid": String, "timestamp": Long}`
  - `DETECTOR_SWEEP_COMPLETED`: `{"type": "DETECTOR_SWEEP_COMPLETED", "verdict": String, "results": List<Map<String, Any>>}`
  - `CONNECTIVITY_CHANGED`: `{"type": "CONNECTIVITY_CHANGED", "transport": String, "label": String}`

### 3. Forensic Ledger & Export Schema (`report.json`)
- Canonical serialization: `"{index}|{previousHash}|{timestamp}|{eventType}|{canonicalJson}"`
- JSON keys: `version`, `export_timestamp`, `device_metadata`, `public_key`, `hmac_metadata`, `ledger_summary`, `chain`.
- Verification CLI: `python verify.py report.json` returns exit code 0 on authentic ledger, exit code 1 on tamper.
