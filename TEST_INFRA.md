# Test Infrastructure & E2E Verification Specification

## Project: CAPSTONE Security Suite (NetShield v2)

---

## 1. Test Philosophy

The CAPSTONE NetShield test suite is designed on **opaque-box (black-box), requirement-driven verification principles**. 

### 1.1 Opaque-Box Boundary Principles
- **Behavioral & Contract Verification**: Tests treat application modules, platform channel bridges, network detectors, and cryptographic ledgers as opaque entities evaluated strictly via public API surfaces, platform channel messages (`MethodChannel` and `EventChannel`), model serializations, and exported artifacts (`report.json`).
- **Decoupling from Private Internals**: Tests assert on observable outputs given controlled inputs (events, responses, network state, malformed packets) without coupling to private variables or transient internal implementation choices.
- **Progressive Testability & Isolation**: Every test is self-contained and reproducible. State from one test does not leak into another. Tests set up their own mock channel handlers or test harnesses and clean up on teardown.
- **Reference Oracle & Standard Verification**: Cryptographic assertions (SHA-256 digests, ECDSA NIST P-256 signatures, HMAC-SHA256 digests, canonical JSON formatting) are derived from mathematical standards (RFC 7468, RFC 5280, FIPS 180-4, FIPS 198-1) and independently verified with `verify.py` without circular dependencies.

---

## 2. Feature Inventory Coverage Matrix (Tiers 1–4)

All 14 features catalogued in `PROJECT.md` are systematically covered across four tiers of testing depth.

| # | Feature Name | Tier 1: Feature Coverage (>=5 cases) | Tier 2: Boundary & Corner Cases (>=5 cases) | Tier 3: Cross-Feature Interactions | Tier 4: Real-World Scenarios |
|---|--------------|--------------------------------------|---------------------------------------------|-------------------------------------|-------------------------------|
| **1** | **Inbound Port Canary (R1)** | Normal probe detection on port 5555/8080; IP parsing; port parsing; timestamp validation; HIGH severity alert creation. | Port 0 / 65535 boundaries; IPv6 address probe; malformed probe payload; rapid successive probes; port collision handling. | Canary probe triggers automatic hash-chained ledger block appending in `CryptoLedgerService`. | Attacker runs aggressive port sweep; canary catches scan, fires alert, records unforgeable ledger evidence. |
| **2** | **Subnet Discovery & ARP Scanner (R2)** | /24 CIDR sweep; valid /proc/net/arp entry parsing; IP extraction; MAC extraction; device model creation. | Empty ARP table; corrupted ARP flags (0x0 vs 0x2); broadcast/multicast MACs; gateway IP resolution; timeout handling. | Discovered active hosts update network topology map and feed into live ARP spoofing analyzer. | Corporate Wi-Fi sweep discovers rogue hosts on subnet and populates network device list. |
| **3** | **Live ARP Spoofing Detection (R2)** | Multimap MAC-to-IP duplicate detection; single IP per MAC (clean state); multi-IP collision alert; CRITICAL alert creation. | 2 IPs sharing 1 MAC; 5+ IPs sharing 1 MAC; rapid IP-MAC flapping; gateway MAC spoofing; broadcast MAC exclusion. | Live ARP spoofing alert immediately dispatched to `EventChannel` and logged to forensic audit ledger. | Active MITM attacker poisoning ARP table with duplicate gateway MAC; detector catches collision and sounds alarm. |
| **4** | **BadSSL MITM Probes (R3)** | Handshake to `self-signed.badssl.com`; handshake to `untrusted-root.badssl.com`; expected SSLHandshakeException; result status logging. | Network timeout during TLS handshake; HTTP 500 error from probe server; DNS resolution failure; mixed secure/insecure endpoints. | BadSSL probe results dispatched via `MethodChannel` (`testBadSslMitm`) and logged to audit ledger. | User connects to untrusted captive portal; BadSSL probe executes to verify certificate validation before trusting connection. |
| **5** | **Rogue CA Injection Alert (R3)** | Successful handshake on untrusted endpoint triggers CRITICAL alert; invalid trust anchor detection; AndroidCAStore user CA audit. | Self-signed certificate with valid future date; expired rogue cert; intermediate rogue CA; enterprise proxy cert. | Rogue CA detection triggers immediate high-severity threat alert in `ThreatCenterProvider` and ledger block. | Corporate proxy intercepts TLS traffic; NetShield detects anomalous certificate handshake success and alerts user. |
| **6** | **Standalone Forensic Exporter (R4)** | Canonical JSON serialization; SHA-256 hash chaining; ECDSA public key export; HMAC signature generation; report.json generation. | Empty ledger chain (Genesis only); 100+ block stress test; unicode characters in payload; null/empty fields; nested payloads. | Exporter packages KeyStore ECDSA public key, HMAC key, and entire ledger chain into valid `report.json`. | Post-incident investigator exports `report.json` and hands it over to security auditor for court-admissible verification. |
| **7** | **Standalone verify.py (R4)** | Python CLI argument parsing; report.json schema validation; NIST P-256 public key parsing; exit code 0 on authentic ledger. | Tampered block hash; broken previous_hash chain; modified payload; altered HMAC key; forged ECDSA signature; exit code 1. | `verify.py` independently verifies reports generated by Dart/Flutter `CryptoLedgerService`. | External forensic auditor executes `python verify.py report.json` without Flutter/Android dependencies to certify integrity. |
| **8** | **Wi-Fi Deauth Monitor (R5)** | BroadcastReceiver supplicant disconnect action; reason code extraction; sliding window timestamp queuing; normal disconnect handling. | Disconnect reason code 0; unknown reason code; timestamp jitter; sliding window exact 60-second boundary; 2 disconnects (below threshold). | Supplicant state transitions feed disconnect counter into sliding window queue in `WifiDeauthProvider`. | Device roams between standard APs with normal disconnects; monitor maintains state without false alerts. |
| **9** | **802.11 Deauth Flood Detection (R5)** | Exactly 3 disconnects in 60s triggers alert; >3 disconnects triggers alert; window eviction drops stale disconnects; HIGH severity alert. | 3 disconnects over 61s (no alert); rapid burst of 10 disconnects in 2s; window wrap-around; repeated alerts throttling. | Deauth flood detection event dispatched to `EventChannel` (`DEAUTH_FLOOD_ALERT`) and logged to ledger. | Attacker launches `aireplay-ng` 802.11 deauth attack; NetShield flags rapid disconnect pattern and warns user. |
| **10** | **Codebase Safety Backup (R6)** | Baseline backup snapshot in `.backup_baseline/`; checksum manifest `baseline_manifest.sha256`; file integrity check. | Manifest file presence; SHA-256 hash matches for all original source files; non-destructive snapshot. | Backup manifest verified before and after each development milestone. | Disaster recovery verification: ensuring pristine codebase state can be completely restored if needed. |
| **11** | **Full UI Integration (R6)** | 5 Cyber-defense screens (Overview, Canary, Network, MITM/Wi-Fi, Forensics); Provider state wiring; navigation. | Empty state rendering; maximum threat list display; posture meter calculation (0–100%); orientation responsiveness. | Providers react to real-time events from `EventChannel` and update badges, posture meters, and ledger history. | User monitors real-time defense dashboard while simulating port probes and viewing immediate UI posture change. |
| **12** | **Genuine Execution (R7)** | Real sockets for honeypot; real `/proc/net/arp` / ip neigh parsers; real TLS probes; real KeyStore ECDSA P-256 crypto. | Offline mode handling; network permission constraints; hardware enclave fallback (StrongBox to TEE). | Native Kotlin services pass genuine telemetry to Dart layer across platform channels. | App operates under live network conditions without mock or fake data. |
| **13** | **100% Flutter Test Pass Rate (R7)** | All unit, widget, and E2E test suites pass with 0 failures under `flutter test`. | Platform channel mocking for headless test environments; edge-case assertions; deterministic test isolation. | Flutter tests exercise all models, services, providers, and UI screens. | Continuous integration pipeline executes test suite and confirms 100% pass before release build. |
| **14** | **Clean ARM64 Release APK Build (R7)** | Gradle release build (`flutter build apk --release`); ProGuard rules; AndroidManifest permissions; ARM64 v8a target. | ProGuard obfuscation without stripping KeyStore/JNI reflection; minSdk 26 compatibility; compileSdk 34. | Native Kotlin + Flutter engine compile into a production-ready APK binary. | App installed on physical ARM64 Android device for field deployment. |

---

## 3. Test Architecture & Directory Layout

### 3.1 Directory Layout
```text
C:\Users\lsk87\OneDrive\Desktop\CRYPTO\CAPSTONE\
├── TEST_INFRA.md                            # Test infrastructure & coverage specification
├── TEST_READY.md                            # Test track readiness report
├── verify.py                                # Standalone forensic validator script
├── report.json                              # Canonical exported forensic ledger
├── test/
│   ├── e2e/
│   │   ├── e2e_port_canary_test.dart        # Tier 1–4 tests for Port Canary Honeypot (R1)
│   │   ├── e2e_arp_scanner_spoof_test.dart  # Tier 1–4 tests for Subnet & Live ARP Spoofing (R2)
│   │   ├── e2e_badssl_mitm_test.dart        # Tier 1–4 tests for BadSSL & Rogue CA Alerts (R3)
│   │   ├── e2e_forensic_ledger_test.dart    # Tier 1–4 tests for Forensic Ledger & Exporter (R4)
│   │   ├── e2e_wifi_deauth_test.dart        # Tier 1–4 tests for Wi-Fi Deauth Sliding Window (R5)
│   │   ├── test_forensic_verify.py          # Comprehensive Python E2E verification test suite
│   │   ├── test_cross_feature_scenarios.py  # Tier 3 & Tier 4 real-world integration test runner
│   │   └── run_all_e2e_tests.py             # Master test orchestrator executing all E2E tiers
│   └── unit/
│       ├── crypto_ledger_test.dart          # M1 Cryptographic core unit tests
│       ├── arp_scanner_test.dart            # M2 ARP scanner unit tests
│       ├── badssl_mitm_test.dart            # M2 BadSSL unit tests
│       ├── port_canary_test.dart            # M2 Port canary unit tests
│       └── wifi_deauth_test.dart            # M2 Wi-Fi deauth unit tests
```

### 3.2 Test Runners & Invocation Commands
1. **Dart / Flutter Test Runner**:
   ```powershell
   flutter test test/e2e/
   flutter test
   ```
2. **Python Standalone Forensic Test Runner**:
   ```powershell
   python -m unittest test/e2e/test_forensic_verify.py
   python test/e2e/run_all_e2e_tests.py
   ```
3. **Standalone Production CLI Verification**:
   ```powershell
   python verify.py report.json
   ```

### 3.3 Pass / Fail Semantics
- **Clean Exit (Exit Code 0)**:
  - All test assertions evaluate to true.
  - Zero uncaught exceptions.
  - All cryptographic signatures, hash chains, and HMAC digests verify bit-for-bit.
- **Failure Exit (Exit Code != 0)**:
  - Any assertion mismatch triggers immediate failure output detailing expected vs actual.
  - Any hash chain breakage or invalid signature flags tamper violation.

---

## 4. Coverage Thresholds & Quality Gates

| Tier | Category | Minimum Required Test Cases | Description & Invariants |
|------|----------|-----------------------------|---------------------------|
| **Tier 1** | **Feature Coverage** | >= 5 per feature (Total >= 25) | Verifies happy paths and core functionality for each security feature in isolation. |
| **Tier 2** | **Boundary & Corner Cases** | >= 5 per feature (Total >= 25) | Verifies extreme limits, malformed inputs, buffer bounds, timeout conditions, and error paths. |
| **Tier 3** | **Cross-Feature Combinations** | >= 10 interactions | Verifies pairwise interactions, shared cryptographic ledger state, event streaming, and alert propagation. |
| **Tier 4** | **Real-World Scenarios** | >= 5 full workflows | Verifies complete operational cybersecurity scenarios from probe detection to forensic export and auditor verification. |

All test cases compute real SHA-256 hashes and verify real cryptographic chain linkages. To run hermetically on desktop host environments without hardware AndroidKeyStore access, unit and widget tests inject deterministic signatures via a test-only signer (`customSigner`); the production execution path uses hardware-isolated KeyStore ECDSA signing (`signLedgerBlock`). Production ECDSA signing is exercised by ForensicCryptoManagerTest (Robolectric-backed AndroidKeyStore).
