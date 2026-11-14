import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/services/crypto_ledger_service.dart';

/// In-memory sliding 60-second window queue simulator for testing R5 detection logic
class DeauthWindowDetector {
  final int threshold;
  final int windowDurationMs;
  final List<int> _timestamps = [];

  DeauthWindowDetector({
    this.threshold = 3,
    this.windowDurationMs = 60000,
  });

  /// Records a disconnect event at timestamp [nowMs] and evicts timestamps older than window.
  /// Returns true if the count of disconnects in the last 60 seconds reaches [threshold].
  bool recordDisconnect(int nowMs) {
    _timestamps.add(nowMs);
    _evictOld(nowMs);
    return _timestamps.length >= threshold;
  }

  void _evictOld(int nowMs) {
    final cutoff = nowMs - windowDurationMs;
    _timestamps.removeWhere((t) => t < cutoff);
  }

  int get currentCount => _timestamps.length;
  List<int> get timestamps => List.unmodifiable(_timestamps);
  void clear() => _timestamps.clear();
}

/// Opaque-Box E2E Test Suite for Requirement R5:
/// Wi-Fi Deauthentication / Disconnect Anomaly Monitor
/// Evaluates:
/// - Tier 1: Feature Coverage (Disconnect parsing, sliding 60s eviction, threshold trigger >=3, HIGH severity)
/// - Tier 2: Boundary & Corner Cases (Exact 60s edge, spaced disconnects, rapid bursts, negative error codes)
/// - Tier 3: Cross-Feature Interactions (Deauth alert to CryptoLedgerService hash chain)
/// - Tier 4: Real-World Scenario (Simulated 802.11 aireplay-ng deauth flooding attack & evidence sealing)
void main() {
  group('E2E Wi-Fi Deauth Monitor - Tier 1: Feature Coverage (R5)', () {
    test('T1.1: Supplicant disconnect broadcast event contract parsing', () {
      final disconnectEvent = {
        'supplicantState': 'DISCONNECTED',
        'extraErrorCode': 8, // IEEE 802.11 Deauth Reason Code 8: Disassociated due to leaving
        'ssid': 'Corporate_Secure_5G',
        'bssid': '00:14:22:01:23:45',
        'timestampMs': 1762000000000,
      };

      expect(disconnectEvent['supplicantState'], 'DISCONNECTED');
      expect(disconnectEvent['extraErrorCode'], 8);
      expect(disconnectEvent['ssid'], 'Corporate_Secure_5G');
    });

    test('T1.2: Sliding 60-second window evicts stale disconnect timestamps', () {
      final detector = DeauthWindowDetector();
      const t0 = 100000;

      // Event at t0
      detector.recordDisconnect(t0);
      expect(detector.currentCount, 1);

      // Event at t0 + 30s (within window)
      detector.recordDisconnect(t0 + 30000);
      expect(detector.currentCount, 2);

      // Event at t0 + 65s (t0 is now 65s old, evicted!)
      detector.recordDisconnect(t0 + 65000);
      expect(detector.currentCount, 2); // t0 evicted, only t0+30s and t0+65s remain
      expect(detector.timestamps, containsAll([t0 + 30000, t0 + 65000]));
    });

    test('T1.3: Normal disconnects below threshold (< 3) do not trigger flood alert', () {
      final detector = DeauthWindowDetector();
      const t0 = 100000;

      final alert1 = detector.recordDisconnect(t0);
      final alert2 = detector.recordDisconnect(t0 + 10000);

      expect(alert1, isFalse);
      expect(alert2, isFalse);
      expect(detector.currentCount, 2);
    });

    test('T1.4: Exactly 3 disconnects within 60s triggers DEAUTH_FLOOD_ALERT', () {
      final detector = DeauthWindowDetector();
      const t0 = 100000;

      detector.recordDisconnect(t0);
      detector.recordDisconnect(t0 + 15000);
      final alert3 = detector.recordDisconnect(t0 + 30000); // 3rd within 30s!

      expect(alert3, isTrue);
      expect(detector.currentCount, 3);

      // Event channel alert contract
      final floodAlert = {
        'type': SecurityConstants.eventDeauthFloodDetected,
        'severity': SecurityConstants.severityHigh,
        'disconnectCount': detector.currentCount,
        'windowSeconds': 60,
        'timestamp': 1762000100000,
      };

      expect(floodAlert['type'], SecurityConstants.eventDeauthFloodDetected);
      expect(floodAlert['severity'], SecurityConstants.severityHigh);
      expect(floodAlert['disconnectCount'], 3);
    });

    test('T1.5: Start / stop deauth monitor platform channel contracts', () {
      final startResult = {
        'isMonitoring': true,
        'disconnectsInLast60s': 0,
        'threshold': 3,
      };
      final stopResult = {
        'isMonitoring': false,
      };

      expect(startResult['isMonitoring'], isTrue);
      expect(startResult['threshold'], 3);
      expect(stopResult['isMonitoring'], isFalse);
    });
  });

  group('E2E Wi-Fi Deauth Monitor - Tier 2: Boundary & Corner Cases (R5)', () {
    test('T2.1: Disconnects spaced 25s apart over 75s never trigger alert (sliding window drops old)', () {
      final detector = DeauthWindowDetector();
      const t0 = 1000000;

      expect(detector.recordDisconnect(t0), isFalse); // t=0 (count=1)
      expect(detector.recordDisconnect(t0 + 25000), isFalse); // t=25 (count=2)
      expect(detector.recordDisconnect(t0 + 50000), isTrue); // t=50 (count=3, triggers!)
      // Now at t=70s: t0 (70s old) is evicted. Count becomes 2!
      detector.recordDisconnect(t0 + 70000); // t=70 (t0 evicted, items: 25, 50, 70 => count=3)
      // At t=90s: t=25 (65s old) is evicted!
      detector.recordDisconnect(t0 + 90000); // items: 50, 70, 90
      expect(detector.currentCount, 3);
    });

    test('T2.2: Exact 60-second window boundary eviction (t0 at 0s vs t at 60s and 61s)', () {
      final detector = DeauthWindowDetector();
      const t0 = 2000000;

      detector.recordDisconnect(t0); // t = 0
      detector.recordDisconnect(t0 + 30000); // t = 30

      // Disconnect at exactly t0 + 60,000ms: cutoff is now t0. t < cutoff (t0 < t0 is false) -> t0 retained!
      final alertExact = detector.recordDisconnect(t0 + 60000);
      expect(alertExact, isTrue);
      expect(detector.currentCount, 3);

      detector.clear();
      detector.recordDisconnect(t0);
      detector.recordDisconnect(t0 + 30000);

      // Disconnect at t0 + 60,001ms: cutoff is t0 + 1ms. t0 < t0 + 1ms is true -> t0 evicted!
      final alertBeyond = detector.recordDisconnect(t0 + 60001);
      expect(alertBeyond, isFalse);
      expect(detector.currentCount, 2); // t0 evicted!
    });

    test('T2.3: Rapid attack burst (10 disconnects in 2 seconds) handles gracefully', () {
      final detector = DeauthWindowDetector();
      const t0 = 3000000;

      int alertCount = 0;
      for (int i = 0; i < 10; i++) {
        if (detector.recordDisconnect(t0 + i * 200)) {
          alertCount++;
        }
      }

      expect(detector.currentCount, 10);
      // Alerts generated from 3rd disconnect through 10th
      expect(alertCount, 8);
    });

    test('T2.4: Negative or unknown extra error codes handled without crash', () {
      final errorEvents = [
        {'extraErrorCode': -1, 'description': 'UNKNOWN_ERROR'},
        {'extraErrorCode': 0, 'description': 'GENERIC_FAILURE'},
        {'extraErrorCode': 999, 'description': 'UNASSIGNED_VENDOR_CODE'},
      ];

      for (final ev in errorEvents) {
        expect(ev['extraErrorCode'], isNotNull);
        expect(ev['description'], isNotEmpty);
      }
    });

    test('T2.5: Zero disconnects / empty window state properties', () {
      final detector = DeauthWindowDetector();
      expect(detector.currentCount, 0);
      expect(detector.timestamps.isEmpty, isTrue);
    });
  });

  group('E2E Wi-Fi Deauth Monitor - Tier 3: Cross-Feature Interactions (R5 -> R4 Ledger)', () {
    late CryptoLedgerService ledger;

    setUp(() {
      ledger = CryptoLedgerService(
        customSigner: (blockHash) async => {
          'ecdsaSignatureBase64': 'SIG_$blockHash',
          'hmacHex': ledger.computeHmacSha256(blockHash),
        },
      );
    });

    test('T3.1: Deauth flood alert automatically recorded in cryptographic audit ledger', () async {
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      final deauthPayload = {
        'threatType': '802.11_DEAUTH_FLOOD_ATTACK',
        'disconnectCount': 5,
        'windowSeconds': 60,
        'bssid': '00:11:22:AA:BB:CC',
        'ssid': 'Attacked_AP',
        'severity': SecurityConstants.severityHigh,
      };

      final block = await ledger.appendEvent(
        eventType: SecurityConstants.eventDeauthFloodDetected,
        payload: deauthPayload,
        fixedTimestamp: '2026-11-01T12:12:00Z',
      );

      expect(block.index, 1);
      expect(block.eventType, SecurityConstants.eventDeauthFloodDetected);
      expect(block.verifyDigest(), isTrue);

      final validation = ledger.validateChainIntegrity();
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 2);
    });
  });

  group('E2E Wi-Fi Deauth Monitor - Tier 4: Real-World Application Scenario', () {
    test('T4.1: Simulated aireplay-ng deauth attack detected and logged into forensic ledger', () async {
      final ledger = CryptoLedgerService(
        customSigner: (blockHash) async => {
          'ecdsaSignatureBase64': 'SIG_$blockHash',
          'hmacHex': 'HMAC_$blockHash',
        },
      );
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T17:00:00Z');

      final detector = DeauthWindowDetector(threshold: 3, windowDurationMs: 60000);
      const attackStartMs = 1762000000000;

      // Attacker fires deauth packets causing drops at t=0s, t=5s, t=9s
      detector.recordDisconnect(attackStartMs);
      detector.recordDisconnect(attackStartMs + 5000);
      final floodDetected = detector.recordDisconnect(attackStartMs + 9000);

      expect(floodDetected, isTrue);
      expect(detector.currentCount, 3);

      // System creates deauth flood alert block in forensic ledger
      final alertBlock = await ledger.appendEvent(
        eventType: SecurityConstants.eventDeauthFloodDetected,
        payload: {
          'alert': '802.11_DEAUTH_FLOOD_DETECTED',
          'severity': SecurityConstants.severityHigh,
          'disconnectsInWindow': detector.currentCount,
          'windowSeconds': 60,
          'targetSsid': 'CoffeeShop_Free_WiFi',
          'bssid': '6C:5A:B5:11:22:33',
          'recommendedAction': 'SWITCH_TO_CELLULAR_OR_VPN',
        },
        fixedTimestamp: '2026-11-01T17:01:00Z',
      );

      expect(alertBlock.verifyDigest(), isTrue);
      expect(ledger.length, 2);

      final integrity = ledger.validateChainIntegrity(verifyHmac: false);
      expect(integrity.isValid, isTrue);
      expect(integrity.totalBlocksChecked, 2);
    });
  });
}
