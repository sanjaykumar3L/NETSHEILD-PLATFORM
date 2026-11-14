import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';

/// Helper simulation class modeling the native WifiDisconnectReceiver sliding window and RSSI logic
class NativeWindowQueueSimulator {
  final int threshold;
  final int windowDurationMs;
  final int alertCooldownMs;
  final int minRobustRssiDbm;
  final List<int> _timestamps = [];
  int _lastAlertTimestamp = 0;
  int lastKnownRssi;

  NativeWindowQueueSimulator({
    this.threshold = 3,
    this.windowDurationMs = 60000,
    this.alertCooldownMs = 20000,
    this.minRobustRssiDbm = -65,
    int initialRssi = -50, // Default robust signal for standard queue tests
  }) : lastKnownRssi = initialRssi;

  void onConnected(int rssi) {
    if (rssi != -127) {
      lastKnownRssi = rssi;
    }
  }

  bool onDisconnect(int nowMs) {
    // If no prior connection recorded (-127), skip anomaly check
    if (lastKnownRssi == -127) {
      return false;
    }

    // Only alert if prior connection had robust signal (>= -65 dBm)
    if (lastKnownRssi < minRobustRssiDbm) {
      return false;
    }

    _timestamps.add(nowMs);
    final cutoff = nowMs - windowDurationMs;
    _timestamps.removeWhere((t) => t < cutoff);

    if (_timestamps.length >= threshold && (nowMs - _lastAlertTimestamp > alertCooldownMs)) {
      _lastAlertTimestamp = nowMs;
      return true;
    }
    return false;
  }

  int get currentCount => _timestamps.length;
  List<int> get timestamps => List.unmodifiable(_timestamps);
  void clear() {
    _timestamps.clear();
    lastKnownRssi = -50;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Wi-Fi Deauth Monitor Unit Tests (R5) - Model & Threat Parsing', () {
    test('ThreatEvent parses native DEAUTH_FLOOD_ALERT platform event correctly', () {
      final alertMap = {
        'type': 'DEAUTH_FLOOD_ALERT',
        'severity': 'HIGH',
        'disconnectCount': 5,
        'windowSeconds': 60,
        'timestamp': 1762000000000,
      };

      final event = ThreatEvent.fromPlatformMap(alertMap);

      expect(event.type, SecurityConstants.eventDeauthFloodDetected);
      expect(event.severity, SecurityConstants.severityHigh);
      expect(event.isHigh, isTrue);
      expect(event.payload['disconnectCount'], 5);
      expect(event.payload['windowSeconds'], 60);
      expect(event.title, contains('5 drops / 60s'));
      expect(event.description, contains('Detected 5 Wi-Fi supplicant disconnections within 60 seconds'));
    });

    test('ThreatEvent parses native DISCONNECT_ANOMALY platform event with RSSI correctly', () {
      final alertMap = {
        'type': SecurityConstants.eventDisconnectAnomaly,
        'severity': SecurityConstants.severityHigh,
        'disconnectCount': 4,
        'lastRssiDbm': -55,
        'windowSeconds': 60,
        'timestamp': 1762000000000,
      };

      final event = ThreatEvent.fromPlatformMap(alertMap);

      expect(event.type, SecurityConstants.eventDisconnectAnomaly);
      expect(event.payload['disconnectCount'], 4);
      expect(event.payload['lastRssiDbm'], -55);
      expect(event.title, contains('4 drops / 60s'));
    });

    test('ThreatEvent normalizes DEAUTH_FLOOD_DETECTED variation to standard constant', () {
      final alertMap = {
        'type': 'DEAUTH_FLOOD_DETECTED',
        'severity': 'HIGH',
        'disconnectCount': 3,
        'timestamp': 1762000010000,
      };

      final event = ThreatEvent.fromPlatformMap(alertMap);

      expect(event.type, SecurityConstants.eventDeauthFloodDetected);
      expect(event.payload['disconnectCount'], 3);
    });
  });

  group('Wi-Fi Deauth Monitor Unit Tests (R5) - Sliding Window Queue Logic', () {
    test('Behavioral test (a): prior connection with weak RSSI = -75, then 3 disconnects -> no alert', () {
      final queue = NativeWindowQueueSimulator();
      const t0 = 1000000;

      // Simulate prior connection with weak RSSI (-75 dBm < -65 dBm threshold)
      queue.onConnected(-75);

      final alert1 = queue.onDisconnect(t0);
      final alert2 = queue.onDisconnect(t0 + 5000);
      final alert3 = queue.onDisconnect(t0 + 10000);

      expect(alert1, isFalse);
      expect(alert2, isFalse);
      expect(alert3, isFalse, reason: 'Weak RSSI drops must not trigger disconnect anomaly alert');
    });

    test('Behavioral test (b): prior connection with strong RSSI = -50, then 3 disconnects -> alert fires', () {
      final queue = NativeWindowQueueSimulator();
      const t0 = 1000000;

      // Simulate prior connection with strong RSSI (-50 dBm >= -65 dBm threshold)
      queue.onConnected(-50);

      final alert1 = queue.onDisconnect(t0);
      final alert2 = queue.onDisconnect(t0 + 5000);
      final alert3 = queue.onDisconnect(t0 + 10000);

      expect(alert1, isFalse);
      expect(alert2, isFalse);
      expect(alert3, isTrue, reason: 'Strong RSSI with 3 rapid disconnects must trigger disconnect anomaly alert');
    });

    test('Normal disconnects below threshold (< 3) do not trigger alert', () {
      final queue = NativeWindowQueueSimulator();
      const t0 = 1000000;

      final alert1 = queue.onDisconnect(t0);
      final alert2 = queue.onDisconnect(t0 + 20000);

      expect(alert1, isFalse);
      expect(alert2, isFalse);
      expect(queue.currentCount, 2);
    });

    test('Threshold of 3 disconnects within 60s triggers flooding alert', () {
      final queue = NativeWindowQueueSimulator();
      const t0 = 1000000;

      queue.onDisconnect(t0);
      queue.onDisconnect(t0 + 15000);
      final alert3 = queue.onDisconnect(t0 + 25000);

      expect(alert3, isTrue);
      expect(queue.currentCount, 3);
    });

    test('Old timestamps (> 60s) are evicted from the sliding window queue', () {
      final queue = NativeWindowQueueSimulator();
      const t0 = 2000000;

      queue.onDisconnect(t0);
      queue.onDisconnect(t0 + 30000);
      expect(queue.currentCount, 2);

      // Next disconnect at t0 + 65s (t0 is 65s old, evicted!)
      queue.onDisconnect(t0 + 65000);
      expect(queue.currentCount, 2);
      expect(queue.timestamps, containsAll([t0 + 30000, t0 + 65000]));
    });

    test('Exact 60,000ms boundary edge condition test', () {
      final queue = NativeWindowQueueSimulator();
      const t0 = 3000000;

      queue.onDisconnect(t0);
      queue.onDisconnect(t0 + 30000);

      // Disconnect at t0 + 60,000ms (cutoff is t0, t0 < t0 is false, so t0 is preserved!)
      final alertExact = queue.onDisconnect(t0 + 60000);
      expect(alertExact, isTrue);
      expect(queue.currentCount, 3);

      queue.clear();
      queue.onDisconnect(t0);
      queue.onDisconnect(t0 + 30000);

      // Disconnect at t0 + 60,001ms (cutoff is t0 + 1ms, t0 < t0 + 1ms is true, so t0 is evicted!)
      final alertBeyond = queue.onDisconnect(t0 + 60001);
      expect(alertBeyond, isFalse);
      expect(queue.currentCount, 2);
    });

    test('20-second cooldown suppresses redundant alert storming during active attack', () {
      final queue = NativeWindowQueueSimulator(alertCooldownMs: 20000);
      const t0 = 4000000;

      // 3 disconnects trigger initial alert
      queue.onDisconnect(t0);
      queue.onDisconnect(t0 + 2000);
      final initialAlert = queue.onDisconnect(t0 + 4000);
      expect(initialAlert, isTrue);

      // Disconnect at t0 + 10s: count is 4, but within 20s cooldown -> suppressed!
      final suppressedAlert = queue.onDisconnect(t0 + 10000);
      expect(suppressedAlert, isFalse);

      // Disconnect at t0 + 25s: 21s after last alert (> 20s cooldown) -> fires again!
      final cooldownExpiredAlert = queue.onDisconnect(t0 + 25000);
      expect(cooldownExpiredAlert, isTrue);
    });
  });

  group('Wi-Fi Deauth Monitor Unit Tests (R5) - Platform Channels', () {
    const channelName = SecurityConstants.methodChannelName;
    late MethodChannel testChannel;

    setUp(() {
      testChannel = const MethodChannel(channelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (MethodCall call) async {
        if (call.method == 'startDeauthMonitor') {
          return {
            'isMonitoring': true,
            'disconnectsInLast60s': 0,
            'threshold': 3,
          };
        } else if (call.method == 'stopDeauthMonitor') {
          return {
            'isMonitoring': false,
          };
        }
        return null;
      });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, null);
    });

    test('startDeauthMonitor calls native service and returns monitoring status', () async {
      final service = PlatformChannelsService(methodChannel: testChannel);
      final status = await service.startDeauthMonitor();

      expect(status['isMonitoring'], isTrue);
      expect(status['threshold'], 3);
    });

    test('stopDeauthMonitor calls native service and returns stopped status', () async {
      final service = PlatformChannelsService(methodChannel: testChannel);
      final status = await service.stopDeauthMonitor();

      expect(status['isMonitoring'], isFalse);
    });

    test('PlatformException handled safely during monitor lifecycle', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (call) async {
        throw PlatformException(code: 'RECEIVER_ERROR', message: 'Failed to register');
      });

      final service = PlatformChannelsService(methodChannel: testChannel);
      final status = await service.startDeauthMonitor();

      expect(status['isMonitoring'], isFalse);
      expect(status['error'], 'Failed to register');
    });
  });

  group('Wi-Fi Deauth Threat Stream & CryptoLedger Auto-Log', () {
    test('bindLedger records deauth flood attack directly into immutable blockchain', () async {
      final streamController = StreamController<dynamic>();
      final service = PlatformChannelsService(customEventStream: streamController.stream);

      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {
          'ecdsaSignatureBase64': 'SIG_$hash',
          'hmacHex': 'HMAC_$hash',
        },
      );

      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      service.bindLedger(ledger);

      streamController.add({
        'type': 'DEAUTH_FLOOD_ALERT',
        'severity': 'HIGH',
        'disconnectCount': 4,
        'windowSeconds': 60,
        'timestamp': 1762000000000,
      });

      await pumpEventQueue();

      expect(ledger.length, 2);
      final block = ledger.tip!;
      expect(block.eventType, SecurityConstants.eventDeauthFloodDetected);
      expect(block.payload['disconnectCount'], 4);
      expect(block.payload['windowSeconds'], 60);
      expect(block.verifyDigest(), isTrue);

      final integrity = ledger.validateChainIntegrity(verifyHmac: false);
      expect(integrity.isValid, isTrue);

      service.dispose();
      await streamController.close();
    });
  });
}
