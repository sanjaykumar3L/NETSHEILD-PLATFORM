import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/detector_result.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('BadSSL MITM Prober Unit Tests (R3) - Model & Results Verification', () {
    test('BadSslProbeResult correctly parses normal secure handshake rejection', () {
      final resultMap = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'SSLHandshakeException: Handshake failed as expected',
      };

      final probe = BadSslProbeResult.fromMap(resultMap);

      expect(probe.endpoint, 'https://self-signed.badssl.com');
      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
      expect(probe.responseCode, isNull);
      expect(probe.details, contains('SSLHandshakeException'));
    });

    test('BadSslProbeResult correctly parses rogue CA interception attack', () {
      final resultMap = {
        'endpoint': 'https://untrusted-root.badssl.com',
        'isSecure': false,
        'mitmDetected': true,
        'responseCode': 200,
        'details': 'ROGUE_CA_INTERCEPTION: Connection succeeded (HTTP 200). Untrusted certificate accepted!',
      };

      final probe = BadSslProbeResult.fromMap(resultMap);

      expect(probe.endpoint, 'https://untrusted-root.badssl.com');
      expect(probe.isSecure, isFalse);
      expect(probe.mitmDetected, isTrue);
      expect(probe.responseCode, 200);
      expect(probe.details, contains('ROGUE_CA_INTERCEPTION'));
    });

    test('BadSslProbeResult handles proxy error responses (HTTP 502) as MITM if TLS succeeded', () {
      final resultMap = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': false,
        'mitmDetected': true,
        'responseCode': 502,
        'details': 'TLS completed, proxy returned Bad Gateway',
      };

      final probe = BadSslProbeResult.fromMap(resultMap);

      expect(probe.mitmDetected, isTrue);
      expect(probe.responseCode, 502);
    });

    test('Network timeout / offline status does not trigger false MITM alarm', () {
      final resultMap = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'SocketTimeoutException: Connect unreachable (offline or firewalled)',
      };

      final probe = BadSslProbeResult.fromMap(resultMap);

      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
    });

    test('Network timeout / unreachable status sets couldNotRun and does not trigger false positive', () {
      final resultMap = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': false,
        'mitmDetected': false,
        'couldNotRun': true,
        'responseCode': null,
        'details': 'COULD_NOT_RUN: Endpoint unreachable (SocketTimeoutException: timeout)',
      };

      final probe = BadSslProbeResult.fromMap(resultMap);

      expect(probe.isSecure, isFalse);
      expect(probe.mitmDetected, isFalse);
      expect(probe.couldNotRun, isTrue);
      expect(probe.details, contains('COULD_NOT_RUN'));
    });

    test('Behavioral test: User-installed root CA in AndroidCAStore converts to DetectorResult with status LIKELY', () {
      final probeResults = <BadSslProbeResult>[
        const BadSslProbeResult(
          endpoint: 'https://self-signed.badssl.com',
          isSecure: true,
          mitmDetected: false,
          details: 'SSLHandshakeException: Rejected by platform TLS stack',
        ),
      ];
      final userCas = [
        {'alias': 'user:mitmproxy.crt', 'subject': 'CN=mitmproxy'}
      ];

      final result = evaluateBadSslSweep(
        probeResults: probeResults,
        userCas: userCas,
      );

      expect(result.status, DetectorStatus.likely);
      expect(result.status, isNot(DetectorStatus.clear));
      expect(result.status, isNot(DetectorStatus.confirmed));
      expect(result.evidence, contains('User-installed CA detected'));
    });

    test('Behavioral test: Network timeout on self-signed.badssl.com returns COULD_NOT_RUN (not CLEAR, not LIKELY)', () {
      final probeResults = <BadSslProbeResult>[
        const BadSslProbeResult(
          endpoint: 'https://self-signed.badssl.com',
          isSecure: false,
          mitmDetected: false,
          couldNotRun: true,
          details: 'SocketTimeoutException: Connect timed out',
        ),
      ];

      final result = evaluateBadSslSweep(probeResults: probeResults);

      expect(result.status, DetectorStatus.couldNotRun);
      expect(result.status, isNot(DetectorStatus.clear));
      expect(result.status, isNot(DetectorStatus.likely));
      expect(result.status, isNot(DetectorStatus.confirmed));
      expect(result.evidence, contains('unreachable'));
    });
  });

  group('BadSSL MITM Prober Unit Tests (R3) - Platform Channel Invocations', () {
    const channelName = SecurityConstants.methodChannelName;
    late MethodChannel testChannel;

    setUp(() {
      testChannel = const MethodChannel(channelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (MethodCall call) async {
        if (call.method == 'testBadSslMitm') {
          return [
            {
              'endpoint': 'https://self-signed.badssl.com',
              'isSecure': true,
              'mitmDetected': false,
              'responseCode': null,
              'details': 'SSLHandshakeException: Rejected by platform TLS stack',
            },
            {
              'endpoint': 'https://untrusted-root.badssl.com',
              'isSecure': true,
              'mitmDetected': false,
              'responseCode': null,
              'details': 'SSLHandshakeException: Rejected by platform TLS stack',
            },
          ];
        }
        return null;
      });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, null);
    });

    test('testBadSslMitm invokes native probe and returns endpoint results list', () async {
      final service = PlatformChannelsService(methodChannel: testChannel);
      final results = await service.testBadSslMitm();

      expect(results.length, 2);
      expect(results.every((r) => r.isSecure), isTrue);
      expect(results.any((r) => r.mitmDetected), isFalse);
      expect(results.first.endpoint, 'https://self-signed.badssl.com');
      expect(results.last.endpoint, 'https://untrusted-root.badssl.com');
    });

    test('testBadSslMitm handles platform exceptions gracefully', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (call) async {
        throw PlatformException(code: 'PROBE_ERROR', message: 'Engine failure');
      });

      final service = PlatformChannelsService(methodChannel: testChannel);
      final results = await service.testBadSslMitm();

      expect(results.isEmpty, isTrue);
    });
  });

  group('BadSSL Threat Event & CryptoLedger Auto-Log', () {
    test('ThreatEvent parses ROGUE_CA_ALERT platform event accurately', () {
      final alertMap = {
        'type': 'ROGUE_CA_ALERT',
        'severity': 'CRITICAL',
        'endpoint': 'https://self-signed.badssl.com',
        'responseCode': 200,
        'timestamp': 1762000800000,
      };

      final event = ThreatEvent.fromPlatformMap(alertMap);

      expect(event.type, SecurityConstants.eventBadSslMitmProbe);
      expect(event.severity, SecurityConstants.severityCritical);
      expect(event.isCritical, isTrue);
      expect(event.payload['endpoint'], 'https://self-signed.badssl.com');
      expect(event.title, contains('https://self-signed.badssl.com'));
      expect(event.description, contains('Rogue root CA or TLS proxy interception confirmed'));
    });

    test('bindLedger records rogue CA alert into immutable blockchain block', () async {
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
        'type': 'ROGUE_CA_ALERT',
        'severity': 'CRITICAL',
        'endpoint': 'https://untrusted-root.badssl.com',
        'responseCode': 200,
        'timestamp': 1762000850000,
      });

      await pumpEventQueue();

      expect(ledger.length, 2);
      final block = ledger.tip!;
      expect(block.eventType, SecurityConstants.eventBadSslMitmProbe);
      expect(block.payload['endpoint'], 'https://untrusted-root.badssl.com');
      expect(block.payload['responseCode'], 200);
      expect(block.verifyDigest(), isTrue);

      final validation = ledger.validateChainIntegrity(verifyHmac: false);
      expect(validation.isValid, isTrue);

      service.dispose();
      await streamController.close();
    });
  });
}

/// Simulated DetectorSweepCoordinator BadSSL evaluation mirroring DetectorSweepCoordinator.kt lines 261-291
DetectorResult evaluateBadSslSweep({
  required List<BadSslProbeResult> probeResults,
  List<Map<String, dynamic>> userCas = const [],
}) {
  final rogueCa = probeResults.firstWhere(
    (r) => r.mitmDetected,
    orElse: () => const BadSslProbeResult(endpoint: '', isSecure: false, mitmDetected: false, details: ''),
  );
  if (rogueCa.endpoint.isNotEmpty) {
    return DetectorResult(
      detectorName: 'BadSslProber',
      status: DetectorStatus.confirmed,
      evidence: 'Untrusted SSL certificate accepted on ${rogueCa.endpoint}! Rogue CA or proxy active.',
    );
  }
  if (userCas.isNotEmpty) {
    return const DetectorResult(
      detectorName: 'BadSslProber',
      status: DetectorStatus.likely,
      evidence: 'User-installed CA detected — TLS interception is possible.',
    );
  }
  if (probeResults.isNotEmpty && probeResults.every((r) => r.isSecure)) {
    return const DetectorResult(
      detectorName: 'BadSslProber',
      status: DetectorStatus.clear,
      evidence: 'TLS validation intact: untrusted certificates properly rejected across all endpoints.',
    );
  }
  if (probeResults.any((r) => r.couldNotRun)) {
    return const DetectorResult(
      detectorName: 'BadSslProber',
      status: DetectorStatus.couldNotRun,
      evidence: 'Canary endpoint unreachable (network/timeout); TLS interception verification could not complete.',
    );
  }
  return const DetectorResult(
    detectorName: 'BadSslProber',
    status: DetectorStatus.couldNotRun,
    evidence: 'Probe could not establish remote connection.',
  );
}
