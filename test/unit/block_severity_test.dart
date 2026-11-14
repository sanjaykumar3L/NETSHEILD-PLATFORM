import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/models/block_severity.dart';
import 'package:capstone/models/detector_result.dart';
import 'package:capstone/models/ledger_block.dart';

void main() {
  group('BlockSeverity & blockSeverity(LedgerBlock) - Finding H9', () {
    LedgerBlock makeBlock(String eventType, [Map<String, dynamic>? payload]) {
      return LedgerBlock(
        index: 1,
        timestamp: '2026-11-10T12:00:00Z',
        eventType: eventType,
        payload: payload ?? {},
        previousHash: '0' * 64,
        hash: 'a' * 64,
        ecdsaSignature: 'mock_signature',
      );
    }

    test('PORT_CANARY_PROBE maps to likely (yellow/caution), not confirmed', () {
      final block = makeBlock('PORT_CANARY_PROBE', {'remoteIp': '192.168.1.50', 'port': 5555});
      expect(blockSeverity(block), equals(BlockSeverity.likely));
    });

    test('ARP_SPOOF_ALERT and ARP_SPOOF_DETECTED map to confirmed', () {
      expect(blockSeverity(makeBlock('ARP_SPOOF_ALERT')), equals(BlockSeverity.confirmed));
      expect(blockSeverity(makeBlock('ARP_SPOOF_DETECTED')), equals(BlockSeverity.confirmed));
    });

    test('DEAUTH_FLOOD_ALERT and DISCONNECT_ANOMALY map to likely', () {
      expect(blockSeverity(makeBlock('DEAUTH_FLOOD_ALERT')), equals(BlockSeverity.likely));
      expect(blockSeverity(makeBlock('DEAUTH_FLOOD_DETECTED')), equals(BlockSeverity.likely));
      expect(blockSeverity(makeBlock('DISCONNECT_ANOMALY')), equals(BlockSeverity.likely));
    });

    test('ROGUE_CA_ALERT and BADSSL_MITM_PROBE map to confirmed', () {
      expect(blockSeverity(makeBlock('ROGUE_CA_ALERT')), equals(BlockSeverity.confirmed));
      expect(blockSeverity(makeBlock('BADSSL_MITM_PROBE')), equals(BlockSeverity.confirmed));
    });

    test('DNS_SPOOF_DETECTED respects payload status if present', () {
      expect(
        blockSeverity(makeBlock('DNS_SPOOF_DETECTED', {'status': 'LIKELY'})),
        equals(BlockSeverity.likely),
      );
      expect(
        blockSeverity(makeBlock('DNS_SPOOF_DETECTED', {'status': 'CONFIRMED'})),
        equals(BlockSeverity.confirmed),
      );
      expect(
        blockSeverity(makeBlock('DNS_SPOOF_DETECTED')),
        equals(BlockSeverity.confirmed),
      );
    });

    test('EVIL_TWIN_ALERT and EVIL_TWIN_DETECTED map to confirmed', () {
      expect(blockSeverity(makeBlock('EVIL_TWIN_ALERT')), equals(BlockSeverity.confirmed));
      expect(blockSeverity(makeBlock('EVIL_TWIN_DETECTED')), equals(BlockSeverity.confirmed));
    });

    test('GENESIS, SYSTEM_BOOT, AUDIT_SNAPSHOT map to clear', () {
      expect(blockSeverity(makeBlock('GENESIS')), equals(BlockSeverity.clear));
      expect(blockSeverity(makeBlock('SYSTEM_BOOT')), equals(BlockSeverity.clear));
      expect(blockSeverity(makeBlock('AUDIT_SNAPSHOT')), equals(BlockSeverity.clear));
      expect(blockSeverity(makeBlock('DETECTOR_SWEEP_COMPLETED')), equals(BlockSeverity.clear));
    });

    test('Fallback uses detectorSeverity and defaults to unknown', () {
      expect(
        blockSeverity(makeBlock('UNKNOWN_EVENT', {'detectorName': 'ArpScanner', 'severity': 'LOW'})),
        equals(BlockSeverity.confirmed),
      );
      expect(
        blockSeverity(makeBlock('UNKNOWN_EVENT', {'detectorName': 'PortCanary', 'severity': 'CRITICAL'})),
        equals(BlockSeverity.likely),
      );
      expect(
        blockSeverity(makeBlock('CUSTOM_EVENT', {'severity': 'CRITICAL'})),
        equals(BlockSeverity.unknown),
      );
      expect(
        blockSeverity(makeBlock('CUSTOM_EVENT', {})),
        equals(BlockSeverity.unknown),
      );
    });

    test('Parity test: detector blockSeverity matches computeVerdict for all detectors (Finding H9 Defect 1)', () {
      final cases = [
        {
          'detector': 'ArpScanner',
          'block': makeBlock('ARP_SPOOF_ALERT', {'detectorName': 'ArpScanner'}),
          'result': const DetectorResult(
            detectorName: 'ArpScanner',
            status: DetectorStatus.confirmed,
            evidence: 'Colliding MAC',
          ),
          'expectedSeverity': BlockSeverity.confirmed,
          'expectedVerdict': NetworkVerdict.unsafe,
        },
        {
          'detector': 'BadSslProber',
          'block': makeBlock('ROGUE_CA_ALERT', {'detectorName': 'BadSslProber'}),
          'result': const DetectorResult(
            detectorName: 'BadSslProber',
            status: DetectorStatus.confirmed,
            evidence: 'Rogue CA',
          ),
          'expectedSeverity': BlockSeverity.confirmed,
          'expectedVerdict': NetworkVerdict.unsafe,
        },
        {
          'detector': 'DnsIntegrity',
          'block': makeBlock('DNS_SPOOF_ALERT', {'detectorName': 'DnsIntegrity', 'status': 'CONFIRMED'}),
          'result': const DetectorResult(
            detectorName: 'DnsIntegrity',
            status: DetectorStatus.confirmed,
            evidence: 'DNS Hijack',
          ),
          'expectedSeverity': BlockSeverity.confirmed,
          'expectedVerdict': NetworkVerdict.unsafe,
        },
        {
          'detector': 'EvilTwin',
          'block': makeBlock('EVIL_TWIN_ALERT', {'detectorName': 'EvilTwin'}),
          'result': const DetectorResult(
            detectorName: 'EvilTwin',
            status: DetectorStatus.confirmed,
            evidence: 'Evil Twin BSSID',
          ),
          'expectedSeverity': BlockSeverity.confirmed,
          'expectedVerdict': NetworkVerdict.unsafe,
        },
        {
          'detector': 'PortCanary',
          'block': makeBlock('PORT_CANARY_PROBE', {'detectorName': 'PortCanary', 'severity': 'CRITICAL'}),
          'result': const DetectorResult(
            detectorName: 'PortCanary',
            status: DetectorStatus.confirmed,
            evidence: 'Canary Probe',
          ),
          'expectedSeverity': BlockSeverity.likely,
          'expectedVerdict': NetworkVerdict.caution,
        },
        {
          'detector': 'WifiDisconnect',
          'block': makeBlock('WIFI_DISCONNECT', {'detectorName': 'WifiDisconnect', 'severity': 'CRITICAL'}),
          'result': const DetectorResult(
            detectorName: 'WifiDisconnect',
            status: DetectorStatus.confirmed,
            evidence: 'Disconnect flood',
          ),
          'expectedSeverity': BlockSeverity.likely,
          'expectedVerdict': NetworkVerdict.caution,
        },
        {
          'detector': 'GENESIS',
          'block': makeBlock('GENESIS', {'detectorName': 'GENESIS'}),
          'result': const DetectorResult(
            detectorName: 'GENESIS',
            status: DetectorStatus.clear,
            evidence: 'Genesis root',
          ),
          'expectedSeverity': BlockSeverity.clear,
          'expectedVerdict': NetworkVerdict.trusted,
        },
        {
          'detector': 'DETECTOR_SWEEP_COMPLETED',
          'block': makeBlock('DETECTOR_SWEEP_COMPLETED', {'detectorName': 'DETECTOR_SWEEP_COMPLETED'}),
          'result': const DetectorResult(
            detectorName: 'DETECTOR_SWEEP_COMPLETED',
            status: DetectorStatus.clear,
            evidence: 'Sweep ok',
          ),
          'expectedSeverity': BlockSeverity.clear,
          'expectedVerdict': NetworkVerdict.trusted,
        },
      ];

      for (final c in cases) {
        final detector = c['detector'] as String;
        final block = c['block'] as LedgerBlock;
        final result = c['result'] as DetectorResult;
        final expectedSeverity = c['expectedSeverity'] as BlockSeverity;
        final expectedVerdict = c['expectedVerdict'] as NetworkVerdict;

        // 1. Assert blockSeverity evaluates to expected severity
        final blockSev = blockSeverity(block);
        expect(blockSev, equals(expectedSeverity),
            reason: 'blockSeverity($detector) failed to match expected');

        // 2. Assert computeVerdict evaluates to expected verdict
        final verdict = computeVerdict([result]);
        expect(verdict, equals(expectedVerdict),
            reason: 'computeVerdict($detector) failed to match expected');

        // 3. Parity assertion: blockSeverity must match verdict classification
        if (expectedSeverity == BlockSeverity.confirmed) {
          expect(verdict, equals(NetworkVerdict.unsafe),
              reason: 'Parity failure: $detector has confirmed blockSeverity but verdict is not unsafe');
        } else if (expectedSeverity == BlockSeverity.likely) {
          expect(verdict, equals(NetworkVerdict.caution),
              reason: 'Parity failure: $detector has likely blockSeverity but verdict is not caution');
        } else if (expectedSeverity == BlockSeverity.clear) {
          expect(verdict, equals(NetworkVerdict.trusted),
              reason: 'Parity failure: $detector has clear blockSeverity but verdict is not trusted');
        }
      }
    });
  });
}
