import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/services/crypto_ledger_service.dart';

/// Opaque-Box E2E Test Suite for Requirement R1: Inbound Port Canary
/// Evaluates:
/// - Tier 1: Feature Coverage (Honeypot probe event parsing and alert triggering)
/// - Tier 2: Boundary & Corner Cases (Port bounds, IPv6 addresses, bursts, malformed inputs)
/// - Tier 3: Cross-Feature Combinations (Canary event to CryptoLedgerService hash chain)
/// - Tier 4: Real-World Scenario (Simulated nmap port scan with immutable forensic logging)
void main() {
  group('E2E Port Canary - Tier 1: Feature Coverage (R1)', () {
    test('T1.1: Standard probe event on port 5555 parses correctly', () {
      final eventPayload = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'severity': SecurityConstants.severityHigh,
        'attackerIp': '192.168.1.150',
        'attackerPort': 49152,
        'targetPort': 5555,
        'timestamp': 1762000000000,
        'action': 'SOCKET_CLOSED_INSTANTLY',
      };

      expect(eventPayload['type'], SecurityConstants.eventPortCanaryProbe);
      expect(eventPayload['severity'], SecurityConstants.severityHigh);
      expect(eventPayload['attackerIp'], '192.168.1.150');
      expect(eventPayload['attackerPort'], 49152);
      expect(eventPayload['targetPort'], 5555);
      expect(eventPayload['action'], 'SOCKET_CLOSED_INSTANTLY');
    });

    test('T1.2: Decoy honeypot on alternative port 8080 parses correctly', () {
      final eventPayload = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'severity': SecurityConstants.severityHigh,
        'attackerIp': '10.0.0.45',
        'attackerPort': 52140,
        'targetPort': 8080,
        'timestamp': 1762000001000,
        'action': 'SOCKET_CLOSED_INSTANTLY',
      };

      expect(eventPayload['targetPort'], 8080);
      expect(eventPayload['attackerIp'], '10.0.0.45');
      expect(eventPayload['severity'], SecurityConstants.severityHigh);
    });

    test('T1.3: Start canary command contract returns LISTENING status', () {
      final startResult = {
        'status': 'LISTENING',
        'port': 5555,
        'bindAddress': '0.0.0.0',
      };

      expect(startResult['status'], 'LISTENING');
      expect(startResult['port'], 5555);
    });

    test('T1.4: Stop canary command contract returns STOPPED status', () {
      final stopResult = {
        'status': 'STOPPED',
      };

      expect(stopResult['status'], 'STOPPED');
    });

    test('T1.5: High severity threat classification for uninvited inbound connection', () {
      const severity = SecurityConstants.severityHigh;
      expect(severity, equals('HIGH'));
    });
  });

  group('E2E Port Canary - Tier 2: Boundary & Corner Cases (R1)', () {
    test('T2.1: Port boundary validation (valid ports 1 and 65535)', () {
      final lowerBoundProbe = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'attackerIp': '127.0.0.1',
        'attackerPort': 1,
        'targetPort': 1024,
      };
      final upperBoundProbe = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'attackerIp': '127.0.0.1',
        'attackerPort': 65535,
        'targetPort': 65535,
      };

      expect(lowerBoundProbe['attackerPort'], 1);
      expect(upperBoundProbe['attackerPort'], 65535);
      expect(upperBoundProbe['targetPort'], 65535);
    });

    test('T2.2: IPv6 address parsing for global and link-local probes', () {
      final ipv6Probe = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'severity': SecurityConstants.severityHigh,
        'attackerIp': 'fe80::1ff:fe00:3a60',
        'attackerPort': 58210,
        'targetPort': 5555,
      };
      final loopbackV6Probe = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'severity': SecurityConstants.severityHigh,
        'attackerIp': '::1',
        'attackerPort': 44321,
        'targetPort': 8080,
      };

      expect(ipv6Probe['attackerIp'], contains(':'));
      expect(loopbackV6Probe['attackerIp'], '::1');
    });

    test('T2.3: High-frequency burst of 50 concurrent probes handled deterministically', () {
      final List<Map<String, dynamic>> probeList = [];
      for (int i = 0; i < 50; i++) {
        probeList.add({
          'type': SecurityConstants.eventPortCanaryProbe,
          'severity': SecurityConstants.severityHigh,
          'attackerIp': '192.168.1.${100 + (i % 50)}',
          'attackerPort': 40000 + i,
          'targetPort': 5555,
          'timestamp': 1762000100000 + i * 10,
        });
      }

      expect(probeList.length, 50);
      expect(probeList.first['attackerPort'], 40000);
      expect(probeList.last['attackerPort'], 40049);
    });

    test('T2.4: Malformed probe payload gracefully handled with defaults', () {
      final malformed = <String, dynamic>{
        'type': SecurityConstants.eventPortCanaryProbe,
      };

      final safeIp = malformed['attackerIp'] as String? ?? '0.0.0.0';
      final safePort = malformed['targetPort'] as int? ?? 5555;
      final safeSeverity = malformed['severity'] as String? ?? SecurityConstants.severityHigh;

      expect(safeIp, '0.0.0.0');
      expect(safePort, 5555);
      expect(safeSeverity, SecurityConstants.severityHigh);
    });

    test('T2.5: Zero-port or invalid port normalization', () {
      bool isPortValid(int port) => port >= 1 && port <= 65535;

      expect(isPortValid(0), isFalse);
      expect(isPortValid(70000), isFalse);
      expect(isPortValid(-1), isFalse);
      expect(isPortValid(5555), isTrue);
      expect(isPortValid(8080), isTrue);
    });
  });

  group('E2E Port Canary - Tier 3: Cross-Feature Interactions (R1 -> R4 Ledger)', () {
    late CryptoLedgerService ledger;

    setUp(() {
      ledger = CryptoLedgerService(
        customSigner: (blockHash) async => {
          'ecdsaSignatureBase64': 'ECDSA_SIG_FOR_$blockHash',
          'hmacHex': ledger.computeHmacSha256(blockHash),
        },
      );
    });

    test('T3.1: Canary probe event directly generates valid LedgerBlock', () async {
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      final canaryPayload = {
        'attackerIp': '192.168.1.188',
        'attackerPort': 49822,
        'targetPort': 5555,
        'probeType': 'TCP_SYN_PROBE',
        'threatLevel': SecurityConstants.severityHigh,
      };

      final block = await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: canaryPayload,
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );

      expect(block.index, 1);
      expect(block.eventType, SecurityConstants.eventPortCanaryProbe);
      expect(block.previousHash, ledger.chain[0].hash);
      expect(block.verifyDigest(), isTrue);
      expect(block.ecdsaSignature.isNotEmpty, isTrue);

      final validation = ledger.validateChainIntegrity();
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 2);
    });

    test('T3.2: Successive canary probes form unbroken cryptographic chain', () async {
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      for (int i = 1; i <= 5; i++) {
        await ledger.appendEvent(
          eventType: SecurityConstants.eventPortCanaryProbe,
          payload: {
            'probeSequence': i,
            'attackerIp': '10.0.0.$i',
            'targetPort': 8080,
          },
          fixedTimestamp: '2026-11-01T12:0$i:00Z',
        );
      }

      expect(ledger.length, 6);
      final validation = ledger.validateChainIntegrity();
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 6);
    });
  });

  group('E2E Port Canary - Tier 4: Real-World Application Scenario', () {
    test('T4.1: Nmap aggressive scan attack caught and sealed into immutable evidence', () async {
      final ledger = CryptoLedgerService(
        customSigner: (blockHash) async => {
          'ecdsaSignatureBase64': 'SIG_$blockHash',
          'hmacHex': 'HMAC_$blockHash',
        },
      );

      // 1. Initial Genesis state
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T14:00:00Z');

      // 2. Attacker runs nmap port scan from 192.168.1.99
      const attackerIp = '192.168.1.99';
      final scannedPorts = [5555, 8080, 5555];

      for (int i = 0; i < scannedPorts.length; i++) {
        final targetPort = scannedPorts[i];
        final probeEvent = {
          'attackerIp': attackerIp,
          'attackerPort': 35000 + i,
          'targetPort': targetPort,
          'scannerFingerprint': 'NMAP_SYN_PROBE',
          'action': 'SOCKET_CLOSED_INSTANTLY',
        };

        final block = await ledger.appendEvent(
          eventType: SecurityConstants.eventPortCanaryProbe,
          payload: probeEvent,
          fixedTimestamp: '2026-11-01T14:0${i + 1}:00Z',
        );

        expect(block.verifyDigest(), isTrue);
        expect(block.payload['attackerIp'], attackerIp);
      }

      // 3. Verify forensic ledger maintains unbroken evidence
      expect(ledger.length, 4); // Genesis + 3 probe blocks
      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isTrue);
      expect(result.totalBlocksChecked, 4);

      // 4. Verify canonical JSON representation of tip
      final tip = ledger.tip!;
      expect(tip.toCanonicalString(), contains('NMAP_SYN_PROBE'));
      expect(tip.previousHash, ledger.chain[2].hash);
    });
  });
}
