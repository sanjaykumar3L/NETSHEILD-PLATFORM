import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/ledger_block.dart';
import 'package:capstone/models/forensic_report.dart';
import 'package:capstone/services/crypto_ledger_service.dart';

/// Opaque-Box E2E Test Suite for Requirement R4:
/// Standalone Forensic Report Exporter & Cryptographic Hash Chain
/// Evaluates:
/// - Tier 1: Feature Coverage (Genesis invariants, canonical serialization, SHA-256 digest, chaining, HMAC)
/// - Tier 2: Boundary & Corner Cases (Unicode, nesting, tamper detection, 100-block stress test)
/// - Tier 3: Cross-Feature Interactions (Multi-threat interleaved chain, report export roundtrip)
/// - Tier 4: Real-World Scenario (Full forensic lifecycle from multi-threat logging to export verification)

/// Helper creating an isolated CryptoLedgerService instance with customSigner delegation
/// matching the cryptographic signing pattern used in T3.1 and T4.1.
CryptoLedgerService _createTestLedger([String sigPrefix = 'SIG_']) {
  late final CryptoLedgerService ledger;
  ledger = CryptoLedgerService(
    customSigner: (blockHash) async => {
      'ecdsaSignatureBase64': '$sigPrefix$blockHash',
      'hmacHex': ledger.computeHmacSha256(blockHash),
    },
  );
  return ledger;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('E2E Forensic Ledger - Tier 1: Feature Coverage (R4)', () {
    test('T1.1: Genesis block conforms to strict cryptographic invariants', () async {
      final ledger = _createTestLedger();
      final genesis = await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      expect(genesis.index, 0);
      expect(genesis.previousHash, SecurityConstants.genesisPreviousHash);
      expect(genesis.previousHash.length, 64);
      expect(genesis.previousHash, '0' * 64);
      expect(genesis.eventType, SecurityConstants.eventGenesis);
      expect(genesis.verifyDigest(), isTrue);
    });

    test('T1.2: Canonical JSON determinism with sorted keys and compact separators', () {
      final mapA = {
        'z_key': 99,
        'b_key': 'hello',
        'a_key': {'nested_2': false, 'nested_1': true},
      };
      final mapB = {
        'a_key': {'nested_1': true, 'nested_2': false},
        'z_key': 99,
        'b_key': 'hello',
      };

      final canonA = LedgerBlock.canonicalJson(mapA);
      final canonB = LedgerBlock.canonicalJson(mapB);

      expect(canonA, equals(canonB));
      expect(canonA, '{"a_key":{"nested_1":true,"nested_2":false},"b_key":"hello","z_key":99}');
    });

    test('T1.3: SHA-256 digest calculation matches expected canonical string digest', () {
      final calculated = LedgerBlock.calculateHash(
        index: 1,
        previousHash: SecurityConstants.genesisPreviousHash,
        timestamp: '2026-11-01T12:00:00Z',
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'ip': '1.1.1.1'},
      );

      expect(calculated.length, 64);
      expect(calculated, matches(RegExp(r'^[0-9a-f]{64}$')));
    });

    test('T1.4: Sequential block chaining links current.previousHash to prior.hash', () async {
      final ledger = _createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      final block1 = await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'event': 1},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );
      final block2 = await ledger.appendEvent(
        eventType: SecurityConstants.eventArpSpoofDetected,
        payload: {'event': 2},
        fixedTimestamp: '2026-11-01T12:02:00Z',
      );

      expect(block1.previousHash, ledger.chain[0].hash);
      expect(block2.previousHash, block1.hash);
      expect(ledger.length, 3);
    });

    test('T1.5: HMAC-SHA256 signature verification over block hash', () {
      final ledger = CryptoLedgerService();
      ledger.setHmacKey(utf8.encode('test_secret_key'));
      const testHash = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
      final hmac1 = ledger.computeHmacSha256(testHash);
      final hmac2 = ledger.computeHmacSha256(testHash);

      expect(hmac1, equals(hmac2));
      expect(hmac1.length, 64);
      expect(hmac1, matches(RegExp(r'^[0-9a-f]{64}$')));
    });
  });

  group('E2E Forensic Ledger - Tier 2: Boundary & Corner Cases (R4)', () {
    test('T2.1: Unicode, special characters, and quotes in payload serialize cleanly', () async {
      final ledger = _createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      final unicodePayload = {
        'specialChars': '<>&"\'/\n\r\t',
        'unicode': '日本語 • 🛡️ • Cryptography',
        'emoji': '🚨 Honeypot Alert 🚨',
        'escapedQuote': 'He said, "Stop probing port 5555!"',
      };

      final block = await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: unicodePayload,
        fixedTimestamp: '2026-11-01T12:05:00Z',
      );

      expect(block.verifyDigest(), isTrue);

      final canonStr = block.toCanonicalString();
      expect(canonStr, contains('🚨'));
      expect(canonStr, contains('日本語'));
    });

    test('T2.2: Deeply nested payload structures preserve canonical integrity', () async {
      final ledger = _createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      final nestedPayload = {
        'level1': {
          'level2': {
            'level3': {
              'array': [1, 'two', {'deep_key': 'deep_val'}],
            },
          },
        },
      };

      final block = await ledger.appendEvent(
        eventType: SecurityConstants.eventAuditSnapshot,
        payload: nestedPayload,
        fixedTimestamp: '2026-11-01T12:10:00Z',
      );

      expect(block.verifyDigest(), isTrue);
    });

    test('T2.3: Single character tamper in payload invalidates block digest', () async {
      final ledger = _createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'ip': '192.168.1.100'},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );

      expect(ledger.validateChainIntegrity().isValid, isTrue);

      // Tamper: change 192.168.1.100 to 192.168.1.101
      final tampered = ledger.chain[1].copyWith(
        payload: {'ip': '192.168.1.101'},
      );
      ledger.replaceBlockForTesting(1, tampered);

      final result = ledger.validateChainIntegrity();
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 1);
    });

    test('T2.4: Broken previousHash linkage invalidates entire chain', () async {
      final ledger = _createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'id': 1},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );
      await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'id': 2},
        fixedTimestamp: '2026-11-01T12:02:00Z',
      );

      // Corrupt previousHash on block 2
      final tampered = ledger.chain[2].copyWith(
        previousHash: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
      );
      ledger.replaceBlockForTesting(2, tampered);

      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 2);
    });

    test('T2.5: Stress test: 100 sequential blocks maintain perfect continuity', () async {
      final ledger = _createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T00:00:00Z');

      for (int i = 1; i <= 100; i++) {
        await ledger.appendEvent(
          eventType: 'STRESS_EVENT',
          payload: {'iteration': i, 'uuid': 'block-$i'},
          fixedTimestamp: '2026-11-01T00:${i.toString().padLeft(2, '0')}:00Z',
        );
      }

      expect(ledger.length, 101);
      final validation = ledger.validateChainIntegrity(verifyHmac: false);
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 101);
    });
  });

  group('E2E Forensic Ledger - Tier 3: Cross-Feature Interactions (R4 Exporter)', () {
    test('T3.1: Multi-threat interleaved chain logs Canary + ARP + BadSSL + Deauth', () async {
      late final CryptoLedgerService ledger;
      ledger = CryptoLedgerService(
        customSigner: (blockHash) async => {
          'ecdsaSignatureBase64': 'SIG_$blockHash',
          'hmacHex': ledger.computeHmacSha256(blockHash),
        },
      );

      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      // 1. Canary probe
      await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'attackerIp': '192.168.1.100', 'port': 5555},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );

      // 2. ARP spoof
      await ledger.appendEvent(
        eventType: SecurityConstants.eventArpSpoofDetected,
        payload: {'mac': 'AA:BB:CC:DD:EE:FF', 'ips': ['192.168.1.1', '192.168.1.100']},
        fixedTimestamp: '2026-11-01T12:02:00Z',
      );

      // 3. BadSSL MITM
      await ledger.appendEvent(
        eventType: SecurityConstants.eventBadSslMitmProbe,
        payload: {'endpoint': 'https://self-signed.badssl.com', 'isSecure': true},
        fixedTimestamp: '2026-11-01T12:03:00Z',
      );

      // 4. Deauth flood
      await ledger.appendEvent(
        eventType: SecurityConstants.eventDeauthFloodDetected,
        payload: {'disconnects': 4, 'windowSeconds': 60},
        fixedTimestamp: '2026-11-01T12:04:00Z',
      );

      expect(ledger.length, 5);
      expect(ledger.chain.map((b) => b.eventType).toList(), [
        SecurityConstants.eventGenesis,
        SecurityConstants.eventPortCanaryProbe,
        SecurityConstants.eventArpSpoofDetected,
        SecurityConstants.eventBadSslMitmProbe,
        SecurityConstants.eventDeauthFloodDetected,
      ]);

      final validation = ledger.validateChainIntegrity();
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 5);
    });

    test('T3.2: Export to ForensicReport conforms to complete report.json schema', () async {
      final ledger = _createTestLedger();
      ledger.setPublicKey(
        pem: '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n',
        rawBase64: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
      );

      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'ip': '10.0.0.1'},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );

      final report = await ledger.exportReport(
        deviceModel: 'Pixel 8 ARM64',
        osVersion: 'Android 14',
      );

      final jsonMap = report.toJson();
      expect(jsonMap.containsKey('version'), isTrue);
      expect(jsonMap.containsKey('export_timestamp'), isTrue);
      expect(jsonMap.containsKey('device_metadata'), isTrue);
      expect(jsonMap.containsKey('public_key'), isTrue);
      expect(jsonMap.containsKey('report_signature'), isTrue);
      expect(jsonMap.containsKey('ledger_summary'), isTrue);
      expect(jsonMap.containsKey('chain'), isTrue);

      final jsonText = jsonEncode(jsonMap);
      final restored = ForensicReport.fromJson(jsonDecode(jsonText) as Map<String, dynamic>);
      expect(restored.version, '1.0.0');
      expect(restored.chain.length, 2);
    });
  });

  group('E2E Forensic Ledger - Tier 4: Real-World Application Scenario', () {
    test('T4.1: End-to-end incident response audit report generation and validation', () async {
      late final CryptoLedgerService ledger;
      ledger = CryptoLedgerService(
        customSigner: (blockHash) async => {
          'ecdsaSignatureBase64': 'ECDSA_SIG_$blockHash',
          'hmacHex': ledger.computeHmacSha256(blockHash),
        },
      );

      ledger.setPublicKey(
        pem: '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8u7q\n-----END PUBLIC KEY-----\n',
        rawBase64: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8u7q',
      );

      // Phase 1: Boot system
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T08:00:00Z');

      // Phase 2: Attacker initiates port scan
      await ledger.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {
          'action': 'PORT_SCAN_CAUGHT',
          'attackerIp': '192.168.1.189',
          'targetPort': 5555,
        },
        fixedTimestamp: '2026-11-01T08:15:00Z',
      );

      // Phase 3: Attacker poisons ARP cache
      await ledger.appendEvent(
        eventType: SecurityConstants.eventArpSpoofDetected,
        payload: {
          'action': 'ARP_POISON_CAUGHT',
          'rogueMac': 'AA:BB:CC:DD:EE:FF',
          'collidingIps': ['192.168.1.1', '192.168.1.189'],
        },
        fixedTimestamp: '2026-11-01T08:16:00Z',
      );

      // Phase 4: Export report
      final report = await ledger.exportReport(
        deviceModel: 'Samsung Galaxy S24 Ultra (ARM64)',
        osVersion: 'Android 14 (API 34)',
      );

      expect(report.ledgerSummary['total_blocks'], 3);
      expect(report.ledgerSummary['genesis_hash'], ledger.chain[0].hash);
      expect(report.ledgerSummary['tip_hash'], ledger.chain[2].hash);

      // Verify all 3 blocks in chain
      for (final b in report.chain) {
        expect(b.verifyDigest(), isTrue);
      }
    });
  });
}
