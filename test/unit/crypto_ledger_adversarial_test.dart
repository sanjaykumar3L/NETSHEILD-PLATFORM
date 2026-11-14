import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/models/ledger_block.dart';
import 'package:capstone/models/forensic_report.dart';
import 'package:capstone/services/crypto_ledger_service.dart';

void main() {
  group('Adversarial & Stress Testing on Canonical Serialization', () {
    test('ADV-DART-01: Deeply nested recursive maps maintain exact key sorting and formatting', () {
      final deeplyNested = {
        'level1_z': {
          'level2_b': {'level3_y': 100, 'level3_a': 'deep'},
          'level2_a': [
            {'nested_in_list_z': 9, 'nested_in_list_a': 1},
            {'z': 2, 'a': 3}
          ]
        },
        'level1_a': 'shallow',
      };

      final canonical = LedgerBlock.canonicalJson(deeplyNested);
      expect(
        canonical,
        '{"level1_a":"shallow","level1_z":{"level2_a":[{"nested_in_list_a":1,"nested_in_list_z":9},{"a":3,"z":2}],"level2_b":{"level3_a":"deep","level3_y":100}}}',
      );
    });

    test('ADV-DART-02: Unicode, emojis, special characters, and escaped quotes serialize deterministically', () {
      final specialChars = {
        'emoji': '🛡️⚡🔒',
        'cjk': '网络安全',
        'cyrillic': 'Кибербезопасность',
        'quotes': 'He said, "Hello\\World!"',
        'newlines': 'Line1\nLine2\r\nLine3\tTab',
      };

      final canonical = LedgerBlock.canonicalJson(specialChars);
      expect(canonical, contains('"cjk":"网络安全"'));
      expect(canonical, contains('"emoji":"🛡️⚡🔒"'));
      expect(canonical, contains('"quotes":"He said, \\"Hello\\\\World!\\""'));

      // Parity check: identical map with different insertion order produces exact same canonical string
      final reordered = {
        'newlines': 'Line1\nLine2\r\nLine3\tTab',
        'quotes': 'He said, "Hello\\World!"',
        'cyrillic': 'Кибербезопасность',
        'cjk': '网络安全',
        'emoji': '🛡️⚡🔒',
      };
      expect(LedgerBlock.canonicalJson(reordered), equals(canonical));
    });

    test('ADV-DART-03: Empty structures (empty map, empty list, empty strings) serialize correctly', () {
      final emptyStructures = {
        'a_empty_map': <String, dynamic>{},
        'b_empty_list': <dynamic>[],
        'c_empty_string': '',
        'd_null_value': null,
        'e_bool_false': false,
        'f_bool_true': true,
      };

      final canonical = LedgerBlock.canonicalJson(emptyStructures);
      expect(
        canonical,
        '{"a_empty_map":{},"b_empty_list":[],"c_empty_string":"","d_null_value":null,"e_bool_false":false,"f_bool_true":true}',
      );
    });
  });

  group('Adversarial & Stress Testing on CryptoLedgerService Chain Integrity', () {
    late CryptoLedgerService service;

    setUp(() {
      service = CryptoLedgerService(
        customSigner: (blockHash) async {
          return {
            'ecdsaSignatureBase64': 'MOCK_ECDSA_SIG_FOR_$blockHash',
            'hmacHex': service.computeHmacSha256(blockHash),
          };
        },
      );
    });

    test('ADV-DART-04: Multiple calls to initializeGenesis are idempotent and return original Genesis', () async {
      final genesis1 = await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      final genesis2 = await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:10:00Z');

      expect(identical(genesis1, genesis2), isTrue);
      expect(service.length, 1);
      expect(service.validateChainIntegrity().isValid, isTrue);
    });

    test('ADV-DART-05: 50 successive chained blocks maintain unbroken cryptographic linkage', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      for (int i = 1; i <= 50; i++) {
        final block = await service.appendEvent(
          eventType: 'STRESS_EVENT_$i',
          payload: {'iteration': i, 'random_data': 'entropy_$i'},
          fixedTimestamp: '2026-11-01T12:${(i % 60).toString().padLeft(2, '0')}:00Z',
        );
        expect(block.index, i);
        expect(block.previousHash, service.chain[i - 1].hash);
        expect(block.verifyDigest(), isTrue);
      }

      expect(service.length, 51);
      final validation = service.validateChainIntegrity();
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 51);
    });

    test('ADV-DART-06: Altering Genesis previous_hash from 64 zeroes triggers validation failure', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await service.appendEvent(eventType: 'TEST_EVENT', payload: {'p': 1});

      final originalGenesis = service.chain[0];
      final tamperedGenesis = originalGenesis.copyWith(
        previousHash: '1' * 64, // Not 64 zeroes
      );
      service.replaceBlockForTesting(0, tamperedGenesis);

      final res = service.validateChainIntegrity(verifyHmac: false);
      expect(res.isValid, isFalse);
      expect(res.failedBlockIndex, 0);
      expect(res.failureReason, contains('Genesis previousHash is not 64 zeroes'));
    });

    test('ADV-DART-07: Altering Genesis index to non-zero triggers validation failure', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      final originalGenesis = service.chain[0];
      final tamperedGenesis = originalGenesis.copyWith(index: 42);
      service.replaceBlockForTesting(0, tamperedGenesis);

      final res = service.validateChainIntegrity(verifyHmac: false);
      expect(res.isValid, isFalse);
      expect(res.failedBlockIndex, 0);
      expect(res.failureReason, contains('Genesis block index is not 0'));
    });

    test('ADV-DART-08: Payload tampering in intermediate block triggers SHA-256 mismatch at exact index', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      for (int i = 1; i <= 5; i++) {
        await service.appendEvent(eventType: 'EVT_$i', payload: {'val': i});
      }

      // Tamper block 3 payload
      final original3 = service.chain[3];
      final tampered3 = original3.copyWith(payload: {'val': 999999});
      service.replaceBlockForTesting(3, tampered3);

      final res = service.validateChainIntegrity(verifyHmac: false);
      expect(res.isValid, isFalse);
      expect(res.failedBlockIndex, 3);
      expect(res.failureReason, contains('digest mismatch'));
    });

    test('ADV-DART-09: Sequence gap insertion (skip index 2) triggers sequence gap error', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await service.appendEvent(eventType: 'EVT_1', payload: {'val': 1});
      await service.appendEvent(eventType: 'EVT_2', payload: {'val': 2});

      // Change block 2 index to 5
      final original2 = service.chain[2];
      final tampered2 = original2.copyWith(index: 5);
      service.replaceBlockForTesting(2, tampered2);

      final res = service.validateChainIntegrity(verifyHmac: false);
      expect(res.isValid, isFalse);
      expect(res.failedBlockIndex, 2);
      expect(res.failureReason, contains('Block sequence gap: expected index 2, got 5'));
    });

    test('ADV-DART-10: Empty chain returns isValid false with explicit failure reason', () {
      service.clear();
      expect(service.length, 0);

      final res = service.validateChainIntegrity();
      expect(res.isValid, isFalse);
      expect(res.totalBlocksChecked, 0);
      expect(res.failureReason, contains('Chain is empty'));
    });

    test('ADV-DART-11: Empty hardware signature detects block as unverifiable / tampered', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await service.appendEvent(eventType: 'EVT_1', payload: {'key': 'val'});

      expect(service.validateChainIntegrity().isValid, isTrue);

      // Tamper signature to empty string
      final tampered0 = service.chain[0].copyWith(ecdsaSignature: '');
      service.replaceBlockForTesting(0, tampered0);

      final res = service.validateChainIntegrity();
      expect(res.isValid, isFalse);
      expect(res.failedBlockIndex, 0);
      expect(res.failureReason, contains('missing hardware ECDSA signature'));
    });
  });

  group('Adversarial & Stress Testing on Report Export Round-trip', () {
    test('ADV-DART-12: Complete 10-block report JSON export and import round-trip preserves all fields', () async {
      final service = CryptoLedgerService(
        customSigner: (hash) async => {
          'ecdsaSignatureBase64': 'SIG_$hash',
          'hmacHex': 'HMAC_$hash',
        },
      );
      service.setPublicKey(pem: 'PEM_DATA', rawBase64: 'B64_DATA');

      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      for (int i = 1; i <= 9; i++) {
        await service.appendEvent(eventType: 'EVENT_$i', payload: {'step': i});
      }

      final report = await service.exportReport();
      expect(report.chain.length, 10);
      expect(report.ledgerSummary['total_blocks'], 10);
      expect(report.ledgerSummary['tip_hash'], service.tip!.hash);

      final jsonStr = report.toFormattedJson();
      final decodedMap = json.decode(jsonStr) as Map<String, dynamic>;
      final restoredReport = ForensicReport.fromJson(decodedMap);

      expect(restoredReport.version, report.version);
      expect(restoredReport.chain.length, 10);
      for (int i = 0; i < 10; i++) {
        expect(restoredReport.chain[i].hash, service.chain[i].hash);
        expect(restoredReport.chain[i].previousHash, service.chain[i].previousHash);
        expect(restoredReport.chain[i].payload, equals(service.chain[i].payload));
      }
    });
  });
}
