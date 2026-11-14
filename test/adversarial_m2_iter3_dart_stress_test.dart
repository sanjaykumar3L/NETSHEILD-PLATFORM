import 'dart:convert';
import 'dart:math';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/models/ledger_block.dart';
import 'package:capstone/services/crypto_ledger_service.dart';

/// Adversarial & Empirical Stress Harness for Milestone M2 Iteration 3
/// Executed by teamwork_challenger_m2_iter3_2.
/// Evaluates:
/// - Group 1: Genesis Invariants & Header Tampering
/// - Group 2: Exhaustive Intermediate & Tip Block Tamper Detection
/// - Group 3: Splicing, Swapping, Deletion, and Gap Attacks
/// - Group 4: Canonical JSON Adversarial Inputs (Unicode, RTL, Emojis, Empty Structures)
/// - Group 5: High-Scale Stress (200 Sequential Blocks)
/// - Group 6: Headless Fallback & Default Constructor Robustness
/// - Group 7: Concurrency & Asynchronous Append Analysis

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  CryptoLedgerService createTestLedger([String sigPrefix = 'SIG_']) {
    late final CryptoLedgerService ledger;
    ledger = CryptoLedgerService(
      customSigner: (blockHash) async => {
        'ecdsaSignatureBase64': '$sigPrefix$blockHash',
        'hmacHex': ledger.computeHmacSha256(blockHash),
      },
    );
    return ledger;
  }

  group('Group 1: Genesis Invariants & Header Tampering', () {
    test('ADV-GEN-01: Non-zero index in Genesis block is rejected at block 0', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis();
      final badGenesis = ledger.chain[0].copyWith(index: 1);
      ledger.replaceBlockForTesting(0, badGenesis);

      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 0);
      expect(result.failureReason, contains('Genesis block index is not 0'));
    });

    test('ADV-GEN-02: Non-standard previousHash in Genesis (not 64 zeroes) is rejected at block 0', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis();
      final badGenesis = ledger.chain[0].copyWith(previousHash: '0' * 63 + '1');
      ledger.replaceBlockForTesting(0, badGenesis);

      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 0);
      expect(result.failureReason, contains('Genesis previousHash is not 64 zeroes'));
    });

    test('ADV-GEN-03: Altered timestamp in Genesis invalidates digest', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      final badGenesis = ledger.chain[0].copyWith(timestamp: '2026-11-01T12:00:01Z');
      ledger.replaceBlockForTesting(0, badGenesis);

      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 0);
      expect(result.failureReason, contains('mismatch'));
    });

    test('ADV-GEN-04: Altered eventType in Genesis invalidates digest', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis();
      final badGenesis = ledger.chain[0].copyWith(eventType: 'FORGED_GENESIS');
      ledger.replaceBlockForTesting(0, badGenesis);

      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 0);
      expect(result.failureReason, contains('mismatch'));
    });

    test('ADV-GEN-05: Missing ECDSA signature on Genesis is caught', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis();
      final badGenesis = ledger.chain[0].copyWith(ecdsaSignature: '');
      ledger.replaceBlockForTesting(0, badGenesis);

      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 0);
      expect(result.failureReason, contains('missing hardware ECDSA signature'));
    });
  });

  group('Group 2: Exhaustive Intermediate & Tip Block Tamper Detection', () {
    late CryptoLedgerService ledger;

    setUp(() async {
      ledger = createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      for (int i = 1; i <= 5; i++) {
        await ledger.appendEvent(
          eventType: 'SECURITY_EVENT_$i',
          payload: {'step': i, 'threat': 'CANARY_PROBE', 'counter': i * 10},
          fixedTimestamp: '2026-11-01T12:0$i:00Z',
        );
      }
    });

    for (final targetIndex in [1, 3, 5]) {
      test('ADV-TMP-$targetIndex-A: Payload modification at block $targetIndex flags failure at exactly block $targetIndex', () {
        final orig = ledger.chain[targetIndex];
        final modifiedPayload = Map<String, dynamic>.from(orig.payload);
        modifiedPayload['counter'] = 999999;
        final tampered = orig.copyWith(payload: modifiedPayload);
        ledger.replaceBlockForTesting(targetIndex, tampered);

        final result = ledger.validateChainIntegrity(verifyHmac: false);
        expect(result.isValid, isFalse);
        expect(result.failedBlockIndex, targetIndex);
        expect(result.failureReason, contains('digest mismatch'));
      });

      test('ADV-TMP-$targetIndex-B: Timestamp modification at block $targetIndex flags failure at exactly block $targetIndex', () {
        final orig = ledger.chain[targetIndex];
        final tampered = orig.copyWith(timestamp: '2026-11-01T23:59:59Z');
        ledger.replaceBlockForTesting(targetIndex, tampered);

        final result = ledger.validateChainIntegrity(verifyHmac: false);
        expect(result.isValid, isFalse);
        expect(result.failedBlockIndex, targetIndex);
        expect(result.failureReason, contains('digest mismatch'));
      });

      test('ADV-TMP-$targetIndex-C: Missing ECDSA signature at block $targetIndex flags failure at exactly block $targetIndex', () {
        final orig = ledger.chain[targetIndex];
        final tampered = orig.copyWith(ecdsaSignature: '');
        ledger.replaceBlockForTesting(targetIndex, tampered);

        final result = ledger.validateChainIntegrity(verifyHmac: false);
        expect(result.isValid, isFalse);
        expect(result.failedBlockIndex, targetIndex);
        expect(result.failureReason, contains('missing hardware ECDSA signature'));
      });
    }

    test('ADV-TMP-CHAIN: Recomputing hash of intermediate block without re-chaining breaks previousHash of next block', () {
      final orig2 = ledger.chain[2];
      final modifiedPayload = {'step': 2, 'threat': 'CANARY_PROBE', 'counter': 9999};
      final newHash = LedgerBlock.calculateHash(
        index: 2,
        previousHash: orig2.previousHash,
        timestamp: orig2.timestamp,
        eventType: orig2.eventType,
        payload: modifiedPayload,
      );
      final forgedBlock2 = orig2.copyWith(
        payload: modifiedPayload,
        hash: newHash,
      );
      ledger.replaceBlockForTesting(2, forgedBlock2);

      // Block 2's own digest is valid, but Block 3's previousHash still points to old hash!
      final result = ledger.validateChainIntegrity(verifyHmac: true);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 3);
      expect(result.failureReason, contains('Hash chain linkage broken at block 3'));
    });
  });

  group('Group 3: Splicing, Swapping, Deletion, and Gap Attacks', () {
    test('ADV-SPLICE-01: Deleting intermediate block triggers sequence gap detection', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis();
      for (int i = 1; i <= 4; i++) {
        await ledger.appendEvent(eventType: 'EVT_$i', payload: {'i': i});
      }

      // Chain has blocks [0, 1, 2, 3, 4].
      // Simulate deleting block 2: shift blocks [3, 4] into positions [2, 3]
      ledger.replaceBlockForTesting(2, ledger.chain[3]);
      ledger.replaceBlockForTesting(3, ledger.chain[4]);
      // ledger.chain[2] now has index 3
      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 2);
      expect(result.failureReason, contains('Block sequence gap: expected index 2, got 3'));
    });

    test('ADV-SPLICE-02: Swapping adjacent blocks triggers sequence gap detection', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis();
      await ledger.appendEvent(eventType: 'EVT_1', payload: {'i': 1});
      await ledger.appendEvent(eventType: 'EVT_2', payload: {'i': 2});

      // Swap blocks 1 and 2
      final b1 = ledger.chain[1];
      final b2 = ledger.chain[2];
      ledger.replaceBlockForTesting(1, b2);
      ledger.replaceBlockForTesting(2, b1);

      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 1);
      expect(result.failureReason, contains('Block sequence gap'));
    });

    test('ADV-SPLICE-03: Empty chain validation returns explicit empty failure', () {
      final ledger = createTestLedger();
      ledger.clear();
      final result = ledger.validateChainIntegrity();
      expect(result.isValid, isFalse);
      expect(result.totalBlocksChecked, 0);
      expect(result.failureReason, contains('Chain is empty'));
    });
  });

  group('Group 4: Canonical JSON Adversarial Inputs', () {
    test('ADV-JSON-01: Zero-width spaces, RTL overrides, and null characters serialize safely', () {
      final adversarialPayload = {
        'zw_space': 'before\u200Bafter',
        'rtl_override': '\u202Ereversed_text\u202C',
        'null_char': 'data\u0000in_middle',
        'crlf_injection': 'header\r\nX-Injected: true\r\n\r\nbody',
      };

      final serialized = LedgerBlock.canonicalJson(adversarialPayload);
      expect(serialized, contains('before\u200Bafter'));
      expect(serialized, contains('\u202Ereversed_text\u202C'));
      expect(serialized, contains('\\u0000'));
      expect(serialized, contains('\\r\\n'));

      // Check roundtrip JSON decoding
      final decoded = json.decode(serialized) as Map<String, dynamic>;
      expect(decoded['zw_space'], 'before\u200Bafter');
      expect(decoded['null_char'], 'data\u0000in_middle');
    });

    test('ADV-JSON-02: Complex emojis with ZWJ and skin-tone modifiers preserve bit-for-bit digest', () {
      final emojiPayload = {
        'family': '👨‍👩‍👧‍👦',
        'hand_tone': '👋🏾',
        'flags': '🇺🇳🏳️‍🌈',
      };

      final hash1 = LedgerBlock.calculateHash(
        index: 1,
        previousHash: '0' * 64,
        timestamp: '2026-11-01T12:00:00Z',
        eventType: 'EMOJI_TEST',
        payload: emojiPayload,
      );

      // Re-evaluating with reordered keys must produce identical hash
      final reorderedPayload = {
        'flags': '🇺🇳🏳️‍🌈',
        'family': '👨‍👩‍👧‍👦',
        'hand_tone': '👋🏾',
      };
      final hash2 = LedgerBlock.calculateHash(
        index: 1,
        previousHash: '0' * 64,
        timestamp: '2026-11-01T12:00:00Z',
        eventType: 'EMOJI_TEST',
        payload: reorderedPayload,
      );

      expect(hash1, equals(hash2));
    });

    test('ADV-JSON-03: 50 randomly ordered keys produce perfectly invariant canonical string', () {
      final rand = Random(42);
      final entries = List.generate(50, (i) => MapEntry('key_${rand.nextInt(1000000)}', i));
      final mapA = Map.fromEntries(entries);
      final shuffledEntries = List<MapEntry<String, int>>.from(entries)..shuffle(Random(99));
      final mapB = Map.fromEntries(shuffledEntries);

      final canonA = LedgerBlock.canonicalJson(mapA);
      final canonB = LedgerBlock.canonicalJson(mapB);

      expect(canonA, equals(canonB));
    });
  });

  group('Group 5: High-Scale Stress Testing (200 Sequential Blocks)', () {
    test('ADV-SCALE-01: 200 sequential blocks chained rapidly maintain 100% integrity', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T00:00:00Z');

      final stopwatch = Stopwatch()..start();
      for (int i = 1; i <= 200; i++) {
        await ledger.appendEvent(
          eventType: 'HIGH_VOLUME_ALERT',
          payload: {'seq': i, 'entropy': 'random_payload_${i * 17}'},
          fixedTimestamp: '2026-11-01T00:${(i ~/ 60).toString().padLeft(2, '0')}:${(i % 60).toString().padLeft(2, '0')}Z',
        );
      }
      stopwatch.stop();

      expect(ledger.length, 201);
      final valWatch = Stopwatch()..start();
      final result = ledger.validateChainIntegrity(verifyHmac: true);
      valWatch.stop();

      expect(result.isValid, isTrue);
      expect(result.totalBlocksChecked, 201);
      // High volume validation should complete well within 500ms
      expect(valWatch.elapsedMilliseconds, lessThan(500));
    });
  });

  group('Group 6: Headless Fallback & Default Constructor Robustness', () {
    test('ADV-FALLBACK-01: Default constructor without customSigner throws and does not append unsigned blocks', () async {
      final ledger = CryptoLedgerService();
      // Per C2: On signing failure (missing platform channel), initializeGenesis must fail closed
      expect(
        () => ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z'),
        throwsA(anything),
      );
      expect(ledger.length, 0);
    });

    test('ADV-FALLBACK-02: syncPublicKeyFromNative catches exceptions without unhandled crash', () async {
      final ledger = CryptoLedgerService();
      // Should not throw any exception even without platform mock
      await expectLater(ledger.syncPublicKeyFromNative(), completes);
    });
  });

  group('Group 7: Concurrency & Async Append Analysis', () {
    test('ADV-CONC-01: Serialized async append produces 100% valid continuous chain', () async {
      final ledger = createTestLedger();
      await ledger.initializeGenesis();

      // Sequential async appends
      for (int i = 1; i <= 10; i++) {
        await ledger.appendEvent(
          eventType: 'SERIAL_EVENT_$i',
          payload: {'i': i},
        );
      }

      final validation = ledger.validateChainIntegrity(verifyHmac: true);
      expect(validation.isValid, isTrue);
      expect(ledger.length, 11);
    });

    test('ADV-CONC-02: Concurrent unawaited appendEvent calls demonstrate race condition vulnerability', () async {
      // Create ledger with an async signer that introduces a small async tick (microtask delay)
      late final CryptoLedgerService ledger;
      ledger = CryptoLedgerService(
        customSigner: (blockHash) async {
          await Future.delayed(const Duration(milliseconds: 5));
          return {
            'ecdsaSignatureBase64': 'SIG_$blockHash',
            'hmacHex': ledger.computeHmacSha256(blockHash),
          };
        },
      );
      await ledger.initializeGenesis();

      // Launch 5 concurrent appends simultaneously without awaiting between them
      await Future.wait([
        ledger.appendEvent(eventType: 'CONC_1', payload: {'c': 1}),
        ledger.appendEvent(eventType: 'CONC_2', payload: {'c': 2}),
        ledger.appendEvent(eventType: 'CONC_3', payload: {'c': 3}),
        ledger.appendEvent(eventType: 'CONC_4', payload: {'c': 4}),
        ledger.appendEvent(eventType: 'CONC_5', payload: {'c': 5}),
      ]);

      // Because appendEvent is async and not guarded by an async mutex/lock,
      // all 5 coroutines read newIndex = 1 and previousHash = genesis.hash before any append completes!
      // This causes duplicate indices (index 1) and broken hash linkages.
      final validation = ledger.validateChainIntegrity(verifyHmac: false);
      expect(validation.isValid, isFalse,
          reason: 'Concurrent un-synchronized appends cause race condition on newIndex and previousHash');
      expect(validation.failedBlockIndex, 2);
    });
  });
}

