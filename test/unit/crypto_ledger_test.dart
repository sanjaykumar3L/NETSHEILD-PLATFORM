import 'package:flutter_test/flutter_test.dart';
import 'package:flutter/services.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/ledger_block.dart';
import 'package:capstone/models/forensic_report.dart';
import 'package:capstone/services/crypto_ledger_service.dart';

void main() {
  group('LedgerBlock Model & Canonical Serialization Tests', () {
    test('canonicalJson sorts keys alphabetically and removes whitespace', () {
      final input = {
        'z': 100,
        'b': 'test',
        'a': {'nested_z': 9, 'nested_a': 1},
        'm': [3, 1, 2],
      };

      final canonical = LedgerBlock.canonicalJson(input);
      expect(
        canonical,
        '{"a":{"nested_a":1,"nested_z":9},"b":"test","m":[3,1,2],"z":100}',
      );
    });

    test('toCanonicalString formats block header and payload deterministically', () {
      const block = LedgerBlock(
        index: 1,
        timestamp: '2026-11-01T14:00:00Z',
        previousHash: '0000000000000000000000000000000000000000000000000000000000000000',
        eventType: 'PORT_CANARY_PROBE',
        payload: {'ip': '192.168.1.100', 'port': 5555},
        hash: 'dummy_hash',
        ecdsaSignature: 'sig',
      );

      final canonicalStr = block.toCanonicalString();
      expect(
        canonicalStr,
        '1|0000000000000000000000000000000000000000000000000000000000000000|2026-11-01T14:00:00Z|PORT_CANARY_PROBE|{"ip":"192.168.1.100","port":5555}',
      );
    });

    test('calculateHash produces identical SHA-256 for identical content', () {
      final hash1 = LedgerBlock.calculateHash(
        index: 0,
        previousHash: SecurityConstants.genesisPreviousHash,
        timestamp: '2026-11-01T12:00:00Z',
        eventType: SecurityConstants.eventGenesis,
        payload: {'version': '2.0.0', 'app': 'NetShield'},
      );

      final hash2 = LedgerBlock.calculateHash(
        index: 0,
        previousHash: SecurityConstants.genesisPreviousHash,
        timestamp: '2026-11-01T12:00:00Z',
        eventType: SecurityConstants.eventGenesis,
        payload: {'app': 'NetShield', 'version': '2.0.0'}, // Reordered keys
      );

      expect(hash1, equals(hash2));
      expect(hash1.length, 64);
    });

    test('LedgerBlock toJson and fromJson preserve all fields', () {
      const original = LedgerBlock(
        index: 2,
        timestamp: '2026-11-01T14:15:00Z',
        previousHash: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        eventType: 'ARP_SPOOF_DETECTED',
        payload: {'spoofed_mac': '00:11:22:33:44:55', 'ip_count': 2},
        hash: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
        ecdsaSignature: 'MEQCID12345',
      );

      final jsonMap = original.toJson();
      final restored = LedgerBlock.fromJson(jsonMap);

      expect(restored.index, original.index);
      expect(restored.timestamp, original.timestamp);
      expect(restored.previousHash, original.previousHash);
      expect(restored.eventType, original.eventType);
      expect(restored.payload, equals(original.payload));
      expect(restored.hash, original.hash);
      expect(restored.ecdsaSignature, original.ecdsaSignature);
    });

    test('LedgerBlock.fromJson parses epoch millis int timestamp to ISO 8601 string (M8)', () {
      final jsonMap = {
        'index': 3,
        'timestamp': 1735819200000,
        'previous_hash': 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        'event_type': 'ARP_SPOOF_ALERT',
        'payload': {'spoofed_mac': '00:11:22:33:44:55'},
        'hash': '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
        'ecdsa_signature': 'MEQCID12345',
      };

      final block = LedgerBlock.fromJson(jsonMap);
      expect(block.timestamp, '2025-01-02T12:00:00.000Z');
      expect(DateTime.parse(block.timestamp).millisecondsSinceEpoch, 1735819200000);
    });

    test('LedgerBlock.fromJson parses epoch millis num timestamp to ISO 8601 string (M8)', () {
      final jsonMap = {
        'index': 3,
        'timestamp': 1735819200000.0,
        'previous_hash': 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        'event_type': 'PORT_CANARY_PROBE',
        'payload': {'attackerIp': '192.168.1.50'},
        'hash': '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
        'ecdsa_signature': 'MEQCID12345',
      };

      final block = LedgerBlock.fromJson(jsonMap);
      expect(block.timestamp, '2025-01-02T12:00:00.000Z');
      expect(DateTime.parse(block.timestamp).millisecondsSinceEpoch, 1735819200000);
    });
  });

  group('CryptoLedgerService Chain Construction & Validation Tests', () {
    late CryptoLedgerService service;

    setUp(() {
      service = CryptoLedgerService(
        customSigner: (blockHash) async {
          return {
            'ecdsaSignatureBase64': 'TEST_MOCK_ECDSA_SIG_BASE64',
            'hmacHex': service.computeHmacSha256(blockHash),
          };
        },
      );
    });

    test('initializeGenesis creates valid Block 0 with 64 zeroes previous_hash', () async {
      final genesis = await service.initializeGenesis(
        fixedTimestamp: '2026-11-01T12:00:00Z',
      );

      expect(genesis.index, 0);
      expect(genesis.previousHash, SecurityConstants.genesisPreviousHash);
      expect(genesis.eventType, SecurityConstants.eventGenesis);
      expect(genesis.hash.length, 64);
      expect(genesis.verifyDigest(), isTrue);
      expect(service.length, 1);
      expect(service.tip, genesis);

      final validation = service.validateChainIntegrity();
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 1);
    });

    test('appendEvent creates continuous hash-chained blocks', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      final block1 = await service.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {
          'attacker_ip': '192.168.1.55',
          'port': 5555,
          'action': 'CLOSED',
        },
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );

      expect(block1.index, 1);
      expect(block1.previousHash, service.chain[0].hash);
      expect(block1.verifyDigest(), isTrue);

      final block2 = await service.appendEvent(
        eventType: SecurityConstants.eventArpSpoofDetected,
        payload: {
          'mac': 'AA:BB:CC:DD:EE:FF',
          'ips': ['192.168.1.1', '192.168.1.101'],
        },
        fixedTimestamp: '2026-11-01T12:02:00Z',
      );

      expect(block2.index, 2);
      expect(block2.previousHash, block1.hash);
      expect(block2.verifyDigest(), isTrue);

      expect(service.length, 3);
      final validation = service.validateChainIntegrity();
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, 3);
    });

    test('tampering payload in block 1 breaks chain validation (digest mismatch)', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await service.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'attacker_ip': '192.168.1.55'},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );
      await service.appendEvent(
        eventType: SecurityConstants.eventBadSslMitmProbe,
        payload: {'status': 'PASS'},
        fixedTimestamp: '2026-11-01T12:02:00Z',
      );

      // Verify chain is originally valid
      expect(service.validateChainIntegrity().isValid, isTrue);

      // Adversarially tamper with block 1 payload without updating hash
      final originalBlock1 = service.chain[1];
      final tamperedBlock1 = originalBlock1.copyWith(
        payload: {'attacker_ip': '10.0.0.99'}, // Tampered!
      );
      service.replaceBlockForTesting(1, tamperedBlock1);

      final validation = service.validateChainIntegrity();
      expect(validation.isValid, isFalse);
      expect(validation.failedBlockIndex, 1);
      expect(validation.failureReason, contains('SHA-256 digest mismatch'));
    });

    test('tampering previous_hash breaks hash chain linkage', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await service.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'probe': 1},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );
      await service.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'probe': 2},
        fixedTimestamp: '2026-11-01T12:02:00Z',
      );

      // Corrupt block 2 previousHash
      final originalBlock2 = service.chain[2];
      final tamperedBlock2 = originalBlock2.copyWith(
        previousHash: '1111111111111111111111111111111111111111111111111111111111111111',
      );
      service.replaceBlockForTesting(2, tamperedBlock2);

      final validation = service.validateChainIntegrity(verifyHmac: false);
      expect(validation.isValid, isFalse);
      expect(validation.failedBlockIndex, 2);
      expect(validation.failureReason, contains('Hash chain linkage broken'));
    });

    test('tampering HMAC signature triggers HMAC verification failure', () async {
      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await service.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'ip': '1.2.3.4'},
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );

      final originalBlock1 = service.chain[1];
      final tamperedBlock1 = originalBlock1.copyWith(
        ecdsaSignature: '',
      );
      service.replaceBlockForTesting(1, tamperedBlock1);

      final validation = service.validateChainIntegrity();
      expect(validation.isValid, isFalse);
      expect(validation.failedBlockIndex, 1);
      expect(validation.failureReason, contains('missing hardware ECDSA signature'));
    });
  });

  group('ForensicReport Export & Deserialization Tests', () {
    test('exportReport generates valid report matching R4 schema', () async {
      late CryptoLedgerService service;
      service = CryptoLedgerService(
        customSigner: (blockHash) async {
          return {
            'ecdsaSignatureBase64': 'MOCK_ECDSA_BASE64',
          };
        },
      );

      service.setPublicKey(
        pem: '-----BEGIN PUBLIC KEY-----\nMOCKPEM\n-----END PUBLIC KEY-----\n',
        rawBase64: 'MOCKPEM',
      );

      await service.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      await service.appendEvent(
        eventType: SecurityConstants.eventPortCanaryProbe,
        payload: {'attacker_ip': '172.16.0.4', 'port': 8080},
        fixedTimestamp: '2026-11-01T12:05:00Z',
      );

      final report = await service.exportReport(
        deviceModel: 'Pixel 8 Pro (ARM64)',
        osVersion: 'Android 14 (API 34)',
      );

      expect(report.version, '1.0.0');
      expect(report.deviceMetadata['device_model'], 'Pixel 8 Pro (ARM64)');
      expect(report.publicKey['pem'], contains('BEGIN PUBLIC KEY'));
      expect(report.ledgerSummary['total_blocks'], 2);
      expect(report.ledgerSummary['genesis_hash'], service.chain[0].hash);
      expect(report.ledgerSummary['tip_hash'], service.chain[1].hash);
      expect(report.chain.length, 2);

      // JSON Round-trip
      final jsonMap = report.toJson();
      final roundTrip = ForensicReport.fromJson(jsonMap);
      expect(roundTrip.version, report.version);
      expect(roundTrip.chain.length, 2);
      expect(roundTrip.chain[1].hash, service.chain[1].hash);

      final formattedJson = report.toFormattedJson();
      expect(formattedJson, contains('"version": "1.0.0"'));
    });

    test('C2 Verification: mock signing failure throws and block is not appended', () async {
      final ledger = CryptoLedgerService(
        customSigner: (hash) async => throw PlatformException(
          code: 'KEYSTORE_UNAVAILABLE',
          message: 'AndroidKeyStore signing failure',
        ),
      );

      expect(
        () => ledger.initializeGenesis(),
        throwsA(isA<PlatformException>()),
      );
      expect(ledger.length, 0);
      expect(ledger.chain, isEmpty);
    });

    test('H4 Verification: duplicate event append is deduplicated against tip', () async {
      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {'ecdsaSignatureBase64': 'MOCK_SIG_$hash'},
      );
      await ledger.initializeGenesis();
      expect(ledger.length, 1);

      await ledger.appendEvent(
        eventType: 'PORT_CANARY_PROBE',
        payload: {'port': 5555, 'ip': '192.168.1.50'},
      );
      expect(ledger.length, 2);

      // Append identical event
      await ledger.appendEvent(
        eventType: 'PORT_CANARY_PROBE',
        payload: {'port': 5555, 'ip': '192.168.1.50'},
      );
      // Length must still be 2, not 3
      expect(ledger.length, 2);
    });
  });
}
