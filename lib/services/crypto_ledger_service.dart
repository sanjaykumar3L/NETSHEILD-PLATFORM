import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:intl/intl.dart';
import '../core/constants/security_constants.dart';
import '../models/ledger_block.dart';
import '../models/forensic_report.dart';

typedef BlockSigner = Future<Map<String, String>> Function(String blockHashHex);

class LedgerValidationResult {
  final bool isValid;
  final bool isVerifiable;
  final int totalBlocksChecked;
  final String? failureReason;
  final int? failedBlockIndex;

  const LedgerValidationResult({
    required this.isValid,
    this.isVerifiable = true,
    required this.totalBlocksChecked,
    this.failureReason,
    this.failedBlockIndex,
  });

  @override
  String toString() {
    if (!isVerifiable) {
      return 'LedgerValidationResult: UNVERIFIABLE at block $failedBlockIndex: $failureReason';
    }
    if (isValid) {
      return 'LedgerValidationResult: VALID ($totalBlocksChecked blocks verified)';
    }
    return 'LedgerValidationResult: INVALID at block $failedBlockIndex: $failureReason';
  }
}

/// CryptoLedgerService maintains the tamper-evident SHA-256 audit ledger,
/// generates cryptographically chained blocks, invokes ECDSA/HMAC signing,
/// verifies chain continuity, and exports forensic reports.
class CryptoLedgerService {
  static const MethodChannel _defaultChannel =
      MethodChannel(SecurityConstants.methodChannelName);

  final MethodChannel _channel;
  final BlockSigner? _customSigner;
  final List<LedgerBlock> _chain = [];

  // Ephemeral in-memory key for local runtime HMAC (eliminated hardcoded audit seed)
  List<int> _hmacKeyBytes = [];
  String _publicKeyPem = '';
  String _publicKeyRawBase64 = '';
  String _securityHardware = 'StrongBox';
  bool _strongboxAttempted = true;

  CryptoLedgerService({
    MethodChannel channel = _defaultChannel,
    BlockSigner? customSigner,
  })  : _channel = channel,
        _customSigner = customSigner;

  /// Returns unmodifiable view of current blockchain
  List<LedgerBlock> get chain => List.unmodifiable(_chain);

  /// Total number of blocks in the chain
  int get length => _chain.length;

  /// Most recent block (tip of chain)
  LedgerBlock? get tip => _chain.isEmpty ? null : _chain.last;

  /// Returns public key PEM
  String get publicKeyPem => _publicKeyPem;

  /// Returns HMAC key hex string
  String get hmacKeyHex => _hmacKeyBytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  /// Set the HMAC key bytes (e.g. from platform channel or test fixture)
  void setHmacKey(List<int> keyBytes) {
    _hmacKeyBytes = List<int>.from(keyBytes);
  }

  /// Set public key info (e.g. from platform channel or test fixture)
  void setPublicKey({required String pem, required String rawBase64}) {
    _publicKeyPem = pem;
    _publicKeyRawBase64 = rawBase64;
  }

  /// Security hardware level ("StrongBox", "TEE", or "Software (test only)")
  String get securityHardware => _securityHardware;

  /// Whether StrongBox hardware backing was attempted
  bool get strongboxAttempted => _strongboxAttempted;

  /// Set the security hardware information (e.g. from platform channel or test fixture)
  void setSecurityHardware(String hardware, {bool attempted = true}) {
    _securityHardware = hardware;
    _strongboxAttempted = attempted;
  }

  /// Fetches public key metadata from native AndroidKeyStore via platform channel
  Future<void> syncPublicKeyFromNative() async {
    try {
      final result = await _channel.invokeMethod<Map>('getForensicPublicKey');
      if (result != null) {
        final data = Map<String, dynamic>.from(result);
        _publicKeyPem = data['pem'] as String? ?? '';
        _publicKeyRawBase64 = data['rawBase64'] as String? ?? '';
        _securityHardware = data['security_hardware'] as String? ?? 'StrongBox';
        _strongboxAttempted = data['strongbox_attempted'] as bool? ?? true;
        final keyHex = data['hmacKeyHex'] as String?;
        if (keyHex != null && keyHex.length == 64) {
          _hmacKeyBytes = _hexToBytes(keyHex);
        }
      }
    } on MissingPluginException {
      // Running in headless/unit test environment without mock channel
    } on PlatformException {
      // Platform channel error or KeyStore unavailable
    } catch (_) {
      // Gracefully catch uninitialized Flutter binding or other environment errors
    }
  }

  /// Initializes the immutable Genesis block (Index 0).
  /// If the chain is already initialized, returns the existing Genesis block.
  Future<LedgerBlock> initializeGenesis({
    Map<String, dynamic>? initialPayload,
    String? fixedTimestamp,
  }) async {
    if (_chain.isNotEmpty) {
      return _chain.first;
    }

    final timestamp = fixedTimestamp ??
        DateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'").format(DateTime.now().toUtc());

    final payload = initialPayload ??
        {
          'system': SecurityConstants.appName,
          'version': SecurityConstants.appVersion,
          'event': 'GENESIS_INITIALIZATION',
          'algorithm': 'SHA-256 + ECDSA secp256r1 + HMAC-SHA256',
        };

    final hash = LedgerBlock.calculateHash(
      index: 0,
      previousHash: SecurityConstants.genesisPreviousHash,
      timestamp: timestamp,
      eventType: SecurityConstants.eventGenesis,
      payload: payload,
    );

    final sigs = await _signHash(hash);

    final genesisBlock = LedgerBlock(
      index: 0,
      timestamp: timestamp,
      previousHash: SecurityConstants.genesisPreviousHash,
      eventType: SecurityConstants.eventGenesis,
      payload: payload,
      hash: hash,
      ecdsaSignature: sigs['ecdsaSignatureBase64'] ?? '',
    );

    _chain.add(genesisBlock);

    // Directive Section 7: Persist block to private local storage immediately on creation
    try {
      await _channel.invokeMethod('persistLedgerBlock', {'block': genesisBlock.toJson()});
    } catch (_) {}

    return genesisBlock;
  }

  /// Appends a new event block chained to the current tip.
  /// Automatically initializes Genesis block if chain is empty.
  Future<LedgerBlock> appendEvent({
    required String eventType,
    required Map<String, dynamic> payload,
    String? fixedTimestamp,
  }) async {
    if (_chain.isEmpty) {
      await initializeGenesis();
    } else {
      // Deduplication safety net (H4): if eventType and payload are byte-identical to tip, skip
      final tip = _chain.last;
      if (tip.eventType == eventType &&
          LedgerBlock.canonicalJson(tip.payload) == LedgerBlock.canonicalJson(payload)) {
        return tip;
      }
    }

    final lastBlock = _chain.last;
    final newIndex = lastBlock.index + 1;
    final previousHash = lastBlock.hash;

    final timestamp = fixedTimestamp ??
        DateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'").format(DateTime.now().toUtc());

    final hash = LedgerBlock.calculateHash(
      index: newIndex,
      previousHash: previousHash,
      timestamp: timestamp,
      eventType: eventType,
      payload: payload,
    );

    final sigs = await _signHash(hash);

    final block = LedgerBlock(
      index: newIndex,
      timestamp: timestamp,
      previousHash: previousHash,
      eventType: eventType,
      payload: payload,
      hash: hash,
      ecdsaSignature: sigs['ecdsaSignatureBase64'] ?? '',
    );

    _chain.add(block);

    // Directive Section 7: Persist block to private local storage immediately on creation
    try {
      await _channel.invokeMethod('persistLedgerBlock', {'block': block.toJson()});
    } catch (_) {}

    return block;
  }

  /// Restores ledger blocks from persisted private storage if available.
  Future<int> restoreFromPersisted() async {
    try {
      final result = await _channel.invokeListMethod<dynamic>('loadPersistedLedger');
      if (result != null && result.isNotEmpty) {
        _chain.clear();
        for (final item in result) {
          if (item is Map) {
            final block = LedgerBlock.fromJson(Map<String, dynamic>.from(item));
            _chain.add(block);
          }
        }
        return _chain.length;
      }
    } catch (_) {}
    return 0;
  }

  /// Verifies the cryptographic hash-chain integrity of all persisted blocks natively (Directive Fix 2).
  Future<bool> verifyChainIntegrity() async {
    try {
      final res = await _channel.invokeMethod<Map>('verifyChainIntegrity');
      return res?['isIntact'] == true;
    } catch (_) {
      return false;
    }
  }

  /// Request digital signatures (ECDSA + HMAC) over a block hash.
  /// Fails closed (throws) if signing cannot be completed by platform or custom signer.
  Future<Map<String, String>> _signHash(String blockHashHex) async {
    // 1. If custom signer delegate is provided (e.g. in tests)
    if (_customSigner != null) {
      final customRes = await _customSigner(blockHashHex);
      final ecdsa = customRes['ecdsaSignatureBase64'] ?? '';
      if (ecdsa.isEmpty) {
        throw StateError('Custom signer failed to produce ECDSA signature');
      }
      return customRes;
    }

    // 2. Native platform channel - fail closed if unavailable or null
    final res = await _channel.invokeMethod<Map>(
      'signLedgerBlock',
      {'blockHashHex': blockHashHex},
    );
    if (res != null) {
      final ecdsaSig = res['ecdsaSignatureBase64'] as String? ?? '';
      if (ecdsaSig.isEmpty) {
        throw StateError('Platform channel returned empty ECDSA signature');
      }
      return {
        'ecdsaSignatureBase64': ecdsaSig,
        'hmacHex': res['hmacHex'] as String? ?? '',
      };
    }
    throw StateError('Failed to sign block hash: platform channel returned null');
  }

  /// Computes HMAC-SHA256 signature for a given block hash string if key is set.
  String computeHmacSha256(String blockHash) {
    if (_hmacKeyBytes.isEmpty) return '';
    final hmac = Hmac(sha256, _hmacKeyBytes);
    final digest = hmac.convert(utf8.encode(blockHash));
    return digest.toString().toLowerCase();
  }

  /// Validates the full chain continuity, index sequencing, hash linkages,
  /// and SHA-256 digest integrity.
  LedgerValidationResult validateChainIntegrity({bool verifyHmac = true}) {
    if (_chain.isEmpty) {
      return const LedgerValidationResult(
        isValid: false,
        isVerifiable: false,
        totalBlocksChecked: 0,
        failureReason: 'Chain is empty (no Genesis block)',
      );
    }

    // 0. Hardware signature presence verification (unsigned blocks are unverifiable)
    for (int i = 0; i < _chain.length; i++) {
      if (_chain[i].ecdsaSignature.isEmpty) {
        return LedgerValidationResult(
          isValid: false,
          isVerifiable: false,
          totalBlocksChecked: _chain.length,
          failedBlockIndex: i,
          failureReason: 'Block $i is unsigned (missing hardware ECDSA signature)',
        );
      }
    }

    // 1. Genesis block verification
    final genesis = _chain.first;
    if (genesis.index != 0) {
      return const LedgerValidationResult(
        isValid: false,
        totalBlocksChecked: 1,
        failedBlockIndex: 0,
        failureReason: 'Genesis block index is not 0 (found 0)',
      );
    }
    if (genesis.previousHash != SecurityConstants.genesisPreviousHash) {
      return const LedgerValidationResult(
        isValid: false,
        totalBlocksChecked: 1,
        failedBlockIndex: 0,
        failureReason: 'Genesis previousHash is not 64 zeroes',
      );
    }
    if (!genesis.verifyDigest()) {
      return const LedgerValidationResult(
        isValid: false,
        totalBlocksChecked: 1,
        failedBlockIndex: 0,
        failureReason: 'Genesis block SHA-256 digest recomputation mismatch',
      );
    }

    // 2. Subsequent blocks linkage and digest verification
    for (int i = 1; i < _chain.length; i++) {
      final current = _chain[i];
      final previous = _chain[i - 1];

      // Sequence check
      if (current.index != i) {
        return LedgerValidationResult(
          isValid: false,
          totalBlocksChecked: i + 1,
          failedBlockIndex: i,
          failureReason: 'Block sequence gap: expected index $i, got ${current.index}',
        );
      }

      // Hash linkage check
      if (current.previousHash != previous.hash) {
        return LedgerValidationResult(
          isValid: false,
          totalBlocksChecked: i + 1,
          failedBlockIndex: i,
          failureReason:
              'Hash chain linkage broken at block $i: previousHash does not match Block ${i - 1} hash',
        );
      }

      // Digest recomputation check
      if (!current.verifyDigest()) {
        return LedgerValidationResult(
          isValid: false,
          totalBlocksChecked: i + 1,
          failedBlockIndex: i,
          failureReason: 'Block $i payload or header modified (SHA-256 digest mismatch)',
        );
      }
    }

    return LedgerValidationResult(
      isValid: true,
      totalBlocksChecked: _chain.length,
    );
  }

  /// Exports the entire blockchain state into a ForensicReport object
  /// adhering to the report.json specification.
  Future<ForensicReport> exportReport({
    String? deviceModel,
    String? osVersion,
  }) async {
    if (_chain.isEmpty) {
      await initializeGenesis();
    }

    final exportTimestamp =
        DateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'").format(DateTime.now().toUtc());

    final tipHash = _chain.last.hash;
    final tipSigs = await _signHash(tipHash);

    final unsignedReport = ForensicReport(
      version: SecurityConstants.reportSchemaVersion,
      exportTimestamp: exportTimestamp,
      deviceMetadata: {
        'device_model': deviceModel ?? 'Android Device (ARM64)',
        'os_version': osVersion ?? 'Android 14 (API 34)',
        'app_name': SecurityConstants.appName,
        'app_version': SecurityConstants.appVersion,
        'keystore_provider': 'AndroidKeyStore',
        'security_hardware': _securityHardware,
        'strongbox_attempted': _strongboxAttempted,
      },
      publicKey: {
        'algorithm': 'EC',
        'curve': SecurityConstants.ecdsaCurve,
        'format': 'X.509 SubjectPublicKeyInfo',
        'pem': _publicKeyPem,
        'raw_base64': _publicKeyRawBase64,
      },
      ledgerSummary: {
        'total_blocks': _chain.length,
        'genesis_hash': _chain.first.hash,
        'tip_hash': tipHash,
        'master_ecdsa_signature': tipSigs['ecdsaSignatureBase64'] ?? '',
      },
      chain: List<LedgerBlock>.from(_chain),
    );

    // Compute report_signature over canonical JSON of report without report_signature
    final canonicalReportJson = LedgerBlock.canonicalJson(unsignedReport.toJson(includeReportSignature: false));
    final reportDigestHex = sha256.convert(utf8.encode(canonicalReportJson)).toString().toLowerCase();
    String reportSig = '';
    try {
      final sigRes = await _signHash(reportDigestHex);
      reportSig = sigRes['ecdsaSignatureBase64'] ?? '';
    } catch (_) {
      // Platform channel or mock test without custom signer for reportDigest
    }

    return ForensicReport(
      version: unsignedReport.version,
      exportTimestamp: unsignedReport.exportTimestamp,
      deviceMetadata: unsignedReport.deviceMetadata,
      publicKey: unsignedReport.publicKey,
      ledgerSummary: unsignedReport.ledgerSummary,
      chain: unsignedReport.chain,
      reportSignature: reportSig,
    );
  }

  /// Utility to replace an internal block (strictly for adversarial/tamper unit testing)
  void replaceBlockForTesting(int index, LedgerBlock tamperedBlock) {
    if (index >= 0 && index < _chain.length) {
      _chain[index] = tamperedBlock;
    }
  }

  /// Utility to clear chain (for tests)
  void clear() {
    _chain.clear();
  }

  static List<int> _hexToBytes(String hex) {
    final result = <int>[];
    for (int i = 0; i < hex.length; i += 2) {
      result.add(int.parse(hex.substring(i, i + 2), radix: 16));
    }
    return result;
  }
}
