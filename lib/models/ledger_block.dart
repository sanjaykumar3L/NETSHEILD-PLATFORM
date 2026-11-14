import 'dart:convert';
import 'package:crypto/crypto.dart';

/// Immutable LedgerBlock representing a single cryptographically-sealed
/// entry in the NetShield audit chain.
class LedgerBlock {
  final int index;
  final String timestamp;
  final String previousHash;
  final String eventType;
  final Map<String, dynamic> payload;
  final String hash;
  final String ecdsaSignature;

  const LedgerBlock({
    required this.index,
    required this.timestamp,
    required this.previousHash,
    required this.eventType,
    required this.payload,
    required this.hash,
    required this.ecdsaSignature,
  });

  /// Deterministically serializes any JSON-compatible object with sorted keys
  /// and compact separators (identical to Python's json.dumps(obj, sort_keys=True, separators=(',', ':'))).
  static String canonicalJson(dynamic object) {
    if (object is Map) {
      final sortedKeys = object.keys.map((k) => k.toString()).toList()..sort();
      final buffer = StringBuffer('{');
      for (int i = 0; i < sortedKeys.length; i++) {
        final key = sortedKeys[i];
        final val = object[key];
        if (i > 0) buffer.write(',');
        buffer.write(jsonEncode(key));
        buffer.write(':');
        buffer.write(canonicalJson(val));
      }
      buffer.write('}');
      return buffer.toString();
    } else if (object is List) {
      final buffer = StringBuffer('[');
      for (int i = 0; i < object.length; i++) {
        if (i > 0) buffer.write(',');
        buffer.write(canonicalJson(object[i]));
      }
      buffer.write(']');
      return buffer.toString();
    } else {
      return jsonEncode(object);
    }
  }

  /// Reconstructs the canonical serialized string representation of the block:
  /// "{index}|{previous_hash}|{timestamp}|{event_type}|{canonical_payload_json}"
  String toCanonicalString() {
    final canonicalPayload = canonicalJson(payload);
    return '$index|$previousHash|$timestamp|$eventType|$canonicalPayload';
  }

  /// Calculates the SHA-256 digest of the canonical block representation.
  static String calculateHash({
    required int index,
    required String previousHash,
    required String timestamp,
    required String eventType,
    required Map<String, dynamic> payload,
  }) {
    final canonicalPayload = canonicalJson(payload);
    final rawString = '$index|$previousHash|$timestamp|$eventType|$canonicalPayload';
    final bytes = utf8.encode(rawString);
    final digest = sha256.convert(bytes);
    return digest.toString().toLowerCase();
  }

  /// Verifies that the block's hash correctly corresponds to its contents.
  bool verifyDigest() {
    final recomputed = calculateHash(
      index: index,
      previousHash: previousHash,
      timestamp: timestamp,
      eventType: eventType,
      payload: payload,
    );
    return recomputed == hash.toLowerCase();
  }

  /// Serializes the block into a standard JSON map.
  Map<String, dynamic> toJson() {
    return {
      'index': index,
      'timestamp': timestamp,
      'previous_hash': previousHash,
      'event_type': eventType,
      'payload': payload,
      'hash': hash,
      'ecdsa_signature': ecdsaSignature,
    };
  }

  /// Deserializes a block from a JSON map.
  factory LedgerBlock.fromJson(Map<String, dynamic> json) {
    final rawTs = json['timestamp'];
    final parsedTimestamp = rawTs is int
        ? DateTime.fromMillisecondsSinceEpoch(rawTs, isUtc: true).toIso8601String()
        : (rawTs is num
            ? DateTime.fromMillisecondsSinceEpoch(rawTs.toInt(), isUtc: true).toIso8601String()
            : (rawTs as String? ?? DateTime.now().toUtc().toIso8601String()));

    return LedgerBlock(
      index: json['index'] as int,
      timestamp: parsedTimestamp,
      previousHash: json['previous_hash'] as String,
      eventType: json['event_type'] as String,
      payload: Map<String, dynamic>.from(json['payload'] as Map),
      hash: json['hash'] as String,
      ecdsaSignature: json['ecdsa_signature'] as String,
    );
  }

  /// Returns a copy of the block with modified fields (useful for tamper testing).
  LedgerBlock copyWith({
    int? index,
    String? timestamp,
    String? previousHash,
    String? eventType,
    Map<String, dynamic>? payload,
    String? hash,
    String? ecdsaSignature,
  }) {
    return LedgerBlock(
      index: index ?? this.index,
      timestamp: timestamp ?? this.timestamp,
      previousHash: previousHash ?? this.previousHash,
      eventType: eventType ?? this.eventType,
      payload: payload ?? this.payload,
      hash: hash ?? this.hash,
      ecdsaSignature: ecdsaSignature ?? this.ecdsaSignature,
    );
  }
}
