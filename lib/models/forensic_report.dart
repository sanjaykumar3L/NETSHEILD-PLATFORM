import 'dart:convert';
import 'ledger_block.dart';

/// Complete exportable ForensicReport containing the public key,
/// cryptographic chain, and summary signatures.
class ForensicReport {
  final String version;
  final String exportTimestamp;
  final Map<String, dynamic> deviceMetadata;
  final Map<String, dynamic> publicKey;
  final Map<String, dynamic> ledgerSummary;
  final List<LedgerBlock> chain;
  final String reportSignature;

  const ForensicReport({
    required this.version,
    required this.exportTimestamp,
    required this.deviceMetadata,
    required this.publicKey,
    required this.ledgerSummary,
    required this.chain,
    this.reportSignature = '',
  });

  Map<String, dynamic> toJson({bool includeReportSignature = true}) {
    final map = <String, dynamic>{
      'version': version,
      'export_timestamp': exportTimestamp,
      'device_metadata': deviceMetadata,
      'public_key': publicKey,
      'ledger_summary': ledgerSummary,
      'chain': chain.map((b) => b.toJson()).toList(),
    };
    if (includeReportSignature && reportSignature.isNotEmpty) {
      map['report_signature'] = reportSignature;
    }
    return map;
  }

  String toFormattedJson() {
    const encoder = JsonEncoder.withIndent('  ');
    return encoder.convert(toJson());
  }

  factory ForensicReport.fromJson(Map<String, dynamic> json) {
    return ForensicReport(
      version: json['version'] as String? ?? '1.0.0',
      exportTimestamp: json['export_timestamp'] as String,
      deviceMetadata: Map<String, dynamic>.from(json['device_metadata'] as Map),
      publicKey: Map<String, dynamic>.from(json['public_key'] as Map),
      ledgerSummary: Map<String, dynamic>.from(json['ledger_summary'] as Map),
      chain: (json['chain'] as List)
          .map((item) => LedgerBlock.fromJson(Map<String, dynamic>.from(item as Map)))
          .toList(),
      reportSignature: json['report_signature'] as String? ?? '',
    );
  }
}
