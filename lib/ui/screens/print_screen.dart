import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:share_plus/share_plus.dart';
import '../../core/theme/app_theme.dart';
import '../../models/ledger_block.dart';

/// PrintScreen renders a clean, printable/shareable summary of evidence blocks
/// as specified in Section 6.1.
class PrintScreen extends StatelessWidget {
  final List<LedgerBlock> blocks;
  final String? networkName;

  const PrintScreen({
    super.key,
    required this.blocks,
    this.networkName,
  });

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      appBar: AppBar(
        backgroundColor: NetShieldColors.surfaceCard,
        elevation: 0,
        title: const Text(
          'Export Forensic Report',
          style: TextStyle(
            color: NetShieldColors.textPrimary,
            fontSize: 16,
            fontWeight: FontWeight.w700,
          ),
        ),
        bottom: PreferredSize(
          preferredSize: const Size.fromHeight(1),
          child: Container(color: NetShieldColors.borderNeutral, height: 1),
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          // Plain-language incident summary card at top
          _buildSummaryCard(),
          const SizedBox(height: 16),
          // Technical cryptographic blocks in monospace
          const Text(
            'CHAIN EVIDENCE BLOCKS',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textSecondary,
              letterSpacing: 0.5,
            ),
          ),
          const SizedBox(height: 8),
          ...blocks.map((b) => _buildBlockCard(context, b)),
          const SizedBox(height: 24),
          // Actions: Save as PDF / Share
          Row(
            children: [
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: _generateReportText()));
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Report copied to clipboard.')),
                    );
                  },
                  icon: const Icon(Icons.copy_rounded, size: 18),
                  label: const Text('Copy Text'),
                  style: OutlinedButton.styleFrom(
                    foregroundColor: NetShieldColors.textPrimary,
                    side: const BorderSide(color: NetShieldColors.borderNeutral),
                    padding: const EdgeInsets.symmetric(vertical: 14),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: () async {
                    await Share.share(
                      _generateReportText(),
                      subject: 'NetShield Cryptographic Forensic Evidence Report',
                    );
                  },
                  icon: const Icon(Icons.share_rounded, size: 18),
                  label: const Text('Share Report'),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: NetShieldColors.textPrimary,
                    foregroundColor: Colors.white,
                    elevation: 0,
                    padding: const EdgeInsets.symmetric(vertical: 14),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildSummaryCard() {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: NetShieldColors.trustedBg,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: const Icon(
                  Icons.verified_outlined,
                  color: NetShieldColors.trustedText,
                  size: 20,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'NetShield Forensic Chain Report',
                      style: TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w700,
                        color: NetShieldColors.textPrimary,
                      ),
                    ),
                    Text(
                      'Network: ${networkName ?? "Active Wi-Fi"} · ${blocks.length} Blocks',
                      style: const TextStyle(
                        fontSize: 12,
                        color: NetShieldColors.textSecondary,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          const Divider(height: 1, color: NetShieldColors.borderNeutral),
          const SizedBox(height: 12),
          const Text(
            'This document contains cryptographically verified immutable security event blocks. Each block is chained via SHA-256 digests and signed with the device’s hardware-backed KeyStore ECDSA NIST P-256 key.',
            style: TextStyle(
              fontSize: 13,
              color: NetShieldColors.textSecondary,
              height: 1.45,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBlockCard(BuildContext context, LedgerBlock block) {
    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'Block #${block.index} · ${mapDetectorDisplayName(block.eventType)}',
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                  color: NetShieldColors.textPrimary,
                ),
              ),
              Text(
                DateTime.tryParse(block.timestamp)?.toIso8601String().substring(0, 19) ?? block.timestamp,
                style: const TextStyle(
                  fontSize: 11,
                  color: NetShieldColors.textMuted,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          _buildMonospaceRow('blockHash', block.hash),
          const SizedBox(height: 4),
          _buildMonospaceRow('prevHash', block.previousHash),
          const SizedBox(height: 4),
          _buildMonospaceRow('signature', block.ecdsaSignature),
        ],
      ),
    );
  }

  Widget _buildMonospaceRow(String label, String value) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label,
          style: const TextStyle(
            fontSize: 10,
            fontWeight: FontWeight.w600,
            color: NetShieldColors.textMuted,
          ),
        ),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          decoration: BoxDecoration(
            color: const Color(0xFFF1F2F4),
            borderRadius: BorderRadius.circular(6),
          ),
          child: Text(
            value.isEmpty ? '(none)' : value,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontSize: 11,
              color: NetShieldColors.textPrimary,
            ),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      ],
    );
  }

  String _generateReportText() {
    final sb = StringBuffer();
    sb.writeln('=== NETSHIELD FORENSIC CHAIN REPORT ===');
    sb.writeln('Target Network: ${networkName ?? "Active Wi-Fi"}');
    sb.writeln('Total Blocks: ${blocks.length}');
    sb.writeln('Export Date: ${DateTime.now().toIso8601String()}');
    sb.writeln('========================================\n');
    for (final b in blocks) {
      sb.writeln('Block #${b.index} [${b.eventType}]');
      sb.writeln('Timestamp: ${b.timestamp}');
      sb.writeln('blockHash: ${b.hash}');
      sb.writeln('prevHash:  ${b.previousHash}');
      sb.writeln('signature: ${b.ecdsaSignature}');
      sb.writeln('payload:   ${b.payload}');
      sb.writeln('----------------------------------------');
    }
    return sb.toString();
  }
}
