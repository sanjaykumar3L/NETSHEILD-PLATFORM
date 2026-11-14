import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../core/theme/app_theme.dart';
import '../../models/block_severity.dart';
import '../../models/ledger_block.dart';
import '../../providers/forensics_provider.dart';
import 'print_screen.dart';

/// ForensicScreen renders the Evidence Ledger in the "Option A: Trustworthy"
/// visual direction (Section 4.2).
class ForensicScreen extends StatefulWidget {
  const ForensicScreen({super.key});

  @override
  State<ForensicScreen> createState() => _ForensicScreenState();
}

class _ForensicScreenState extends State<ForensicScreen> {
  final Set<int> _expandedBlockIndices = {};
  bool _hasValidated = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (!_hasValidated) {
      _hasValidated = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          context.read<ForensicsProvider>().validateLedgerChain();
        }
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final forensics = context.watch<ForensicsProvider>();
    final blocks = forensics.chain.reversed.toList();
    final isValid = forensics.isChainValid;
    final isVerifying = forensics.isVerifying;

    final String chipText;
    final Color chipBg;
    final Color chipTextColor;
    final IconData chipIcon;

    final hasUnsignedBlocks = blocks.any((b) => b.ecdsaSignature.isEmpty);

    if (isVerifying) {
      chipText = 'Verifying...';
      chipBg = NetShieldColors.couldNotRunBg;
      chipTextColor = NetShieldColors.textMuted;
      chipIcon = Icons.hourglass_top_rounded;
    } else if (blocks.isEmpty) {
      chipText = 'Not yet verifiable';
      chipBg = NetShieldColors.couldNotRunBg;
      chipTextColor = NetShieldColors.textMuted;
      chipIcon = Icons.info_outline_rounded;
    } else if (hasUnsignedBlocks) {
      chipText = 'Not verifiable';
      chipBg = const Color(0xFFFFEBEA);
      chipTextColor = NetShieldColors.unsafeText;
      chipIcon = Icons.cancel_outlined;
    } else if (isValid) {
      chipText = 'Verified';
      chipBg = NetShieldColors.trustedBg;
      chipTextColor = NetShieldColors.trustedText;
      chipIcon = Icons.check_circle_outline_rounded;
    } else {
      chipText = 'Integrity check failed';
      chipBg = const Color(0xFFFFEBEA);
      chipTextColor = NetShieldColors.unsafeText;
      chipIcon = Icons.cancel_outlined;
    }

    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      appBar: AppBar(
        backgroundColor: NetShieldColors.surfaceCard,
        elevation: 0,
        title: const Text(
          'Evidence Ledger',
          style: TextStyle(
            color: NetShieldColors.textPrimary,
            fontSize: 16,
            fontWeight: FontWeight.w700,
          ),
        ),
        actions: [
          // Right-aligned integrity status chip (§4.2.1)
          Padding(
            padding: const EdgeInsets.only(right: 16),
            child: Center(
              child: InkWell(
                onTap: isVerifying ? null : () => forensics.validateLedgerChain(),
                borderRadius: BorderRadius.circular(999),
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: chipBg,
                    borderRadius: BorderRadius.circular(999),
                    border: Border.all(
                      color: chipTextColor.withValues(alpha: 0.3),
                    ),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        chipIcon,
                        size: 14,
                        color: chipTextColor,
                      ),
                      const SizedBox(width: 5),
                      Text(
                        chipText,
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          color: chipTextColor,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ],
        bottom: PreferredSize(
          preferredSize: const Size.fromHeight(1),
          child: Container(color: NetShieldColors.borderNeutral, height: 1),
        ),
      ),
      bottomNavigationBar: Container(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        decoration: const BoxDecoration(
          color: NetShieldColors.surfaceCard,
          border: Border(top: BorderSide(color: NetShieldColors.borderNeutral)),
        ),
        child: SafeArea(
          child: SizedBox(
            width: double.infinity,
            child: ElevatedButton.icon(
              onPressed: () {
                Navigator.of(context).push(
                  MaterialPageRoute(
                    builder: (_) => PrintScreen(blocks: forensics.chain),
                  ),
                );
              },
              icon: const Icon(Icons.print_outlined, size: 18),
              label: const Text('Export Evidence Report'),
              style: ElevatedButton.styleFrom(
                backgroundColor: NetShieldColors.textPrimary,
                foregroundColor: Colors.white,
                elevation: 0,
                padding: const EdgeInsets.symmetric(vertical: 14),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(12),
                ),
              ),
            ),
          ),
        ),
      ),
      body: blocks.isEmpty
          ? _buildEmptyState()
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                ...blocks.map((block) => _buildBlockItemRow(context, block)),
                const SizedBox(height: 16),
              ],
            ),
    );
  }

  Widget _buildEmptyState() {
    return Center(
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Container(
            padding: const EdgeInsets.all(16),
            decoration: const BoxDecoration(
              color: NetShieldColors.couldNotRunBg,
              shape: BoxShape.circle,
            ),
            child: const Icon(
              Icons.lock_clock_rounded,
              color: NetShieldColors.textMuted,
              size: 32,
            ),
          ),
          const SizedBox(height: 16),
          const Text(
            'Ledger Empty',
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textPrimary,
            ),
          ),
          const SizedBox(height: 6),
          const Text(
            'Cryptographic blocks will appear here as network events are detected.',
            style: TextStyle(
              fontSize: 13,
              color: NetShieldColors.textSecondary,
            ),
          ),
        ],
      ),
    );
  }

  /// 2. List of LedgerBlock entries, newest first (§4.2.2)
  Widget _buildBlockItemRow(BuildContext context, LedgerBlock block) {
    final isExpanded = _expandedBlockIndices.contains(block.index);
    final mappedName = mapDetectorDisplayName(block.eventType);
    final severity = blockSeverity(block);

    final Color textColor;
    final Color bgColor;
    final String statusLabel;

    switch (severity) {
      case BlockSeverity.confirmed:
        textColor = NetShieldColors.unsafeText;
        bgColor = const Color(0xFFFFEBEA);
        statusLabel = 'CONFIRMED';
        break;
      case BlockSeverity.likely:
        textColor = NetShieldColors.cautionText;
        bgColor = NetShieldColors.cautionBg;
        statusLabel = 'LIKELY';
        break;
      case BlockSeverity.clear:
        textColor = NetShieldColors.trustedText;
        bgColor = NetShieldColors.trustedBg;
        statusLabel = 'CLEAR';
        break;
      case BlockSeverity.unknown:
        textColor = NetShieldColors.couldNotRunText;
        bgColor = NetShieldColors.couldNotRunBg;
        statusLabel = 'UNKNOWN';
        break;
    }

    final date = _parseTimestamp(block.timestamp);
    final relativeTime = _formatRelativeTime(block.timestamp);
    final absoluteTime = '${date.year}-${_twoDigits(date.month)}-${_twoDigits(date.day)} ${_twoDigits(date.hour)}:${_twoDigits(date.minute)}:${_twoDigits(date.second)}';

    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          borderRadius: BorderRadius.circular(14),
          onTap: () {
            // Per-entry tap -> detail sheet showing full LedgerBlock (§4.2.3)
            _showBlockDetailSheet(context, block, mappedName);
          },
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text(
                      'Block #${block.index} · $mappedName',
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w700,
                        color: NetShieldColors.textPrimary,
                      ),
                    ),
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                      decoration: BoxDecoration(
                        color: bgColor,
                        borderRadius: BorderRadius.circular(999),
                      ),
                      child: Text(
                        statusLabel,
                        style: TextStyle(
                          fontSize: 10,
                          fontWeight: FontWeight.w700,
                          color: textColor,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                // Evidence string, truncated to 2 lines with tap-to-expand (§4.2.2)
                InkWell(
                  onTap: () {
                    setState(() {
                      if (isExpanded) {
                        _expandedBlockIndices.remove(block.index);
                      } else {
                        _expandedBlockIndices.add(block.index);
                      }
                    });
                  },
                  child: Text(
                    block.payload.toString(),
                    maxLines: isExpanded ? null : 2,
                    overflow: isExpanded ? TextOverflow.visible : TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 12,
                      color: NetShieldColors.textSecondary,
                      height: 1.4,
                    ),
                  ),
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Text(
                      relativeTime,
                      style: const TextStyle(
                        fontSize: 11,
                        color: NetShieldColors.textMuted,
                      ),
                    ),
                    const Text(' · ', style: TextStyle(color: NetShieldColors.textMuted, fontSize: 11)),
                    Text(
                      absoluteTime,
                      style: const TextStyle(
                        fontSize: 11,
                        color: NetShieldColors.textMuted,
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  /// 3. Per-entry tap -> detail sheet showing full LedgerBlock in monospace (§4.2.3)
  void _showBlockDetailSheet(BuildContext context, LedgerBlock block, String mappedName) {
    showModalBottomSheet(
      context: context,
      backgroundColor: NetShieldColors.surfaceCard,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (sheetContext) {
        return SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(22),
            child: ListView(
              shrinkWrap: true,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text(
                      'Block #${block.index} Details',
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                        color: NetShieldColors.textPrimary,
                      ),
                    ),
                    IconButton(
                      icon: const Icon(Icons.close_rounded, size: 20),
                      onPressed: () => Navigator.of(sheetContext).pop(),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  mappedName,
                  style: const TextStyle(
                    fontSize: 13,
                    color: NetShieldColors.textSecondary,
                  ),
                ),
                const SizedBox(height: 16),
                const Divider(height: 1, color: NetShieldColors.borderNeutral),
                const SizedBox(height: 14),
                _buildMonospaceDetailRow('blockHash', block.hash),
                const SizedBox(height: 10),
                _buildMonospaceDetailRow('prevHash', block.previousHash),
                const SizedBox(height: 10),
                _buildMonospaceDetailRow('signature (ECDSA P-256)', block.ecdsaSignature),
                const SizedBox(height: 10),
                _buildMonospaceDetailRow('timestamp', block.timestamp.toString()),
                const SizedBox(height: 10),
                _buildMonospaceDetailRow('payload', block.payload.toString()),
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _buildMonospaceDetailRow(String label, String value) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label,
          style: const TextStyle(
            fontSize: 11,
            fontWeight: FontWeight.w600,
            color: NetShieldColors.textSecondary,
          ),
        ),
        const SizedBox(height: 4),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: const Color(0xFFF1F2F4),
            borderRadius: BorderRadius.circular(8),
          ),
          child: SelectableText(
            value.isEmpty ? '(none)' : value,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontSize: 12,
              color: NetShieldColors.textPrimary,
              height: 1.35,
            ),
          ),
        ),
      ],
    );
  }

  DateTime _parseTimestamp(String timestampStr) {
    return DateTime.tryParse(timestampStr) ??
        DateTime.fromMillisecondsSinceEpoch(int.tryParse(timestampStr) ?? 0);
  }

  String _formatRelativeTime(String timestampStr) {
    final dt = _parseTimestamp(timestampStr);
    final diff = DateTime.now().difference(dt);
    if (diff.inSeconds < 60) return '${diff.inSeconds}s ago';
    if (diff.inMinutes < 60) return '${diff.inMinutes}m ago';
    if (diff.inHours < 24) return '${diff.inHours}h ago';
    return '${diff.inDays}d ago';
  }

  String _twoDigits(int n) => n.toString().padLeft(2, '0');
}
