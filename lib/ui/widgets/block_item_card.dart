import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../../models/ledger_block.dart';

class BlockItemCard extends StatefulWidget {
  final LedgerBlock block;
  final bool isGenesis;
  final VoidCallback? onCopyHash;

  const BlockItemCard({
    super.key,
    required this.block,
    this.isGenesis = false,
    this.onCopyHash,
  });

  @override
  State<BlockItemCard> createState() => _BlockItemCardState();
}

class _BlockItemCardState extends State<BlockItemCard> {
  bool _isExpanded = false;

  @override
  Widget build(BuildContext context) {
    final block = widget.block;
    final isGenesis = widget.isGenesis || block.index == 0;
    final digestValid = block.verifyDigest();

    return Card(
      color: const Color(0xFF161F30),
      margin: const EdgeInsets.symmetric(vertical: 6.0),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12.0),
        side: BorderSide(
          color: isGenesis ? const Color(0xFF00E5FF).withValues(alpha: 0.5) : const Color(0xFF1E293B),
          width: 1.0,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14.0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Header Row: Index & Event Type
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8.0, vertical: 3.0),
                  decoration: BoxDecoration(
                    color: const Color(0xFF00E5FF).withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(6.0),
                    border: Border.all(color: const Color(0xFF00E5FF).withValues(alpha: 0.5)),
                  ),
                  child: Text(
                    'BLOCK #${block.index}',
                    style: const TextStyle(
                      color: Color(0xFF00E5FF),
                      fontWeight: FontWeight.bold,
                      fontSize: 12.0,
                      fontFamily: 'monospace',
                    ),
                  ),
                ),
                const SizedBox(width: 8.0),
                Expanded(
                  child: Text(
                    block.eventType,
                    style: const TextStyle(
                      color: Color(0xFFF8FAFC),
                      fontWeight: FontWeight.w600,
                      fontSize: 13.0,
                    ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                Text(
                  block.timestamp.length > 19
                      ? block.timestamp.substring(11, 19)
                      : block.timestamp,
                  style: const TextStyle(
                    color: Color(0xFF94A3B8),
                    fontSize: 12.0,
                    fontFamily: 'monospace',
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10.0),

            // Hash snippet box
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10.0, vertical: 6.0),
              decoration: BoxDecoration(
                color: const Color(0xFF0B0F19),
                borderRadius: BorderRadius.circular(8.0),
                border: Border.all(color: const Color(0xFF1E293B)),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      'HASH: ${_shortenHash(block.hash)}',
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 11.0,
                        color: Color(0xFF00E5FF),
                      ),
                    ),
                  ),
                  InkWell(
                    onTap: () {
                      Clipboard.setData(ClipboardData(text: block.hash));
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(
                          content: Text('Block hash copied to clipboard'),
                          duration: Duration(seconds: 1),
                        ),
                      );
                      widget.onCopyHash?.call();
                    },
                    child: const Icon(
                      Icons.copy_rounded,
                      size: 16.0,
                      color: Color(0xFF94A3B8),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 10.0),

            // Signatures Verification Row
            Wrap(
              spacing: 6.0,
              runSpacing: 4.0,
              children: [
                _signatureChip(
                  label: 'ECDSA P-256',
                  isValid: block.ecdsaSignature.isNotEmpty,
                  icon: Icons.lock_rounded,
                ),
                _signatureChip(
                  label: 'SHA-256 Digest',
                  isValid: digestValid,
                  icon: Icons.check_circle_outline_rounded,
                ),
              ],
            ),

            // Expandable Payload Section
            const SizedBox(height: 8.0),
            InkWell(
              onTap: () => setState(() => _isExpanded = !_isExpanded),
              borderRadius: BorderRadius.circular(6.0),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 4.0),
                child: Row(
                  children: [
                    Icon(
                      _isExpanded ? Icons.keyboard_arrow_up : Icons.keyboard_arrow_down,
                      size: 18.0,
                      color: const Color(0xFF00E5FF),
                    ),
                    const SizedBox(width: 4.0),
                    Text(
                      _isExpanded ? 'Hide Payload' : 'View Payload (${block.payload.length} keys)',
                      style: const TextStyle(
                        color: Color(0xFF00E5FF),
                        fontSize: 12.0,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (_isExpanded) ...[
              const SizedBox(height: 6.0),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10.0),
                decoration: BoxDecoration(
                  color: const Color(0xFF0B0F19),
                  borderRadius: BorderRadius.circular(8.0),
                  border: Border.all(color: const Color(0xFF1E293B)),
                ),
                child: SelectableText(
                  const JsonEncoder.withIndent('  ').convert(block.payload),
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11.0,
                    color: Color(0xFF94A3B8),
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _signatureChip({required String label, required bool isValid, required IconData icon}) {
    final color = isValid ? const Color(0xFF00E676) : const Color(0xFFFF1744);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6.0, vertical: 3.0),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(6.0),
        border: Border.all(color: color.withValues(alpha: 0.4)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 12.0, color: color),
          const SizedBox(width: 3.0),
          Text(
            label,
            style: TextStyle(
              fontSize: 10.0,
              fontWeight: FontWeight.w600,
              color: color,
            ),
          ),
        ],
      ),
    );
  }

  String _shortenHash(String h) {
    if (h.length <= 16) return h;
    return '${h.substring(0, 10)}...${h.substring(h.length - 6)}';
  }
}
