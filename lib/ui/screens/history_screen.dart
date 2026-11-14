import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../../core/theme/app_theme.dart';
import '../../models/block_severity.dart';
import '../../models/ledger_block.dart';
import '../../providers/forensics_provider.dart';

/// HistoryScreen renders the read-only incident timeline grouped by network
/// as specified in Section 6.3.
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({super.key});

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  final Set<String> _expandedNetworks = {};

  @override
  Widget build(BuildContext context) {
    final forensics = context.watch<ForensicsProvider>();
    final blocks = forensics.chain;

    // Group blocks by network name/SSID
    final Map<String, List<LedgerBlock>> grouped = {};
    for (final block in blocks) {
      final networkName = _extractNetworkName(block);
      grouped.putIfAbsent(networkName, () => []).add(block);
    }

    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      appBar: AppBar(
        backgroundColor: NetShieldColors.surfaceCard,
        elevation: 0,
        title: const Text(
          'Incident History',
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
      body: grouped.isEmpty
          ? _buildEmptyState()
          : ListView(
              padding: const EdgeInsets.all(16),
              children: grouped.entries.map((entry) {
                final network = entry.key;
                final networkBlocks = entry.value;
                final isExpanded = _expandedNetworks.contains(network);
                final incidentCount = networkBlocks.length;
                final latestBlock = networkBlocks.first;
                final hasHighThreat = networkBlocks.any(
                  (b) => blockSeverity(b) == BlockSeverity.confirmed || blockSeverity(b) == BlockSeverity.likely,
                );

                return Container(
                  margin: const EdgeInsets.only(bottom: 12),
                  decoration: BoxDecoration(
                    color: NetShieldColors.surfaceCard,
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(color: NetShieldColors.borderNeutral),
                  ),
                  child: Column(
                    children: [
                      InkWell(
                        onTap: () {
                          setState(() {
                            if (isExpanded) {
                              _expandedNetworks.remove(network);
                            } else {
                              _expandedNetworks.add(network);
                            }
                          });
                        },
                        borderRadius: BorderRadius.circular(14),
                        child: Padding(
                          padding: const EdgeInsets.all(16),
                          child: Row(
                            children: [
                              Container(
                                width: 36,
                                height: 36,
                                decoration: BoxDecoration(
                                  color: hasHighThreat
                                      ? NetShieldColors.cautionBg
                                      : NetShieldColors.trustedBg,
                                  borderRadius: BorderRadius.circular(8),
                                ),
                                child: Icon(
                                  Icons.wifi_rounded,
                                  color: hasHighThreat
                                      ? NetShieldColors.cautionText
                                      : NetShieldColors.trustedText,
                                  size: 20,
                                ),
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      network,
                                      style: const TextStyle(
                                        fontSize: 15,
                                        fontWeight: FontWeight.w700,
                                        color: NetShieldColors.textPrimary,
                                      ),
                                    ),
                                    const SizedBox(height: 2),
                                    Text(
                                      'Last observed: ${_formatRelativeTime(latestBlock.timestamp)}',
                                      style: const TextStyle(
                                        fontSize: 12,
                                        color: NetShieldColors.textSecondary,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                                decoration: BoxDecoration(
                                  color: NetShieldColors.couldNotRunBg,
                                  borderRadius: BorderRadius.circular(999),
                                ),
                                child: Text(
                                  '$incidentCount ${incidentCount == 1 ? 'block' : 'blocks'}',
                                  style: const TextStyle(
                                    fontSize: 12,
                                    fontWeight: FontWeight.w600,
                                    color: NetShieldColors.textSecondary,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 8),
                              Icon(
                                isExpanded
                                    ? Icons.keyboard_arrow_up_rounded
                                    : Icons.keyboard_arrow_down_rounded,
                                color: NetShieldColors.textMuted,
                              ),
                            ],
                          ),
                        ),
                      ),
                      if (isExpanded) ...[
                        const Divider(height: 1, color: NetShieldColors.borderNeutral),
                        ...networkBlocks.map((block) => _buildBlockRow(block)),
                      ],
                    ],
                  ),
                );
              }).toList(),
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
            decoration: BoxDecoration(
              color: NetShieldColors.trustedBg,
              shape: BoxShape.circle,
            ),
            child: const Icon(
              Icons.history_rounded,
              color: NetShieldColors.trustedText,
              size: 32,
            ),
          ),
          const SizedBox(height: 16),
          const Text(
            'No Recorded Incidents',
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textPrimary,
            ),
          ),
          const SizedBox(height: 6),
          const Text(
            'Network events and telemetry will appear here once recorded.',
            style: TextStyle(
              fontSize: 13,
              color: NetShieldColors.textSecondary,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBlockRow(LedgerBlock block) {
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

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      decoration: const BoxDecoration(
        border: Border(
          bottom: BorderSide(color: NetShieldColors.borderNeutral, width: 0.5),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  mapDetectorDisplayName(block.eventType),
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: NetShieldColors.textPrimary,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  block.payload.toString(),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 12,
                    color: NetShieldColors.textSecondary,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  _formatRelativeTime(block.timestamp),
                  style: const TextStyle(
                    fontSize: 11,
                    color: NetShieldColors.textMuted,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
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
    );
  }

  String _extractNetworkName(LedgerBlock block) {
    final payload = block.payload;
    if (payload is Map) {
      final ssid = payload['ssid']?.toString();
      if (ssid != null && ssid.isNotEmpty && ssid != 'UNKNOWN') {
        return ssid;
      }
    }
    return 'Current Network';
  }

  String _formatRelativeTime(String timestampStr) {
    final dt = DateTime.tryParse(timestampStr) ??
        DateTime.fromMillisecondsSinceEpoch(int.tryParse(timestampStr) ?? 0);
    final diff = DateTime.now().difference(dt);
    if (diff.inSeconds < 60) return '${diff.inSeconds}s ago';
    if (diff.inMinutes < 60) return '${diff.inMinutes}m ago';
    if (diff.inHours < 24) return '${diff.inHours}h ago';
    return '${diff.inDays}d ago';
  }
}
