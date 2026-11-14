import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../core/theme/app_theme.dart';
import '../../models/detector_result.dart';
import '../../providers/mitm_wifi_provider.dart';
import '../../services/platform_channels.dart';
import '../widgets/detector_detail_scaffold.dart';

/// MitmWifiScreen renders the BadSslProber & TLS Interception Guard detail view (§5.2).
class MitmWifiScreen extends StatelessWidget {
  const MitmWifiScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final provider = context.watch<MitmWifiProvider>();
    final isProbing = provider.isProbing;
    final results = provider.probeResults;
    final mitmDetected = provider.mitmDetected;
    final isSecure = provider.isTlsStackSecure;

    DetectorStatus heroStatus = DetectorStatus.clear;
    String heroHeadline = 'TLS Interception Guard';
    String heroSubtext =
        'Actively verifies Android\'s TLS stack strictly rejects invalid certificates to detect rogue CA proxies.';

    if (mitmDetected) {
      heroStatus = DetectorStatus.confirmed;
      heroHeadline = 'Active TLS Interception Detected!';
      heroSubtext =
          'Untrusted certificates were accepted by the connection stack. HTTPS traffic is being decrypted by a proxy.';
    } else if (isSecure) {
      heroStatus = DetectorStatus.clear;
      heroHeadline = 'TLS Validation Strictly Enforced';
      heroSubtext =
          'All canary endpoints with untrusted and self-signed certificates were correctly rejected by the OS.';
    }

    return DetectorDetailScaffold(
      title: 'TLS Interception (BadSSL Guard)',
      heroStatus: heroStatus,
      heroHeadline: heroHeadline,
      heroSubtext: heroSubtext,
      heroFooter: provider.lastMitmProbeTimestamp != null
          ? 'Last probe: ${provider.lastMitmProbeTimestamp!.toLocal().toString().split('.')[0]}'
          : null,
      actionButton: SizedBox(
        width: double.infinity,
        child: ElevatedButton.icon(
          onPressed: isProbing ? null : () => provider.runBadSslProbes(),
          icon: isProbing
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                )
              : const Icon(Icons.security_rounded, size: 18),
          label: Text(isProbing ? 'Executing TLS Handshakes...' : 'Run Live TLS Probe'),
          style: ElevatedButton.styleFrom(
            backgroundColor: NetShieldColors.textPrimary,
            foregroundColor: Colors.white,
            elevation: 0,
            padding: const EdgeInsets.symmetric(vertical: 14),
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
          ),
        ),
      ),
      body: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Section header (§5.2)
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'PER-DOMAIN PROBE RESULTS',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: NetShieldColors.textSecondary,
                  letterSpacing: 0.5,
                ),
              ),
              Text(
                '${results.length} tested',
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w500,
                  color: NetShieldColors.textMuted,
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),

          if (results.isEmpty)
            _buildEmptyProbesCard()
          else
            ...results.map((r) => _buildProbeResultRow(r)),

          const SizedBox(height: 24),

          // Wi-Fi Disconnect Monitor Section (§5.2 / R5)
          const Text(
            '802.11 DISCONNECT MONITOR',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textSecondary,
              letterSpacing: 0.5,
            ),
          ),
          const SizedBox(height: 10),
          _buildDisconnectSection(provider),
        ],
      ),
    );
  }

  Widget _buildEmptyProbesCard() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: const Column(
        children: [
          Icon(Icons.lock_clock_outlined, size: 36, color: NetShieldColors.textMuted),
          SizedBox(height: 10),
          Text(
            'No Active Probes Executed Yet',
            style: TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w600,
              color: NetShieldColors.textPrimary,
            ),
          ),
          SizedBox(height: 4),
          Text(
            'Tap "Run Live TLS Probe" to initiate live TLS handshakes against self-signed, untrusted-root, and revoked BadSSL canary endpoints.',
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 12,
              color: NetShieldColors.textSecondary,
              height: 1.4,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildProbeResultRow(BadSslProbeResult result) {
    final passed = result.isSecure;
    final bgColor = passed ? NetShieldColors.trustedBg : const Color(0xFFFFEBEA);
    final textColor = passed ? NetShieldColors.trustedText : NetShieldColors.unsafeText;
    final statusLabel = passed ? 'BLOCKED (PASSED)' : 'INTERCEPTED (FAILED)';

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: passed ? NetShieldColors.borderNeutral : const Color(0xFFFCA5A5),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Expanded(
                child: Text(
                  result.endpoint,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: NetShieldColors.textPrimary,
                  ),
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: bgColor,
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Text(
                  statusLabel,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    color: textColor,
                    letterSpacing: 0.3,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            result.details,
            style: const TextStyle(
              fontSize: 12,
              color: NetShieldColors.textSecondary,
              height: 1.3,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDisconnectSection(MitmWifiProvider provider) {
    final isFlooding = provider.deauthFloodDetected;
    final count = provider.disconnectsInLast60s;

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: isFlooding ? const Color(0xFFFFF1F0) : NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: isFlooding ? const Color(0xFFFCA5A5) : NetShieldColors.borderNeutral,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Supplicant Sentry',
                    style: TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w600,
                      color: NetShieldColors.textPrimary,
                    ),
                  ),
                  Text(
                    '60-second sliding window disconnect monitor',
                    style: TextStyle(
                      fontSize: 11,
                      color: NetShieldColors.textSecondary,
                    ),
                  ),
                ],
              ),
              Switch(
                value: provider.isDeauthMonitoring,
                activeColor: NetShieldColors.textPrimary,
                onChanged: (val) {
                  if (val) {
                    provider.startDeauthMonitor();
                  } else {
                    provider.stopDeauthMonitor();
                  }
                },
              ),
            ],
          ),
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: NetShieldColors.bgBase,
              borderRadius: BorderRadius.circular(8),
            ),
            child: Row(
              children: [
                Icon(
                  isFlooding ? Icons.warning_amber_rounded : Icons.sensors_rounded,
                  size: 20,
                  color: isFlooding ? NetShieldColors.unsafeIconDark : NetShieldColors.textSecondary,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    isFlooding
                        ? 'Rapid disconnects detected ($count drops in last 60s with strong RSSI). Possible 802.11 disconnect anomaly or forced deauthentication.'
                        : '$count drops in last 60s (Threshold: ${provider.threshold} drops triggers alert)',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: isFlooding ? FontWeight.w600 : FontWeight.w400,
                      color: isFlooding ? NetShieldColors.unsafeText : NetShieldColors.textSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
