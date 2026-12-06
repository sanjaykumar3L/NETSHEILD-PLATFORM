import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../core/theme/app_theme.dart';
import '../../models/detector_result.dart';
import '../../providers/threat_center_provider.dart';
import 'network_scanner_screen.dart';
import 'mitm_wifi_screen.dart';
import 'port_canary_screen.dart';
import 'limitations_screen.dart';

/// DashboardScreen renders the primary verdict and detector checklist in the
/// "Option A: Trustworthy" visual direction (Section 3.2).
class DashboardScreen extends StatelessWidget {
  const DashboardScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final threatCenter = context.watch<ThreatCenterProvider>();

    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      body: SafeArea(
        child: RefreshIndicator(
          onRefresh: () async {
            await threatCenter.triggerOnDemandSweep();
          },
          color: NetShieldColors.textPrimary,
          child: ListView(
            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
            children: [
              // 1. Header row (§3.2.1)
              _buildHeader(),
              const SizedBox(height: 20),

              // 2. Hero verdict card (§3.2.2)
              _buildHeroVerdictCard(context, threatCenter),
              if (threatCenter.verdict == NetworkVerdict.unsafe) ...[
                const SizedBox(height: 12),
                _buildEmergencyDisconnectButton(context, threatCenter),
              ],
              const SizedBox(height: 24),

              // 3. Section label (§3.2.3)
              const Text(
                'SECURITY CHECKS',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: NetShieldColors.textSecondary,
                  letterSpacing: 0.8,
                ),
              ),
              const SizedBox(height: 10),

              // 4. One card per DetectorResult (§3.2.4)
              ...threatCenter.detectorResults.map((result) {
                return _buildDetectorRowCard(context, result);
              }),
              const SizedBox(height: 20),

              // 5. Footer info line with "See limitations" link (§3.2.5)
              _buildFooter(context),
              const SizedBox(height: 24),
            ],
          ),
        ),
      ),
    );
  }

  /// 1. Header row: 32x32 rounded-8px icon chip (textPrimary bg, teal shield outline),
  /// app name "NetShield" in 16px/700 textPrimary (§3.2.1).
  Widget _buildHeader() {
    return Row(
      children: [
        Container(
          width: 32,
          height: 32,
          decoration: BoxDecoration(
            color: NetShieldColors.textPrimary,
            borderRadius: BorderRadius.circular(8),
          ),
          child: const Center(
            child: Icon(
              Icons.shield_outlined,
              color: NetShieldColors.accentTeal,
              size: 18,
            ),
          ),
        ),
        const SizedBox(width: 10),
        const Text(
          'NetShield',
          style: TextStyle(
            fontSize: 16,
            fontWeight: FontWeight.w700,
            color: NetShieldColors.textPrimary,
            letterSpacing: -0.2,
          ),
        ),
        const Spacer(),
        Consumer<ThreatCenterProvider>(
          builder: (context, provider, _) {
            final isLive = provider.isMonitoring;
            return Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
              decoration: BoxDecoration(
                color: isLive ? NetShieldColors.trustedBg : NetShieldColors.couldNotRunBg,
                borderRadius: BorderRadius.circular(999),
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Container(
                    width: 6,
                    height: 6,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: isLive ? NetShieldColors.trustedText : NetShieldColors.textMuted,
                    ),
                  ),
                  const SizedBox(width: 5),
                  Text(
                    isLive ? 'LIVE' : 'IDLE',
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: isLive ? NetShieldColors.trustedText : NetShieldColors.textSecondary,
                    ),
                  ),
                ],
              ),
            );
          },
        ),
      ],
    );
  }

  /// 2. Hero verdict card: 20px radius, full-bleed width minus 20px padding (§3.2.2).
  Widget _buildHeroVerdictCard(BuildContext context, ThreatCenterProvider threatCenter) {
    final verdict = threatCenter.verdict;

    Color bg;
    Color iconColor;
    Color headlineColor;
    Color subtextColor;
    Color footerColor;
    IconData icon;
    String headline;
    String subtext;

    final completedCount = threatCenter.checksRanCount;
    final totalCount = threatCenter.totalChecksCount;

    if (verdict == NetworkVerdict.unknown) {
      bg = NetShieldColors.couldNotRunBg;
      iconColor = NetShieldColors.textMuted;
      headlineColor = NetShieldColors.textPrimary;
      subtextColor = NetShieldColors.textSecondary;
      footerColor = NetShieldColors.textMuted;
      icon = Icons.help_outline_rounded;
      headline = 'Unable to assess';
      subtext = 'Unable to assess — no checks completed';
    } else if (verdict == NetworkVerdict.trusted) {
      bg = NetShieldColors.trustedHeroBg; // #15371F
      iconColor = NetShieldColors.trustedHeroIcon; // #4ADE80
      headlineColor = NetShieldColors.trustedHeroText; // #E7FBEF
      subtextColor = const Color(0xFFC7F2D8);
      footerColor = const Color(0xFF86CCA0);
      icon = Icons.check_circle_outline_rounded;
      headline = 'No threats observed in completed checks';
      subtext = 'All $completedCount checks completed with no signs of attack on this Wi-Fi';
    } else if (verdict == NetworkVerdict.caution) {
      bg = NetShieldColors.cautionHeroBg; // #332505
      iconColor = NetShieldColors.cautionHeroIcon; // #FBBF24
      headlineColor = NetShieldColors.cautionHeroText; // #FEF3C7
      subtextColor = const Color(0xFFFDE68A);
      footerColor = const Color(0xFFD97706);
      icon = Icons.warning_amber_rounded;
      final hasFinding = threatCenter.detectorResults.any((result) =>
          result.status == DetectorStatus.likely || result.status == DetectorStatus.confirmed);
      headline = hasFinding ? 'Caution: network anomaly detected' : 'Limited coverage';
      subtext = '$completedCount of $totalCount checks completed. See individual findings below.';
    } else {
      // UNSAFE: neutral dark alert surface
      bg = NetShieldColors.unsafeHeroBg; // #2B0E0E
      iconColor = NetShieldColors.unsafeIconDark; // #FF6B5E
      headlineColor = NetShieldColors.unsafeHeroText; // #FEE2E2
      subtextColor = const Color(0xFFFECACA);
      footerColor = const Color(0xFFF87171);
      icon = Icons.error_outline_rounded;
      headline = 'Active Threat Identified';
      subtext = 'Confirmed threat vector intercepted on this connection';
    }

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(22),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(20),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(icon, color: iconColor, size: 28),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      headline,
                      style: TextStyle(
                        fontSize: 18,
                        fontWeight: FontWeight.w700,
                        color: headlineColor,
                        letterSpacing: -0.2,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      subtext,
                      style: TextStyle(
                        fontSize: 13,
                        color: subtextColor,
                        height: 1.4,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 18),
          Container(
            padding: const EdgeInsets.only(top: 14),
            decoration: BoxDecoration(
              border: Border(
                top: BorderSide(
                  color: Colors.white.withValues(alpha: 0.12),
                  width: 1,
                ),
              ),
            ),
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Row(
                  children: [
                    Icon(
                      _getTransportIcon(threatCenter.connectivityState.type),
                      color: footerColor,
                      size: 16,
                    ),
                    const SizedBox(width: 6),
                    Text(
                      threatCenter.connectivityState.label,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w500,
                        color: footerColor,
                      ),
                    ),
                  ],
                ),
                Text(
                  threatCenter.coverageIndicator,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w500,
                    color: footerColor,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildEmergencyDisconnectButton(BuildContext context, ThreatCenterProvider threatCenter) {
    return SizedBox(
      width: double.infinity,
      child: ElevatedButton.icon(
        onPressed: () async {
          final openSettings = await showDialog<bool>(
            context: context,
            builder: (dialogContext) => AlertDialog(
              title: const Text('Disconnect from Wi-Fi'),
              content: const Text(
                'Open Android Wi-Fi settings, then disconnect from the current network or turn off Wi-Fi.',
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.pop(dialogContext, false),
                  child: const Text('Cancel'),
                ),
                TextButton(
                  onPressed: () => Navigator.pop(dialogContext, true),
                  child: const Text('Open Wi-Fi settings'),
                ),
              ],
            ),
          );
          if (!context.mounted || openSettings != true) return;
          final result = await threatCenter.emergencyDisconnectWifi();
          if (context.mounted && result['success'] != true) {
            ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
              content: Text('Could not open Wi-Fi settings. Open Settings to disconnect.'),
            ));
          }
        },
        icon: const Icon(Icons.wifi_off_rounded, color: Colors.white, size: 20),
        label: const Text(
          'OPEN WI-FI SETTINGS',
          style: TextStyle(
            fontSize: 14,
            fontWeight: FontWeight.w800,
            letterSpacing: 0.5,
          ),
        ),
        style: ElevatedButton.styleFrom(
          backgroundColor: NetShieldColors.alertButtonPrimaryBg, // #FF4136
          foregroundColor: Colors.white,
          elevation: 0,
          padding: const EdgeInsets.symmetric(vertical: 16),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
        ),
      ),
    );
  }

  /// 4. One card per DetectorResult: icon chip sized/colored per §1.3,
  /// mapped display label, evidence secondary line, status pill on right (§3.2.4).
  Widget _buildDetectorRowCard(BuildContext context, DetectorResult result) {
    final status = result.status;
    final displayName = mapDetectorDisplayName(result.detectorName);

    Color pillText;
    Color pillBg;
    Color iconColor;
    IconData icon;
    String statusLabel;

    switch (status) {
      case DetectorStatus.clear:
        pillText = NetShieldColors.trustedText;
        pillBg = NetShieldColors.trustedBg;
        iconColor = NetShieldColors.trustedText;
        icon = Icons.check_circle_outline_rounded;
        statusLabel = 'CLEAR';
        break;
      case DetectorStatus.likely:
        pillText = NetShieldColors.cautionText;
        pillBg = NetShieldColors.cautionBg;
        iconColor = NetShieldColors.cautionText;
        icon = Icons.warning_amber_rounded;
        statusLabel = 'LIKELY';
        break;
      case DetectorStatus.confirmed:
        pillText = NetShieldColors.unsafeText;
        pillBg = const Color(0xFFFFEBEA);
        iconColor = NetShieldColors.unsafeText;
        icon = Icons.error_outline_rounded;
        statusLabel = 'CONFIRMED';
        break;
      case DetectorStatus.couldNotRun:
        pillText = NetShieldColors.couldNotRunText;
        pillBg = NetShieldColors.couldNotRunBg;
        iconColor = NetShieldColors.couldNotRunText;
        icon = Icons.menu_rounded; // three horizontal lines (§1.3)
        statusLabel = 'SKIPPED';
        break;
    }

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
            // Drill down based on canonical detector ID (Finding M7, §3.1 & §5)
            switch (result.detectorName) {
              case 'ArpScanner':
                Navigator.of(context).push(
                  MaterialPageRoute(builder: (_) => const NetworkScannerScreen()),
                );
                break;
              case 'BadSslProber':
                Navigator.of(context).push(
                  MaterialPageRoute(builder: (_) => const MitmWifiScreen()),
                );
                break;
              case 'PortCanary':
                Navigator.of(context).push(
                  MaterialPageRoute(builder: (_) => const PortCanaryScreen()),
                );
                break;
              default:
                // UX Decision (§3.1): DnsIntegrity, EvilTwin, and WifiDisconnect provide inline
                // evidence telemetry directly in the dashboard row. Unlike ArpScanner, BadSslProber,
                // and PortCanary which feature full interactive diagnostic probes and subnet tables,
                // these three detectors are telemetry-only and display full evidence via transient SnackBar.
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text('$displayName: ${result.evidence}'),
                    duration: const Duration(seconds: 2),
                  ),
                );
                break;
            }
          },
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  width: 34,
                  height: 34,
                  decoration: BoxDecoration(
                    color: pillBg,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Center(
                    child: Icon(icon, color: iconColor, size: 18),
                  ),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        displayName,
                        style: const TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w600,
                          color: NetShieldColors.textPrimary,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        result.evidence,
                        style: const TextStyle(
                          fontSize: 12,
                          color: NetShieldColors.textSecondary,
                          height: 1.35,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 10),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
                  decoration: BoxDecoration(
                    color: pillBg,
                    borderRadius: BorderRadius.circular(999),
                  ),
                  child: Text(
                    statusLabel,
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: pillText,
                      letterSpacing: 0.2,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  /// 5. Footer: muted info line confirming background monitoring active,
  /// with a tappable "See limitations" link (§3.2.5).
  Widget _buildFooter(BuildContext context) {
    return Center(
      child: Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        alignment: WrapAlignment.center,
        children: [
          const Text(
            'Continuous background guard active. ',
            style: TextStyle(
              fontSize: 12,
              color: NetShieldColors.textMuted,
            ),
          ),
          InkWell(
            onTap: () {
              Navigator.of(context).push(
                MaterialPageRoute(builder: (_) => const LimitationsScreen()),
              );
            },
            child: const Text(
              'See limitations',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: NetShieldColors.textPrimary,
                decoration: TextDecoration.underline,
              ),
            ),
          ),
        ],
      ),
    );
  }

  IconData _getTransportIcon(NetworkTransportType type) {
    switch (type) {
      case NetworkTransportType.wifi:
        return Icons.wifi_rounded;
      case NetworkTransportType.cellular:
        return Icons.signal_cellular_alt_rounded;
      case NetworkTransportType.ethernet:
        return Icons.settings_ethernet_rounded;
      case NetworkTransportType.none:
      case NetworkTransportType.other:
        return Icons.wifi_off_rounded;
    }
  }
}
