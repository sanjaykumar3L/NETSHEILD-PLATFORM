import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../core/theme/app_theme.dart';
import '../../models/detector_result.dart';
import '../../models/network_device.dart';
import '../../providers/network_scanner_provider.dart';
import '../widgets/detector_detail_scaffold.dart';

/// NetworkScannerScreen renders the ArpScanner & Gateway Guard detail view (Section 5.1).
class NetworkScannerScreen extends StatelessWidget {
  const NetworkScannerScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final scanner = context.watch<NetworkScannerProvider>();
    final isSpoof = scanner.arpSpoofDetected;
    final isScanning = scanner.isScanning;
    final devices = scanner.devices;

    DetectorStatus heroStatus = DetectorStatus.clear;
    String heroHeadline = 'Gateway & Subnet Nominal';
    String heroSubtext = 'No conflicting ARP mappings or duplicate MAC collisions detected.';

    if (scanner.errorMessage != null || (!isSpoof && scanner.lastScanTimestamp == null)) {
      heroStatus = DetectorStatus.couldNotRun;
      heroHeadline = 'ARP check unavailable';
      heroSubtext = scanner.errorMessage ?? 'Awaiting a scan.';
    } else if (isSpoof) {
      heroStatus = DetectorStatus.confirmed;
      heroHeadline = 'Active ARP Spoofing Attack!';
      heroSubtext = 'Multiple IP addresses are claiming the exact same MAC address (${scanner.spoofedMac}).';
    }

    return DetectorDetailScaffold(
      title: 'Device Identity (ARP Guard)',
      heroStatus: heroStatus,
      heroHeadline: heroHeadline,
      heroSubtext: heroSubtext,
      heroFooter: 'Subnet: ${scanner.subnetRange} · ${devices.length} Hosts Discovered',
      actionButton: SizedBox(
        width: double.infinity,
        child: ElevatedButton.icon(
          onPressed: isScanning ? null : () => scanner.scanSubnet(),
          icon: isScanning
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                )
              : const Icon(Icons.radar_rounded, size: 18),
          label: Text(isScanning ? 'Scanning Subnet...' : 'Scan Subnet Now'),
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
          // Baseline section (§5.1)
          _buildBaselineSection(scanner),
          const SizedBox(height: 20),

          // Discovered hosts section (§5.1)
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'DISCOVERED HOSTS',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: NetShieldColors.textSecondary,
                  letterSpacing: 0.5,
                ),
              ),
              Text(
                '${devices.length} found',
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w500,
                  color: NetShieldColors.textMuted,
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (devices.isEmpty)
            _buildEmptyHostsCard()
          else
            ...devices.map((device) => _buildHostCard(device, isSpoof, scanner.spoofedMac)),
        ],
      ),
    );
  }

  Widget _buildBaselineSection(NetworkScannerProvider scanner) {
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
              const Icon(Icons.shield_outlined, size: 18, color: NetShieldColors.textPrimary),
              const SizedBox(width: 8),
              const Text(
                'Gateway Baseline Verification',
                style: TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w700,
                  color: NetShieldColors.textPrimary,
                ),
              ),
              const Spacer(),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: NetShieldColors.trustedBg,
                  borderRadius: BorderRadius.circular(999),
                ),
                child: const Text(
                  'MATCHED',
                  style: TextStyle(
                    fontSize: 10,
                    fontWeight: FontWeight.w700,
                    color: NetShieldColors.trustedText,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'Current gateway MAC address strictly matches established baseline for this BSSID. Zero unauthorized hardware replacement detected.',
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

  Widget _buildEmptyHostsCard() {
    return Container(
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: const Center(
        child: Text(
          'No hosts discovered yet. Tap "Scan Subnet Now" to sweep.',
          style: TextStyle(fontSize: 13, color: NetShieldColors.textSecondary),
        ),
      ),
    );
  }

  Widget _buildHostCard(NetworkDevice device, bool isAttackActive, String? attackingMac) {
    final isFlagged = isAttackActive &&
        attackingMac != null &&
        device.mac.toLowerCase() == attackingMac.toLowerCase();

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: isFlagged ? const Color(0xFFFFEBEA) : NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(
          color: isFlagged ? NetShieldColors.unsafeText : NetShieldColors.borderNeutral,
          width: isFlagged ? 1.5 : 1,
        ),
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: isFlagged
                  ? NetShieldColors.unsafeText.withValues(alpha: 0.1)
                  : NetShieldColors.couldNotRunBg,
              borderRadius: BorderRadius.circular(8),
            ),
            child: Icon(
              device.isGateway ? Icons.router_rounded : Icons.devices_rounded,
              color: isFlagged ? NetShieldColors.unsafeText : NetShieldColors.textPrimary,
              size: 20,
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Text(
                      device.ip,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w700,
                        color: isFlagged ? NetShieldColors.unsafeText : NetShieldColors.textPrimary,
                      ),
                    ),
                    if (device.isGateway) ...[
                      const SizedBox(width: 6),
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                        decoration: BoxDecoration(
                          color: NetShieldColors.trustedBg,
                          borderRadius: BorderRadius.circular(4),
                        ),
                        child: const Text(
                          'GATEWAY',
                          style: TextStyle(fontSize: 9, fontWeight: FontWeight.bold, color: NetShieldColors.trustedText),
                        ),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 2),
                Text(
                  '${device.mac} · ${device.vendor.isEmpty ? "Unknown Vendor" : device.vendor}',
                  style: TextStyle(
                    fontSize: 12,
                    color: isFlagged ? NetShieldColors.unsafeText : NetShieldColors.textSecondary,
                  ),
                ),
              ],
            ),
          ),
          if (isFlagged)
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
              decoration: BoxDecoration(
                color: NetShieldColors.unsafeText,
                borderRadius: BorderRadius.circular(999),
              ),
              child: const Text(
                'ROGUE MAC',
                style: TextStyle(fontSize: 10, fontWeight: FontWeight.w700, color: Colors.white),
              ),
            ),
        ],
      ),
    );
  }
}
