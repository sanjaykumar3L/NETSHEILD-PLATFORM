import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../core/theme/app_theme.dart';
import '../../models/detector_result.dart';
import '../../models/threat_event.dart';
import '../../providers/port_canary_provider.dart';
import '../widgets/detector_detail_scaffold.dart';

/// PortCanaryScreen renders the PortCanaryServer honeypot detail view (§5.3).
class PortCanaryScreen extends StatelessWidget {
  const PortCanaryScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final canary = context.watch<PortCanaryProvider>();
    final isListening = canary.isListening;
    final isBusy = canary.isBusy;
    final probes = canary.probeEvents;
    final totalProbes = canary.totalProbes;

    // Per §5.3:
    // "this detector's hero should typically show a neutral 'Active/Listening' state
    // per §1.3's COULD_NOT_RUN-style neutral tokens when nothing has been detected,
    // not a green 'Clear' state, since 'nothing has probed the canary yet' is different
    // from 'we actively verified this is safe'."
    DetectorStatus heroStatus = DetectorStatus.clear;
    bool isNeutralHero = false;
    String heroHeadline;
    String heroSubtext;

    if (canary.errorMessage != null && !isListening) {
      heroStatus = DetectorStatus.couldNotRun;
      heroHeadline = 'Port monitor unavailable';
      heroSubtext = canary.errorMessage!;
    } else if (totalProbes > 0) {
      heroStatus = DetectorStatus.confirmed;
      heroHeadline = 'Unauthorized Port Probes Intercepted!';
      heroSubtext =
          'An inbound network scan probed decoy port ${canary.activePort}. Socket was severed and incident was recorded.';
    } else if (isListening) {
      isNeutralHero = true;
      heroHeadline = 'Canary Armed & Listening';
      heroSubtext =
          'Passively waiting on decoy port ${canary.activePort}. Inbound port scans will be detected and logged.';
    } else {
      isNeutralHero = true;
      heroHeadline = 'Canary Disarmed';
      heroSubtext =
          'Decoy socket is closed. Arm the canary to listen for hostile port scans on this subnet.';
    }

    return DetectorDetailScaffold(
      title: 'Hostile Port Probes (Canary)',
      heroStatus: heroStatus,
      isNeutralListeningHero: isNeutralHero,
      heroHeadline: heroHeadline,
      heroSubtext: heroSubtext,
      heroFooter: isListening
          ? 'Active Decoy Port: TCP ${canary.activePort} (0.0.0.0)'
          : 'Canary Standby',
      actionButton: SizedBox(
        width: double.infinity,
        child: ElevatedButton.icon(
          onPressed: isBusy ? null : () => canary.toggleCanary(),
          icon: isBusy
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                )
              : Icon(
                  isListening ? Icons.pause_circle_outline_rounded : Icons.radar_rounded,
                  size: 18,
                ),
          label: Text(
            isBusy
                ? 'Updating Socket...'
                : (isListening ? 'Disarm Port Canary' : 'Arm Port Canary (Port ${canary.selectedPort})'),
          ),
          style: ElevatedButton.styleFrom(
            backgroundColor: isListening ? NetShieldColors.textSecondary : NetShieldColors.textPrimary,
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
          // Decoy Port Selector Section
          _buildPortSelectorCard(canary),
          const SizedBox(height: 20),

          // Probe Events Log (§5.3)
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'INTERCEPTED PROBE EVENTS',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  color: NetShieldColors.textSecondary,
                  letterSpacing: 0.5,
                ),
              ),
              Text(
                '$totalProbes intercepted',
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w500,
                  color: NetShieldColors.textMuted,
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),

          if (probes.isEmpty)
            _buildEmptyProbesCard(isListening, canary.activePort)
          else
            ...probes.map((probe) => _buildProbeEventCard(probe)),
        ],
      ),
    );
  }

  Widget _buildPortSelectorCard(PortCanaryProvider canary) {
    const ports = [5555, 8080, 2222, 9000];

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Decoy Honeypot Port',
            style: TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w600,
              color: NetShieldColors.textPrimary,
            ),
          ),
          const SizedBox(height: 4),
          const Text(
            'Select which unprivileged TCP port to bind. Common scanner targets include ADB (5555) and HTTP alt (8080).',
            style: TextStyle(
              fontSize: 12,
              color: NetShieldColors.textSecondary,
            ),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: ports.map((port) {
              final isSelected = canary.selectedPort == port;
              return ChoiceChip(
                label: Text(
                  'Port $port ${port == 5555 ? '(ADB)' : port == 8080 ? '(HTTP)' : ''}'.trim(),
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: isSelected ? FontWeight.w700 : FontWeight.w500,
                    color: isSelected ? Colors.white : NetShieldColors.textPrimary,
                  ),
                ),
                selected: isSelected,
                selectedColor: NetShieldColors.textPrimary,
                backgroundColor: NetShieldColors.bgBase,
                side: BorderSide(
                  color: isSelected ? NetShieldColors.textPrimary : NetShieldColors.borderNeutral,
                ),
                onSelected: canary.isBusy
                    ? null
                    : (selected) {
                        if (selected) {
                          canary.setSelectedPort(port);
                        }
                      },
              );
            }).toList(),
          ),
        ],
      ),
    );
  }

  Widget _buildEmptyProbesCard(bool isListening, int port) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: Column(
        children: [
          const Icon(Icons.shield_outlined, size: 36, color: NetShieldColors.textMuted),
          const SizedBox(height: 10),
          Text(
            isListening ? 'No Hostile Probes Detected' : 'Honeypot Disarmed',
            style: const TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w600,
              color: NetShieldColors.textPrimary,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            isListening
                ? 'The honeypot is actively listening on TCP port $port. If any device on this network scans your IP, their connection will be severed and logged here.'
                : 'Arm the canary honeypot above to begin listening for unauthorized port probes and nmap scans.',
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 12,
              color: NetShieldColors.textSecondary,
              height: 1.4,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildProbeEventCard(ThreatEvent probe) {
    final attackerIp = probe.payload['attackerIp']?.toString() ?? 'Unknown IP';
    final targetPort = probe.payload['targetPort']?.toString() ?? '5555';
    final timestamp = probe.timestamp.toLocal().toString().split('.')[0];

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: const Color(0xFFFFF1F0),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFFFCA5A5)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  const Icon(Icons.warning_amber_rounded, size: 16, color: NetShieldColors.unsafeIconDark),
                  const SizedBox(width: 6),
                  Text(
                    attackerIp,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: NetShieldColors.unsafeText,
                    ),
                  ),
                ],
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: const Color(0xFFFFEBEA),
                  borderRadius: BorderRadius.circular(6),
                ),
                child: const Text(
                  'CONFIRMED PROBE',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    color: NetShieldColors.unsafeText,
                    letterSpacing: 0.3,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            'Probed decoy port TCP $targetPort · Connection severed immediately',
            style: const TextStyle(
              fontSize: 12,
              color: NetShieldColors.textSecondary,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            timestamp,
            style: const TextStyle(
              fontSize: 11,
              color: NetShieldColors.textMuted,
            ),
          ),
        ],
      ),
    );
  }
}
