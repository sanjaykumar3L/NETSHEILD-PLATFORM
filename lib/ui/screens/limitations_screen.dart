import 'package:flutter/material.dart';
import '../../core/theme/app_theme.dart';

/// LimitationsScreen renders the static honesty page specified in Section 6.4.
/// Maps each architectural and operating system boundary to its finding ID (Finding M15).
class LimitationsScreen extends StatelessWidget {
  const LimitationsScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      appBar: AppBar(
        backgroundColor: NetShieldColors.surfaceCard,
        elevation: 0,
        title: const Text(
          'System Limitations',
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
          _buildInfoBanner(),
          const SizedBox(height: 20),
          _buildLimitationCard(
            title: 'Layer-2 ARP Visibility Limits (Finding C5 / C8)',
            description:
                'On Android 10+ (API 29+), /proc/net/arp access is restricted by SELinux and unprivileged applications cannot directly read the kernel ARP table. When fewer than 2 physical MAC addresses can be resolved, ArpScanner honestly reports COULD_NOT_RUN rather than claiming the network is safe or attempting speculative collision analysis.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Wi-Fi Disconnect Anomaly Heuristic (Finding R5 / M14)',
            description:
                'WifiDisconnect findings are a disconnect-pattern heuristic (evaluating 3+ disconnects within a 60-second window while RSSI >= -65 dBm), not genuine 802.11 frame-level management packet detection (which unrooted Android cannot capture). It counts OS-level link drops and cannot distinguish genuine deauth floods from router reboots or AP channel hops.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Canary Probe Target Scope (Finding R1 / M14)',
            description:
                'PortCanary only detects an attacker who specifically targets and transmits inbound TCP SYN packets to this device’s listening decoy ports (5555 or 8080). Passive subnet packet sniffing or lateral movement between third-party peers bypasses honeypot traps.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'TLS Interception & Root CA Scope (Finding C6)',
            description:
                'BadSslProber audits AndroidCAStore for user-installed trust anchors and tests canary TLS handshakes against known-broken endpoints. It detects system-wide user CA interception proxies, but cannot inspect or detect per-app certificate pinning bypasses in other applications without a VPN TUN interface.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'DNS Cross-Validation & CDN Anycast Variance (Finding C7)',
            description:
                'DnsIntegrity cross-validates local DNS responses against multi-provider DoH endpoints (Cloudflare and Google). It detects local RFC 1918 bogon injection and CGNAT hijacking; legitimate disjoint public IP sets caused by geo-distributed CDN Anycast routing are classified as CLEAR.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Unprivileged Wi-Fi Disconnection (Finding H8)',
            description:
                'On Android 10+ (API 29+), unprivileged applications cannot programmatically disable Wi-Fi (WifiManager.setWifiEnabled is deprecated and restricted). NetShield executes best-effort API disconnection and directs the user immediately to system Wi-Fi Settings for one-tap manual network severance.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Background Full-Screen Alert Delivery (Finding C9)',
            description:
                'Android 10+ blocks background activity launches (applicationContext.startActivity is silently dropped). NetShield routes lock-screen intrusion alerts through NotificationCompat.Builder.setFullScreenIntent. On Android 14+ (API 34+), the app requires explicit USE_FULL_SCREEN_INTENT user permission via system settings.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Forensic Ledger TOFU Trust & Metadata Envelope (Finding C4 / M5)',
            description:
                'The forensic ledger guarantees hash chain continuity and ECDSA non-repudiation anchored to AndroidKeyStore. External verification via verify.py relies on Trust-On-First-Use (TOFU) for the embedded public key unless pinned out-of-band. Finding M5 seals the entire report envelope with a top-level report_signature preventing metadata tampering.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Cold-Start Threat Feed Reconstruction (Finding M8)',
            description:
                'In-memory threat feeds are volatile. On application cold start, NetShield reconstructs the active threat feed and historical posture directly from the immutable cryptographic ledger blocks loaded from native persistent disk storage (LedgerPersistenceManager).',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'In-Memory Threat Feed Bounds (Finding M8)',
            description:
                'The active threat feed is capped at 100 in-memory entries to prevent memory exhaustion. It is NOT the source of truth — the persistent cryptographic ledger is authoritative. On cold start, the feed is reconstructed from the ledger.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Port Canary Port Availability (Finding R1)',
            description:
                'Port Canary requires TCP port 5555 or 8080 to be free. If either port is already bound (e.g. wireless ADB is active), the canary listener cannot start and reports STOPPED. NetShield does not automatically fall back to a different port. Disable wireless debugging or other port bindings for canary protection to function.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Network Baseline Persistence Scope (Finding M11)',
            description:
                'Network baseline persistence is verified across NetworkBaselineManager instances sharing an in-memory SharedPreferences cache. Process-restart persistence requires on-device verification.',
          ),
          const SizedBox(height: 12),
          _buildLimitationCard(
            title: 'Manufacturer Battery Optimization Policies (Finding R6)',
            description:
                'Continuous background monitoring by GuardService (specialUse FGS) depends on device manufacturer battery killers (e.g. Samsung One UI, Xiaomi HyperOS). Users must explicitly grant Battery Optimization Exemption (REQUEST_IGNORE_BATTERY_OPTIMIZATIONS) for uninterrupted background protection.',
          ),
          const SizedBox(height: 28),
          Center(
            child: Text(
              'NetShield Architectural Honesty & Safety Guarantee',
              style: TextStyle(
                fontSize: 12,
                color: NetShieldColors.textMuted,
                fontWeight: FontWeight.w500,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildInfoBanner() {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: NetShieldColors.surfaceCard,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: NetShieldColors.borderNeutral),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: NetShieldColors.accentTeal.withValues(alpha: 0.15),
              borderRadius: BorderRadius.circular(8),
            ),
            child: const Icon(
              Icons.info_outline_rounded,
              color: NetShieldColors.textPrimary,
              size: 20,
            ),
          ),
          const SizedBox(width: 14),
          const Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Scope & Operational Truth',
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w700,
                    color: NetShieldColors.textPrimary,
                  ),
                ),
                SizedBox(height: 4),
                Text(
                  'To prevent false senses of security, NetShield explicitly documents its physical, technical, and operating system boundaries.',
                  style: TextStyle(
                    fontSize: 13,
                    color: NetShieldColors.textSecondary,
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildLimitationCard({required String title, required String description}) {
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
          Text(
            title,
            style: const TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textPrimary,
            ),
          ),
          const SizedBox(height: 6),
          Text(
            description,
            style: const TextStyle(
              fontSize: 13,
              color: NetShieldColors.textSecondary,
              height: 1.45,
            ),
          ),
        ],
      ),
    );
  }
}
