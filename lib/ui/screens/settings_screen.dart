import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../../core/constants/security_constants.dart';
import '../../core/theme/app_theme.dart';
import '../../services/platform_channels.dart';
import 'limitations_screen.dart';
import 'history_screen.dart';

/// SettingsScreen provides per-detector toggles, battery optimization management,
/// and honest system limitations links as specified in Section 6.2.
class SettingsScreen extends StatefulWidget {
  final PlatformChannelsService? platformChannels;

  const SettingsScreen({
    super.key,
    this.platformChannels,
  });

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  late final PlatformChannelsService _channels;
  static const _firewallChannel = MethodChannel('com.netshield.defense/security_channel');
  Timer? _firewallTimer;
  Map<Object?, Object?> _firewall = const {'state': 'Stopped', 'details': 'Firewall is off.'};
  bool _firewallBusy = false;

  Future<void> _refreshFirewall() async {
    try {
      final status = await _firewallChannel.invokeMapMethod<Object?, Object?>('getLocalFirewallStatus');
      if (mounted && status != null) setState(() => _firewall = status);
    } catch (_) {
      if (mounted) setState(() => _firewall = {'state': 'Unavailable', 'details': 'Could not read firewall status.'});
    }
  }

  Future<void> _changeFirewall(bool enabled) async {
    setState(() => _firewallBusy = true);
    try {
      await _firewallChannel.invokeMethod<void>(enabled ? 'startLocalFirewall' : 'stopLocalFirewall');
      await _refreshFirewall();
    } on PlatformException catch (e) {
      if (mounted) setState(() => _firewall = {'state': 'Unavailable', 'details': e.message ?? 'Could not start firewall.'});
    } finally {
      if (mounted) setState(() => _firewallBusy = false);
    }
  }

  @override
  void dispose() {
    _firewallTimer?.cancel();
    super.dispose();
  }


  bool _isIgnoringBattery = false;
  bool _isLoadingBattery = true;

  // 6 detectors from Section 3.3
  final Map<String, bool> _detectorToggles = {
    'Device identity': true,
    'Connection encryption': true,
    'DNS integrity': true,
    'Network identity': true,
    'Direct probe watch': true,
    'Connection stability': true,
  };

  @override
  void initState() {
    super.initState();
    _channels = widget.platformChannels ?? PlatformChannelsService();
    _loadInitialState();
    _refreshFirewall();
    _firewallTimer = Timer.periodic(const Duration(seconds: 2), (_) => _refreshFirewall());
  }

  Future<void> _loadInitialState() async {
    try {
      final ignoring = await _channels.isIgnoringBatteryOptimizations();
      if (mounted) {
        setState(() {
          _isIgnoringBattery = ignoring;
          _isLoadingBattery = false;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() => _isLoadingBattery = false);
      }
    }
  }

  Future<void> _toggleDetector(String displayName, bool value) async {
    setState(() {
      _detectorToggles[displayName] = value;
    });

    // Send canonical detector ID to native DetectorSweepCoordinator via platform channel
    final canonicalId = SecurityConstants.detectorDisplayToId[displayName] ?? displayName;
    try {
      await _channels.setDetectorEnabled(canonicalId, value);
    } catch (_) {}
  }

  Future<void> _requestBatteryExemption() async {
    try {
      await _channels.requestBatteryExemption(forcePrompt: true);
      final updated = await _channels.isIgnoringBatteryOptimizations();
      if (mounted) {
        setState(() {
          _isIgnoringBattery = updated;
        });
      }
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      appBar: AppBar(
        backgroundColor: NetShieldColors.surfaceCard,
        elevation: 0,
        title: const Text(
          'Settings',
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
          SwitchListTile(
            title: const Text('Block nearby Wi-Fi devices'),
            subtitle: Text(
              _firewall['state'].toString() + ': ' + _firewall['details'].toString() +
              '\nDropped packets: ' + (_firewall['blockedPackets'] ?? 0).toString() +
              '\nLast destination: ' + (_firewall['lastDestination'] ?? '').toString() +
              '\nUses Android VPN. Router, DNS and this phone are excluded.',
            ),
            value: _firewall['state'] == 'Active',
            onChanged: _firewallBusy ? null : _changeFirewall,
          ),
          const SizedBox(height: 24),
          // Section 1: Per-Detector Sweep Controls
          const Text(
            'ACTIVE SECURITY DETECTORS',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textSecondary,
              letterSpacing: 0.5,
            ),
          ),
          const SizedBox(height: 8),
          Container(
            decoration: BoxDecoration(
              color: NetShieldColors.surfaceCard,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: NetShieldColors.borderNeutral),
            ),
            child: Column(
              children: [
                _buildToggleRow(
                  title: 'Device identity',
                  subtitle: 'ArpScanner subnet analysis & duplicate MAC collision defense',
                  keyName: 'Device identity',
                ),
                const Divider(height: 1, color: NetShieldColors.borderNeutral),
                _buildToggleRow(
                  title: 'Connection encryption',
                  subtitle: 'BadSslProber TLS rogue certificate canary handshakes',
                  keyName: 'Connection encryption',
                ),
                const Divider(height: 1, color: NetShieldColors.borderNeutral),
                _buildToggleRow(
                  title: 'DNS integrity',
                  subtitle: "This check contacts Cloudflare and Google's DNS services.",
                  keyName: 'DNS integrity',
                ),
                const Divider(height: 1, color: NetShieldColors.borderNeutral),
                _buildToggleRow(
                  title: 'Network identity',
                  subtitle: 'EvilTwin baseline BSSID & encryption capability sentry',
                  keyName: 'Network identity',
                ),
                const Divider(height: 1, color: NetShieldColors.borderNeutral),
                _buildToggleRow(
                  title: 'Direct probe watch',
                  subtitle: 'PortCanary background honeypot trap on port 5555/8080',
                  keyName: 'Direct probe watch',
                ),
                const Divider(height: 1, color: NetShieldColors.borderNeutral),
                _buildToggleRow(
                  title: 'Connection stability',
                  subtitle: 'WifiDisconnect rapid disconnect pattern anomaly monitoring',
                  keyName: 'Connection stability',
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),

          // Section 2: Battery Optimization Management (§6.2)
          const Text(
            'BACKGROUND EXECUTION & RELIABILITY',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textSecondary,
              letterSpacing: 0.5,
            ),
          ),
          const SizedBox(height: 8),
          _buildBatteryCard(),
          const SizedBox(height: 24),

          // Section 3: Navigation Links
          const Text(
            'SYSTEM & AUDIT',
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              color: NetShieldColors.textSecondary,
              letterSpacing: 0.5,
            ),
          ),
          const SizedBox(height: 8),
          Material(
            color: NetShieldColors.surfaceCard,
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(14),
              side: const BorderSide(color: NetShieldColors.borderNeutral),
            ),
            child: Column(
              children: [
                ListTile(
                  onTap: () {
                    Navigator.of(context).push(
                      MaterialPageRoute(builder: (_) => const HistoryScreen()),
                    );
                  },
                  leading: const Icon(Icons.history_rounded, color: NetShieldColors.textPrimary, size: 20),
                  title: const Text(
                    'Incident Timeline & History',
                    style: TextStyle(fontSize: 14, fontWeight: FontWeight.w600, color: NetShieldColors.textPrimary),
                  ),
                  trailing: const Icon(Icons.chevron_right_rounded, color: NetShieldColors.textMuted),
                ),
                const Divider(height: 1, color: NetShieldColors.borderNeutral),
                ListTile(
                  onTap: () {
                    Navigator.of(context).push(
                      MaterialPageRoute(builder: (_) => const LimitationsScreen()),
                    );
                  },
                  leading: const Icon(Icons.menu_book_rounded, color: NetShieldColors.textPrimary, size: 20),
                  title: const Text(
                    'Architectural Limitations & Scope',
                    style: TextStyle(fontSize: 14, fontWeight: FontWeight.w600, color: NetShieldColors.textPrimary),
                  ),
                  trailing: const Icon(Icons.chevron_right_rounded, color: NetShieldColors.textMuted),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildToggleRow({
    required String title,
    required String subtitle,
    required String keyName,
  }) {
    final isEnabled = _detectorToggles[keyName] ?? true;

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: NetShieldColors.textPrimary,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  subtitle,
                  style: const TextStyle(
                    fontSize: 12,
                    color: NetShieldColors.textSecondary,
                  ),
                ),
              ],
            ),
          ),
          Switch(
            value: isEnabled,
            onChanged: (val) => _toggleDetector(keyName, val),
            activeColor: NetShieldColors.textPrimary,
            activeTrackColor: NetShieldColors.accentTeal.withValues(alpha: 0.5),
          ),
        ],
      ),
    );
  }

  Widget _buildBatteryCard() {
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
                  color: _isIgnoringBattery ? NetShieldColors.trustedBg : NetShieldColors.cautionBg,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Icon(
                  _isIgnoringBattery ? Icons.battery_charging_full_rounded : Icons.battery_alert_rounded,
                  color: _isIgnoringBattery ? NetShieldColors.trustedText : NetShieldColors.cautionText,
                  size: 20,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      _isIgnoringBattery ? 'Unrestricted Background Defense' : 'Standard Battery Management',
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w700,
                        color: NetShieldColors.textPrimary,
                      ),
                    ),
                    Text(
                      _isIgnoringBattery
                          ? 'Background guard is fully protected against OS termination.'
                          : 'Android may throttle background scans when screen is locked.',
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
          if (!_isIgnoringBattery) ...[
            const SizedBox(height: 14),
            SizedBox(
              width: double.infinity,
              child: ElevatedButton(
                onPressed: _isLoadingBattery ? null : _requestBatteryExemption,
                style: ElevatedButton.styleFrom(
                  backgroundColor: NetShieldColors.textPrimary,
                  foregroundColor: Colors.white,
                  elevation: 0,
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                  padding: const EdgeInsets.symmetric(vertical: 12),
                ),
                child: const Text('Request Unrestricted Execution'),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
