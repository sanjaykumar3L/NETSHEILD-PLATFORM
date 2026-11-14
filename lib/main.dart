import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import 'package:capstone/core/theme/app_theme.dart';
import 'package:capstone/providers/threat_center_provider.dart';
import 'package:capstone/providers/port_canary_provider.dart';
import 'package:capstone/providers/network_scanner_provider.dart';
import 'package:capstone/providers/mitm_wifi_provider.dart';
import 'package:capstone/providers/forensics_provider.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';
import 'package:capstone/ui/screens/dashboard_screen.dart';
import 'package:capstone/ui/screens/network_scanner_screen.dart';
import 'package:capstone/ui/screens/forensic_screen.dart';
import 'package:capstone/ui/screens/settings_screen.dart';

/// Entrypoint for the NetShield mobile cyber-defense and cryptographic forensics suite.
void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  final platformChannels = PlatformChannelsService();
  final cryptoLedger = CryptoLedgerService();

  // Bootstrap cryptographic chain and hardware KeyStore key
  await cryptoLedger.initializeGenesis();
  await cryptoLedger.syncPublicKeyFromNative();

  runApp(
    NetShieldApp(
      platformChannels: platformChannels,
      cryptoLedger: cryptoLedger,
    ),
  );
}

/// Root application widget configuring cyber Material 3 theme and root MultiProvider.
class NetShieldApp extends StatelessWidget {
  final PlatformChannelsService? platformChannels;
  final CryptoLedgerService? cryptoLedger;

  const NetShieldApp({
    super.key,
    this.platformChannels,
    this.cryptoLedger,
  });

  @override
  Widget build(BuildContext context) {
    final channels = platformChannels ?? PlatformChannelsService();
    final ledger = cryptoLedger ?? CryptoLedgerService();

    return MultiProvider(
      providers: [
        Provider<PlatformChannelsService>.value(value: channels),
        Provider<CryptoLedgerService>.value(value: ledger),
        ChangeNotifierProvider<ThreatCenterProvider>(
          create: (_) {
            final provider = ThreatCenterProvider(
              platformChannels: channels,
              ledgerService: ledger,
            );
            provider.initialize();
            return provider;
          },
        ),
        ChangeNotifierProvider<PortCanaryProvider>(
          create: (_) => PortCanaryProvider(
            platformChannels: channels,
          ),
        ),
        ChangeNotifierProvider<NetworkScannerProvider>(
          create: (_) => NetworkScannerProvider(
            platformChannels: channels,
          ),
        ),
        ChangeNotifierProvider<MitmWifiProvider>(
          create: (_) => MitmWifiProvider(
            platformChannels: channels,
          ),
        ),
        ChangeNotifierProvider<ForensicsProvider>(
          create: (_) {
            final provider = ForensicsProvider(
              ledgerService: ledger,
            );
            provider.initialize();
            return provider;
          },
        ),
      ],
      child: MaterialApp(
        title: 'NetShield Cyber Defense',
        debugShowCheckedModeBanner: false,
        theme: AppTheme.darkTheme,
        home: const MainShellNavigationScreen(),
      ),
    );
  }
}

/// Main application shell hosting the 4 top-level destinations (Section 3.1):
/// Status (Dashboard), Network (Scanner), Evidence (Forensics), Settings.
class MainShellNavigationScreen extends StatefulWidget {
  const MainShellNavigationScreen({super.key});

  @override
  State<MainShellNavigationScreen> createState() => _MainShellNavigationScreenState();
}

class _MainShellNavigationScreenState extends State<MainShellNavigationScreen> {
  int _currentIndex = 0;

  final List<Widget> _screens = const [
    DashboardScreen(),
    NetworkScannerScreen(),
    ForensicScreen(),
    SettingsScreen(),
  ];

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: NetShieldColors.bgBase,
      body: IndexedStack(
        index: _currentIndex,
        children: _screens,
      ),
      bottomNavigationBar: Container(
        decoration: const BoxDecoration(
          color: NetShieldColors.surfaceCard,
          border: Border(
            top: BorderSide(color: NetShieldColors.borderNeutral, width: 1.0),
          ),
        ),
        child: SafeArea(
          child: SizedBox(
            height: 60,
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceAround,
              children: [
                _buildNavItem(0, Icons.shield_outlined, 'Status'),
                _buildNavItem(1, Icons.radar_outlined, 'Network'),
                _buildNavItem(2, Icons.folder_outlined, 'Evidence'),
                _buildNavItem(3, Icons.settings_outlined, 'Settings'),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildNavItem(int index, IconData icon, String label) {
    final isSelected = _currentIndex == index;
    final color = isSelected ? NetShieldColors.textPrimary : NetShieldColors.textMuted;

    return Expanded(
      child: InkWell(
        onTap: () {
          setState(() {
            _currentIndex = index;
          });
        },
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(icon, size: 24, color: color),
            const SizedBox(height: 3),
            Text(
              label,
              style: TextStyle(
                fontSize: 11,
                fontWeight: isSelected ? FontWeight.w600 : FontWeight.w500,
                color: color,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
