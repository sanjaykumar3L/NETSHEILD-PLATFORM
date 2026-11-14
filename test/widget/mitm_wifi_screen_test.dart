import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/providers/mitm_wifi_provider.dart';
import 'package:capstone/ui/screens/mitm_wifi_screen.dart';

import 'test_helpers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    TestHelpers.setupMockPlatformChannel();
  });

  tearDown(() {
    TestHelpers.tearDownMockPlatformChannel();
  });

  group('Option A MitmWifiScreen Widget Tests (§5.2)', () {
    testWidgets('renders BadSSL Prober and Wi-Fi Deauth sections with initial controls', (tester) async {
      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const MitmWifiScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('TLS Interception (BadSSL Guard)'), findsOneWidget);
      expect(find.text('PER-DOMAIN PROBE RESULTS'), findsOneWidget);
      expect(find.text('Run Live TLS Probe'), findsOneWidget);
      expect(find.text('802.11 DISCONNECT MONITOR'), findsOneWidget);
      expect(find.text('Supplicant Sentry'), findsOneWidget);
      expect(find.byType(Switch), findsOneWidget);
    });

    testWidgets('tapping Run Live TLS Probe executes canary handshakes and displays BLOCKED (PASSED) results', (tester) async {
      final mitmWifi = MitmWifiProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          mitmWifi: mitmWifi,
          child: const MitmWifiScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Trigger TLS canary probe
      await tester.tap(find.text('Run Live TLS Probe'));
      await tester.pumpAndSettle();

      expect(find.text('https://self-signed.badssl.com'), findsOneWidget);
      expect(find.text('https://untrusted-root.badssl.com'), findsOneWidget);
      expect(find.text('BLOCKED (PASSED)'), findsNWidgets(2));
    });

    testWidgets('displays INTERCEPTED (FAILED) status when untrusted certificate handshake succeeds', (tester) async {
      TestHelpers.setupMockPlatformChannel(simulateMitmProxy: true);
      final mitmWifi = MitmWifiProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          mitmWifi: mitmWifi,
          child: const MitmWifiScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Run probe under active rogue CA injection
      await tester.tap(find.text('Run Live TLS Probe'));
      await tester.pumpAndSettle();

      expect(find.text('INTERCEPTED (FAILED)'), findsNWidgets(2));
    });

    testWidgets('toggling deauth switch starts native supplicant monitor', (tester) async {
      final mitmWifi = MitmWifiProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          mitmWifi: mitmWifi,
          child: const MitmWifiScreen(),
        ),
      );
      await tester.pumpAndSettle();

      final switchFinder = find.byType(Switch);
      expect(switchFinder, findsOneWidget);

      // Toggle switch to active
      await tester.tap(switchFinder);
      await tester.pumpAndSettle();

      expect(mitmWifi.isDeauthMonitoring, isTrue);
    });

    testWidgets('displays warning banner when rapid 802.11 deauthentication flood occurs', (tester) async {
      final mitmWifi = MitmWifiProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          mitmWifi: mitmWifi,
          child: const MitmWifiScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Simulate deauth flood breach (>= 3 drops in 60s)
      mitmWifi.injectDeauthFloodAlert(disconnectCount: 5);
      await tester.pumpAndSettle();

      expect(
        find.textContaining('Rapid disconnects detected'),
        findsOneWidget,
      );
    });
  });
}
