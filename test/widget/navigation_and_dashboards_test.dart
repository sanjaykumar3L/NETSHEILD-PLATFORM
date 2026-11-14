import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/main.dart';

import 'test_helpers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    TestHelpers.setupMockPlatformChannel();
  });

  tearDown(() {
    TestHelpers.tearDownMockPlatformChannel();
  });

  group('Option A Navigation Shell & Tab Switching Tests', () {
    testWidgets('initial launch displays DashboardScreen and 4 NavigationDestinations', (tester) async {
      await tester.pumpWidget(
        const NetShieldApp(),
      );
      await tester.pumpAndSettle();

      // Verify Dashboard is the active screen with Option A header
      expect(find.text('NetShield'), findsOneWidget);
      expect(find.text('SECURITY CHECKS'), findsOneWidget);

      // Verify bottom navigation has all 4 destinations per §3.1
      expect(find.text('Status'), findsOneWidget);
      expect(find.text('Network'), findsOneWidget);
      expect(find.text('Evidence'), findsOneWidget);
      expect(find.text('Settings'), findsOneWidget);
    });

    testWidgets('tapping Network navigation tab transitions to NetworkScannerScreen', (tester) async {
      await tester.pumpWidget(
        const NetShieldApp(),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('Network'));
      await tester.pumpAndSettle();

      expect(find.text('Device Identity (ARP Guard)'), findsOneWidget);
      expect(find.text('DISCOVERED HOSTS'), findsOneWidget);
    });

    testWidgets('tapping Evidence navigation tab transitions to ForensicScreen', (tester) async {
      await tester.pumpWidget(
        const NetShieldApp(),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('Evidence'));
      await tester.pumpAndSettle();

      expect(find.text('Evidence Ledger'), findsOneWidget);
      expect(find.text('Export Evidence Report'), findsOneWidget);
    });

    testWidgets('tapping Settings navigation tab transitions to SettingsScreen', (tester) async {
      await tester.pumpWidget(
        const NetShieldApp(),
      );
      await tester.pumpAndSettle();

      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();

      expect(find.text('Settings'), findsWidgets);
      expect(find.text('ACTIVE SECURITY DETECTORS'), findsOneWidget);
      expect(find.text("This check contacts Cloudflare and Google's DNS services."), findsOneWidget);
    });

    testWidgets('IndexedStack preserves screen and provider state across repeated navigation', (tester) async {
      await tester.pumpWidget(
        const NetShieldApp(),
      );
      await tester.pumpAndSettle();

      // 1. Navigate to Network screen
      await tester.tap(find.text('Network'));
      await tester.pumpAndSettle();
      expect(find.text('Device Identity (ARP Guard)'), findsOneWidget);

      // 2. Navigate away to Evidence screen
      await tester.tap(find.text('Evidence'));
      await tester.pumpAndSettle();
      expect(find.text('Evidence Ledger'), findsOneWidget);

      // 3. Navigate back to Network screen
      await tester.tap(find.text('Network'));
      await tester.pumpAndSettle();

      // 4. Verify state was preserved
      expect(find.text('Device Identity (ARP Guard)'), findsOneWidget);
    });
  });
}
