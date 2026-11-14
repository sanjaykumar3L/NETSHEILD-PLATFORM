import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/providers/network_scanner_provider.dart';
import 'package:capstone/ui/screens/network_scanner_screen.dart';

import 'test_helpers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    TestHelpers.setupMockPlatformChannel();
  });

  tearDown(() {
    TestHelpers.tearDownMockPlatformChannel();
  });

  group('Option A NetworkScannerScreen Widget Tests (§5.1)', () {
    testWidgets('renders Device Identity title, unassessed gateway hero, and Scan Subnet button', (tester) async {
      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const NetworkScannerScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Device Identity (ARP Guard)'), findsOneWidget);
      expect(find.text('ARP check unavailable'), findsOneWidget);
      expect(find.text('Scan Subnet Now'), findsOneWidget);
      expect(find.text('DISCOVERED HOSTS'), findsOneWidget);
      expect(find.textContaining('Tap "Scan Subnet Now" to sweep'), findsOneWidget);
    });

    testWidgets('tapping Scan Subnet button executes sweep and renders discovered hosts', (tester) async {
      final scanner = NetworkScannerProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          networkScanner: scanner,
          child: const NetworkScannerScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Trigger subnet scan
      await tester.tap(find.text('Scan Subnet Now'));
      await tester.pumpAndSettle();

      expect(find.text('3 found'), findsOneWidget);
      expect(find.text('192.168.1.1'), findsOneWidget);
      expect(find.text('GATEWAY'), findsOneWidget);
      expect(find.textContaining('Apple, Inc.'), findsOneWidget);
      expect(find.textContaining('Raspberry Pi Foundation'), findsOneWidget);
    });

    testWidgets('prominently updates hero card when live ARP spoofing is detected', (tester) async {
      TestHelpers.setupMockPlatformChannel(simulateArpSpoof: true);
      final scanner = NetworkScannerProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          networkScanner: scanner,
          child: const NetworkScannerScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Trigger scan under simulated ARP spoofing attack
      await tester.tap(find.text('Scan Subnet Now'));
      await tester.pumpAndSettle();

      expect(find.text('Active ARP Spoofing Attack!'), findsOneWidget);
      expect(find.textContaining('b4:fb:e4:aa:bb:cc'), findsWidgets);
      expect(find.text('ROGUE MAC'), findsWidgets);
    });
  });
}
