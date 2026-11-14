import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/providers/port_canary_provider.dart';
import 'package:capstone/ui/screens/port_canary_screen.dart';

import 'test_helpers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    TestHelpers.setupMockPlatformChannel();
  });

  tearDown(() {
    TestHelpers.tearDownMockPlatformChannel();
  });

  group('Option A PortCanaryScreen Widget Tests (§5.3)', () {
    testWidgets('renders Port Canary title, neutral idle hero, and decoy port chips', (tester) async {
      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const PortCanaryScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Hostile Port Probes (Canary)'), findsOneWidget);
      expect(find.text('Canary Disarmed'), findsOneWidget);
      expect(find.text('Port 5555 (ADB)'), findsOneWidget);
      expect(find.text('Port 8080 (HTTP)'), findsOneWidget);
      expect(find.text('Arm Port Canary (Port 5555)'), findsOneWidget);
    });

    testWidgets('allows switching decoy port between 5555 and 8080 when disarmed', (tester) async {
      final canary = PortCanaryProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          portCanary: canary,
          child: const PortCanaryScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Switch to 8080
      await tester.tap(find.text('Port 8080 (HTTP)'));
      await tester.pumpAndSettle();

      expect(canary.selectedPort, equals(8080));
      expect(find.text('Arm Port Canary (Port 8080)'), findsOneWidget);
    });

    testWidgets('tapping ARM button starts native ServerSocket and updates status to neutral listening', (tester) async {
      final canary = PortCanaryProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          portCanary: canary,
          child: const PortCanaryScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Tap ARM button
      await tester.tap(find.text('Arm Port Canary (Port 5555)'));
      await tester.pumpAndSettle();

      expect(canary.isListening, isTrue);
      expect(find.text('Canary Armed & Listening'), findsOneWidget);
      expect(find.text('Disarm Port Canary'), findsOneWidget);
    });

    testWidgets('displays intercepted probe log with CONFIRMED PROBE pill when probe occurs', (tester) async {
      final canary = PortCanaryProvider();
      final probe = TestHelpers.createSampleThreatEvent(
        type: SecurityConstants.eventPortCanaryProbe,
        severity: SecurityConstants.severityHigh,
        payload: {
          'attackerIp': '192.168.1.155',
          'attackerPort': 44332,
          'targetPort': 5555,
        },
      );

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          portCanary: canary,
          child: const PortCanaryScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Simulate trapped probe
      canary.recordProbeEvent(probe);
      await tester.pumpAndSettle();

      expect(find.text('1 intercepted'), findsOneWidget);
      expect(find.text('CONFIRMED PROBE'), findsOneWidget);
      expect(find.text('192.168.1.155'), findsOneWidget);
    });

    testWidgets('displays empty state information when no probes have been trapped', (tester) async {
      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const PortCanaryScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('0 intercepted'), findsOneWidget);
      expect(
        find.textContaining('Arm the canary honeypot above'),
        findsOneWidget,
      );
    });
  });
}
