import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/ui/screens/settings_screen.dart';

import 'test_helpers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    TestHelpers.setupMockPlatformChannel();
  });

  tearDown(() {
    TestHelpers.tearDownMockPlatformChannel();
  });

  testWidgets('Background Guard displays the service state after start and stop', (tester) async {
    tester.view.physicalSize = const Size(800, 1800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    var running = false;
    const channel = MethodChannel(SecurityConstants.methodChannelName);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'startGuardService':
          running = true;
        case 'stopGuardService':
          running = false;
      }
      return {'isGuardRunning': running};
    });

    await tester.pumpWidget(TestHelpers.buildTestableWidget(
      child: const SettingsScreen(),
    ));
    await tester.pumpAndSettle();
    expect(find.text('Stopped'), findsOneWidget);

    await tester.tap(find.widgetWithText(TextButton, 'Start'));
    await tester.pumpAndSettle();
    expect(find.text('Running'), findsOneWidget);

    await tester.tap(find.widgetWithText(TextButton, 'Stop'));
    await tester.pumpAndSettle();
    expect(find.text('Stopped'), findsOneWidget);
  });

  group('SettingsScreen Detector Toggle Tests (H2)', () {
    testWidgets('tapping each detector toggle transmits canonical ID to native platform channel', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final toggledDetectors = <String, bool>{};

      const channel = MethodChannel(SecurityConstants.methodChannelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        if (call.method == 'setDetectorEnabled') {
          final detector = call.arguments['detector'] as String;
          final enabled = call.arguments['enabled'] as bool;
          toggledDetectors[detector] = enabled;
          return {'success': true};
        }
        if (call.method == 'isIgnoringBatteryOptimizations') {
          return {'isIgnoring': true};
        }
        return null;
      });

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const SettingsScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Find all switches on SettingsScreen
      final switchFinders = find.byType(Switch);
      expect(switchFinders, findsNWidgets(6));

      // Tap the first switch (Device identity -> ArpScanner)
      await tester.tap(switchFinders.at(0));
      await tester.pumpAndSettle();
      expect(toggledDetectors[SecurityConstants.detectorArpScanner], false);

      // Tap the second switch (Connection encryption -> BadSslProber)
      await tester.tap(switchFinders.at(1));
      await tester.pumpAndSettle();
      expect(toggledDetectors[SecurityConstants.detectorBadSslProber], false);

      // Tap the third switch (DNS integrity -> DnsIntegrity)
      await tester.tap(switchFinders.at(2));
      await tester.pumpAndSettle();
      expect(toggledDetectors[SecurityConstants.detectorDnsIntegrity], false);

      // Tap the fourth switch (Network identity -> EvilTwin)
      await tester.tap(switchFinders.at(3));
      await tester.pumpAndSettle();
      expect(toggledDetectors[SecurityConstants.detectorEvilTwin], false);

      // Tap the fifth switch (Direct probe watch -> PortCanary)
      await tester.tap(switchFinders.at(4));
      await tester.pumpAndSettle();
      expect(toggledDetectors[SecurityConstants.detectorPortCanary], false);

      // Tap the sixth switch (Connection stability -> WifiDisconnect)
      await tester.tap(switchFinders.at(5));
      await tester.pumpAndSettle();
      expect(toggledDetectors[SecurityConstants.detectorWifiDisconnect], false);

      // Verify none of the keys were the raw display strings
      expect(toggledDetectors.containsKey('Device identity'), false);
      expect(toggledDetectors.containsKey('Connection encryption'), false);
      expect(toggledDetectors.containsKey('DNS integrity'), false);
      expect(toggledDetectors.containsKey('Network identity'), false);
      expect(toggledDetectors.containsKey('Direct probe watch'), false);
      expect(toggledDetectors.containsKey('Connection stability'), false);
    });
  });
}

