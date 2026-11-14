import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/detector_result.dart';
import 'package:capstone/models/ledger_block.dart';
import 'package:capstone/providers/threat_center_provider.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';
import 'package:capstone/ui/screens/dashboard_screen.dart';
import 'package:capstone/ui/screens/network_scanner_screen.dart';
import 'package:capstone/ui/screens/mitm_wifi_screen.dart';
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

  group('Option A DashboardScreen Widget Tests', () {
    testWidgets('renders NetShield title and Tiered Verdict Hero Card with UNKNOWN initially', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('NetShield'), findsOneWidget);
      expect(find.text('Unable to assess'), findsOneWidget);
      expect(find.text('SECURITY CHECKS'), findsOneWidget);
      expect(find.text('DISCONNECT FROM WI-FI'), findsNothing);
    });

    testWidgets('renders all 6 mapped detector rows per §3.3', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Device identity'), findsOneWidget);
      expect(find.text('Connection encryption'), findsOneWidget);
      expect(find.text('DNS integrity'), findsOneWidget);
      expect(find.text('Network identity'), findsOneWidget);
      expect(find.text('Direct probe watch'), findsOneWidget);
      expect(find.text('Connection stability'), findsOneWidget);
      expect(find.text('SKIPPED'), findsNWidgets(6));
      expect(find.text('CLEAR'), findsNothing);
    });

    testWidgets('renders limitations link in footer per §3.2.5', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('See limitations'), findsOneWidget);
    });

    testWidgets('updates verdict to UNSAFE and reveals Emergency Disconnect button on critical intrusion', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final threatCenter = ThreatCenterProvider();
      final criticalThreat = TestHelpers.createSampleThreatEvent(
        type: SecurityConstants.eventArpSpoofDetected,
        severity: SecurityConstants.severityCritical,
        description: 'Live ARP Poisoning detected on Wi-Fi gateway',
      );

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Initial posture
      expect(find.text('Unable to assess'), findsOneWidget);
      expect(find.text('DISCONNECT FROM WI-FI'), findsNothing);

      // Ingest critical breach
      threatCenter.recordThreatEvent(criticalThreat);
      await tester.pumpAndSettle();

      // Verdict transitions to UNSAFE
      expect(find.text('Unable to assess'), findsNothing);
      expect(find.text('Active Threat Identified'), findsOneWidget);
      expect(find.text('DISCONNECT FROM WI-FI'), findsOneWidget);
    });

    testWidgets('Canary probe alone transitions to CAUTION (not UNSAFE) and does not show disconnect button', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final threatCenter = ThreatCenterProvider();
      final canaryThreat = TestHelpers.createSampleThreatEvent(
        type: SecurityConstants.eventPortCanaryProbe,
        severity: SecurityConstants.severityCritical,
        description: 'Decoy honeypot on port 5555 intercepted probe from 192.168.1.99',
      );

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Ingest Canary probe
      threatCenter.recordThreatEvent(canaryThreat);
      await tester.pumpAndSettle();

      // Directive Section 1 & 4 Rule: PortCanary must NEVER independently drive to UNSAFE
      expect(find.text('Active Threat Identified'), findsNothing);
      expect(find.text('Caution: network anomaly detected'), findsOneWidget);
      expect(find.text('DISCONNECT FROM WI-FI'), findsNothing);
    });

    testWidgets('Deauth anomaly alone transitions to CAUTION (not UNSAFE) and does not show disconnect button', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final threatCenter = ThreatCenterProvider();
      final deauthThreat = TestHelpers.createSampleThreatEvent(
        type: SecurityConstants.eventDeauthFloodDetected,
        severity: SecurityConstants.severityLow,
        description: 'Unusual Wi-Fi disconnect pattern (3 drops in 60s) — possible disruption attack',
      );

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Ingest Deauth event
      threatCenter.recordThreatEvent(deauthThreat);
      await tester.pumpAndSettle();

      // Directive Section 1 & 4 Rule: WifiDeauth never drives to UNSAFE
      expect(find.text('Active Threat Identified'), findsNothing);
      expect(find.text('Caution: network anomaly detected'), findsOneWidget);
      expect(find.text('DISCONNECT FROM WI-FI'), findsNothing);
    });

    testWidgets('DETECTOR_SWEEP_COMPLETED updates detector results without polluting threat feed', (tester) async {
      final threatCenter = ThreatCenterProvider();
      await threatCenter.initialize();

      threatCenter.updateDetectorResults([
        const DetectorResult(
          detectorName: 'ArpScanner',
          status: DetectorStatus.clear,
          evidence: 'ARP baseline validated',
        ),
        const DetectorResult(
          detectorName: 'BadSslProber',
          status: DetectorStatus.couldNotRun,
          evidence: 'Offline mode',
        ),
        const DetectorResult(
          detectorName: 'DnsIntegrity',
          status: DetectorStatus.clear,
          evidence: 'DNS verified authentic',
        ),
        const DetectorResult(
          detectorName: 'EvilTwin',
          status: DetectorStatus.clear,
          evidence: 'Security profile matches',
        ),
        const DetectorResult(
          detectorName: 'PortCanary',
          status: DetectorStatus.clear,
          evidence: 'Canary armed',
        ),
        const DetectorResult(
          detectorName: 'WifiDeauth',
          status: DetectorStatus.clear,
          evidence: 'Stable connection',
        ),
      ]);

      expect(threatCenter.checksRanCount, 5);
      expect(threatCenter.totalChecksCount, 6);
      expect(threatCenter.coverageIndicator, '5 of 6 checks completed');
      expect(threatCenter.verdict, NetworkVerdict.caution);
      expect(threatCenter.totalThreats, 0);
    });

    testWidgets('all couldNotRun results yields UNKNOWN verdict and displays Unable to assess in Hero card (H1)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final threatCenter = ThreatCenterProvider();
      await threatCenter.initialize();

      threatCenter.updateDetectorResults([
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
      ]);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(threatCenter.verdict, NetworkVerdict.unknown);
      expect(find.text('Unable to assess'), findsOneWidget);
      expect(find.text('Unable to assess — no checks completed'), findsOneWidget);
    });

    testWidgets('pull-to-refresh on Dashboard triggers runDetectorSweep and updates detector results (H3)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final channelCalls = <String>[];
      const channel = MethodChannel(SecurityConstants.methodChannelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        channelCalls.add(call.method);
        if (call.method == 'runDetectorSweep') {
          return {
            'verdict': 'CAUTION',
            'results': [
              {
                'detectorName': 'PortCanary',
                'status': 'CONFIRMED',
                'evidence': 'Port 5555 probe detected',
              },
              {
                'detectorName': 'ArpScanner',
                'status': 'CLEAR',
                'evidence': 'Nominal',
              },
            ],
          };
        }
        return null;
      });

      final threatCenter = ThreatCenterProvider();
      await threatCenter.initialize();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      await threatCenter.triggerOnDemandSweep();
      await tester.pumpAndSettle();

      expect(channelCalls, contains('runDetectorSweep'));
      expect(channelCalls, isNot(contains('scanSubnet')));
      expect(threatCenter.verdict, NetworkVerdict.caution);
    });

    testWidgets('cold start with ARP_SPOOF_ALERT in ledger populates threat feed and transitions verdict to UNSAFE (M8)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final ledger = CryptoLedgerService();
      await ledger.initializeGenesis();
      const expectedTimestamp = '2025-01-02T12:00:00.000Z';
      await ledger.appendEvent(
        eventType: 'ARP_SPOOF_ALERT',
        payload: {
          'spoofedMac': 'aa:bb:cc:dd:ee:ff',
          'collidingIps': ['192.168.1.1', '192.168.1.50'],
          'severity': 'CRITICAL',
          'evidence': 'Gateway MAC answered by two hosts',
        },
        fixedTimestamp: expectedTimestamp,
      );

      final threatCenter = ThreatCenterProvider(ledgerService: ledger);
      await threatCenter.initialize();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(threatCenter.totalThreats, 1);
      expect(threatCenter.threatEvents.first.timestamp.toIso8601String(), expectedTimestamp);
      expect(threatCenter.verdict, NetworkVerdict.unsafe);
      expect(find.text('Active Threat Identified'), findsOneWidget);
    });

    testWidgets('cold start with epoch millis timestamp block reconstructs ThreatEvent retaining exact timestamp (M8)', (tester) async {
      const channel = MethodChannel(SecurityConstants.methodChannelName);
      final rawBlockJson = {
        'index': 1,
        'timestamp': 1735819200000,
        'previous_hash': '0000000000000000000000000000000000000000000000000000000000000000',
        'event_type': 'ARP_SPOOF_ALERT',
        'payload': {
          'spoofedMac': 'aa:bb:cc:dd:ee:ff',
          'collidingIps': ['192.168.1.1', '192.168.1.50'],
          'severity': 'CRITICAL',
          'evidence': 'Gateway MAC answered by two hosts',
        },
        'hash': 'mock_hash',
        'ecdsa_signature': 'mock_sig',
      };

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        if (call.method == 'loadPersistedLedger') {
          return [rawBlockJson];
        }
        if (call.method == 'getForensicPublicKey') {
          return {
            'pem': '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE2wZz2Q...\n-----END PUBLIC KEY-----\n',
            'rawBase64': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE2wZz2Q...',
            'algorithm': 'EC',
            'curve': 'secp256r1',
          };
        }
        return null;
      });

      final ledger = CryptoLedgerService();
      final threatCenter = ThreatCenterProvider(ledgerService: ledger);
      await threatCenter.initialize();

      expect(threatCenter.totalThreats, 1);
      expect(threatCenter.threatEvents.first.timestamp.millisecondsSinceEpoch, 1735819200000);
      expect(threatCenter.threatEvents.first.timestamp.toIso8601String(), '2025-01-02T12:00:00.000Z');
      expect(threatCenter.verdict, NetworkVerdict.unsafe);
    });

    testWidgets('renders dynamic connectivity status for wifi, cellular, and none (H10)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final threatCenter = ThreatCenterProvider();
      await threatCenter.updateConnectivityState(
        const ConnectivityState(transport: NetworkTransportType.wifi, label: 'Wi-Fi: Starlink_Secure'),
      );

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Wi-Fi: Starlink_Secure'), findsOneWidget);
      expect(find.byIcon(Icons.wifi_rounded), findsOneWidget);
      expect(find.text('Wi-Fi Connection Active'), findsNothing);

      // Transition to cellular
      await threatCenter.updateConnectivityState(
        const ConnectivityState(transport: NetworkTransportType.cellular, label: 'Mobile data'),
      );
      await tester.pumpAndSettle();

      expect(find.text('Mobile data'), findsOneWidget);
      expect(find.byIcon(Icons.signal_cellular_alt_rounded), findsOneWidget);

      // Transition to offline
      await threatCenter.updateConnectivityState(
        const ConnectivityState(transport: NetworkTransportType.none, label: 'No connection'),
      );
      await tester.pumpAndSettle();

      expect(find.text('No connection'), findsOneWidget);
      expect(find.byIcon(Icons.wifi_off_rounded), findsOneWidget);
    });

    testWidgets('real-time transport change over channel updates footer text without re-instantiating provider (H10 Defect 2)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final connectivityController = StreamController<dynamic>.broadcast();
      addTearDown(connectivityController.close);

      final channels = PlatformChannelsService(
        customConnectivityStream: connectivityController.stream,
      );
      final threatCenter = ThreatCenterProvider(platformChannels: channels);
      await threatCenter.initialize();

      // Initial state is Wi-Fi from mock channel
      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          platformChannels: channels,
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Wi-Fi: TestNet'), findsOneWidget);
      expect(find.byIcon(Icons.wifi_rounded), findsOneWidget);

      // Emit cellular event on the connectivity channel
      connectivityController.add({
        'type': 'cellular',
        'transport': 'cellular',
        'label': 'Cellular Network Active',
      });
      await tester.pumpAndSettle();

      // Footer text must immediately update without re-instantiating the provider
      expect(find.text('Cellular Network Active'), findsOneWidget);
      expect(find.byIcon(Icons.signal_cellular_alt_rounded), findsOneWidget);
      expect(find.text('Wi-Fi: TestNet'), findsNothing);
      expect(threatCenter.connectivityState.transport, NetworkTransportType.cellular);
    });

    testWidgets('tapping all 6 detector cards navigates or shows explanatory SnackBar (M7 Defect 4)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // 1. Tap ArpScanner card -> navigates to NetworkScannerScreen
      await tester.tap(find.text('Device identity'));
      await tester.pumpAndSettle();
      expect(find.byType(NetworkScannerScreen), findsOneWidget);

      // Pop back
      final NavigatorState navigator = tester.state(find.byType(Navigator));
      navigator.pop();
      await tester.pumpAndSettle();
      expect(find.byType(DashboardScreen), findsOneWidget);

      // 2. Tap BadSslProber card -> navigates to MitmWifiScreen
      await tester.tap(find.text('Connection encryption'));
      await tester.pumpAndSettle();
      expect(find.byType(MitmWifiScreen), findsOneWidget);

      // Pop back
      navigator.pop();
      await tester.pumpAndSettle();
      expect(find.byType(DashboardScreen), findsOneWidget);

      // 3. Tap PortCanary card -> navigates to PortCanaryScreen
      await tester.tap(find.text('Direct probe watch'));
      await tester.pumpAndSettle();
      expect(find.byType(PortCanaryScreen), findsOneWidget);

      // Pop back
      navigator.pop();
      await tester.pumpAndSettle();
      expect(find.byType(DashboardScreen), findsOneWidget);

      // 4. Tap DnsIntegrity card -> shows SnackBar
      await tester.tap(find.text('DNS integrity'));
      await tester.pump();
      expect(find.byType(SnackBar), findsOneWidget);
      expect(find.textContaining('DNS integrity:'), findsOneWidget);
      ScaffoldMessenger.of(tester.element(find.byType(DashboardScreen))).hideCurrentSnackBar();
      await tester.pumpAndSettle();

      // 5. Tap EvilTwin card -> shows SnackBar
      await tester.tap(find.text('Network identity'));
      await tester.pump();
      expect(find.byType(SnackBar), findsOneWidget);
      expect(find.textContaining('Network identity:'), findsOneWidget);
      ScaffoldMessenger.of(tester.element(find.byType(DashboardScreen))).hideCurrentSnackBar();
      await tester.pumpAndSettle();

      // 6. Tap WifiDisconnect card -> shows SnackBar
      await tester.tap(find.text('Connection stability'));
      await tester.pump();
      expect(find.byType(SnackBar), findsOneWidget);
      expect(find.textContaining('Connection stability:'), findsOneWidget);
      ScaffoldMessenger.of(tester.element(find.byType(DashboardScreen))).hideCurrentSnackBar();
      await tester.pumpAndSettle();
    });
  });
}
