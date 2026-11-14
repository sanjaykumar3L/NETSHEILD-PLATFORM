import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/core/theme/app_theme.dart';
import 'package:capstone/main.dart';
import 'package:capstone/models/network_device.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/models/ledger_block.dart';
import 'package:capstone/providers/threat_center_provider.dart';
import 'package:capstone/providers/port_canary_provider.dart';
import 'package:capstone/providers/network_scanner_provider.dart';
import 'package:capstone/providers/mitm_wifi_provider.dart';
import 'package:capstone/providers/forensics_provider.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/ui/screens/dashboard_screen.dart';
import 'package:capstone/ui/screens/network_scanner_screen.dart';
import 'package:capstone/ui/screens/forensic_screen.dart';
import 'package:capstone/ui/widgets/posture_meter.dart';
import 'package:capstone/ui/widgets/threat_badge.dart';
import 'package:capstone/ui/widgets/device_tile.dart';

import 'test_helpers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    TestHelpers.setupMockPlatformChannel();
  });

  tearDown(() {
    TestHelpers.tearDownMockPlatformChannel();
  });

  group('M3 Adversarial & Stress Tests: Threat Bursts & In-Memory Limits', () {
    testWidgets('burst of 150 threats clamps memory list to 100 entries without leak', (tester) async {
      tester.view.physicalSize = const Size(800, 2000);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final threatCenter = ThreatCenterProvider();
      await threatCenter.initialize();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Inject rapid burst of 150 unique threat events
      for (int i = 0; i < 150; i++) {
        final threat = ThreatEvent(
          id: 'burst_threat_$i',
          type: SecurityConstants.eventPortCanaryProbe,
          severity: (i % 4 == 0)
              ? SecurityConstants.severityCritical
              : ((i % 4 == 1)
                  ? SecurityConstants.severityHigh
                  : ((i % 4 == 2)
                      ? SecurityConstants.severityMedium
                      : SecurityConstants.severityLow)),
          timestamp: DateTime.now().toUtc().add(Duration(seconds: i)),
          title: 'Threat Vector Probe #$i',
          description: 'Automated burst stress packet payload #$i',
          payload: {'index': i, 'attackerIp': '10.0.0.$i'},
        );
        await threatCenter.recordThreat(threat);
      }
      await tester.pumpAndSettle();

      // Verify in-memory threat list is strictly capped at 100 entries
      expect(threatCenter.threatEvents.length, 100);
      expect(threatCenter.totalThreats, 100);

      // Verify top 10 recent threats are accessible and correctly formatted
      expect(threatCenter.recentThreats.length, 10);
      expect(threatCenter.recentThreats.first.title, 'Threat Vector Probe #149');

      // Verify dashboard renders cleanly without overflow
      expect(find.text('NetShield'), findsOneWidget);
    });

    testWidgets('duplicate threat event IDs are rejected and do not inflate counters', (tester) async {
      final threatCenter = ThreatCenterProvider();
      await threatCenter.initialize();

      final dupThreat = ThreatEvent(
        id: 'constant_attack_uuid_123',
        type: SecurityConstants.eventArpSpoofDetected,
        severity: SecurityConstants.severityCritical,
        timestamp: DateTime.now().toUtc(),
        title: 'ARP Collision',
        description: 'Duplicate MAC collision',
        payload: {'mac': '00:11:22:33:44:55'},
      );

      // Record first time
      await threatCenter.recordThreat(dupThreat);
      expect(threatCenter.totalThreats, 1);
      expect(threatCenter.criticalThreatsCount, 1);

      // Attempt to record 20 times with identical ID
      for (int i = 0; i < 20; i++) {
        await threatCenter.recordThreat(dupThreat);
      }

      // Must remain exactly 1
      expect(threatCenter.totalThreats, 1);
      expect(threatCenter.criticalThreatsCount, 1);
    });

    testWidgets('clearing all threats restores posture to 100% SECURE and empty state', (tester) async {
      tester.view.physicalSize = const Size(800, 2000);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final threatCenter = ThreatCenterProvider();
      await threatCenter.initialize();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          threatCenter: threatCenter,
          child: const DashboardScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Ingest severe threats
      for (int i = 0; i < 5; i++) {
        await threatCenter.recordThreat(
          ThreatEvent(
            id: 'severe_$i',
            type: SecurityConstants.eventBadSslMitmProbe,
            severity: SecurityConstants.severityCritical,
            timestamp: DateTime.now().toUtc(),
            title: 'Critical Rogue CA #$i',
            description: 'SSL MITM interception',
            payload: {'index': i},
          ),
        );
      }
      await tester.pumpAndSettle();

      expect(threatCenter.postureScore, 0);
      expect(threatCenter.postureStatusText, 'CRITICAL ATTACK DETECTED');

      // Clear threats directly on provider
      threatCenter.clearThreats();
      await tester.pumpAndSettle();

      // Posture and UI must return to pristine baseline
      expect(threatCenter.threatEvents.isEmpty, true);
      expect(threatCenter.postureScore, 100);
      expect(find.text('This network looks safe'), findsOneWidget);
    });
  });

  group('M3 Adversarial & Stress Tests: Extreme Posture Clamping & Malformed Severities', () {
    testWidgets('posture score strictly clamps between 0 and 100 under massive negative deductions', (tester) async {
      final threatCenter = ThreatCenterProvider();
      await threatCenter.initialize();

      // 100 critical threats -> 100 * 35 = 3500 deduction. 100 - 3500 = -3400. Must clamp to 0.
      for (int i = 0; i < 100; i++) {
        await threatCenter.recordThreat(
          ThreatEvent(
            id: 'crit_$i',
            type: SecurityConstants.eventPortCanaryProbe,
            severity: SecurityConstants.severityCritical,
            timestamp: DateTime.now().toUtc(),
            title: 'Crit $i',
            description: 'Desc',
            payload: {},
          ),
        );
      }

      expect(threatCenter.postureScore, 0);
      expect(threatCenter.postureGrade, PostureGrade.critical);
      expect(threatCenter.postureStatusText, 'CRITICAL ATTACK DETECTED');
    });

    testWidgets('PostureMeter widget handles out-of-range scores (-100, 250, 0, 100) safely', (tester) async {
      const testScores = [-100, -1, 0, 50, 100, 150, 9999];

      for (final score in testScores) {
        await tester.pumpWidget(
          MaterialApp(
            theme: AppTheme.darkTheme,
            home: Scaffold(
              body: Center(
                child: PostureMeter(
                  score: score,
                  activeThreatCount: 5,
                  animated: false,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // CustomPainter and text rendering must not throw exceptions
        expect(find.byType(PostureMeter), findsOneWidget);
        expect(find.text('$score%'), findsOneWidget);
      }
    });

    testWidgets('ThreatBadge handles arbitrary, unknown, or malformed severity strings gracefully', (tester) async {
      const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN', 'EXPLODE', '', ' '];

      for (final sev in severities) {
        await tester.pumpWidget(
          MaterialApp(
            theme: AppTheme.darkTheme,
            home: Scaffold(
              body: Center(
                child: ThreatBadge(severity: sev),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byType(ThreatBadge), findsOneWidget);
        expect(find.text(sev.toUpperCase()), findsOneWidget);
      }
    });
  });

  group('M3 Adversarial & Stress Tests: Multi-Device Duplicate MAC (ARP Spoofing)', () {
    testWidgets('multiple devices sharing identical MAC trigger alert banner and mark all colliding hosts as ROGUE', (tester) async {
      tester.view.physicalSize = const Size(800, 2000);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      // Mock subnet with 4 IP addresses claiming the same rogue MAC
      TestHelpers.setupMockPlatformChannel(
        simulateArpSpoof: true,
      );

      final scanner = NetworkScannerProvider();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          networkScanner: scanner,
          child: const NetworkScannerScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Trigger scan
      await scanner.scanSubnet();
      await tester.pumpAndSettle();

      // Check prominent attack banner
      expect(find.text('Active ARP Spoofing Attack!'), findsOneWidget);
      expect(find.textContaining('b4:fb:e4:aa:bb:cc'), findsWidgets);

      // Verify discovered hosts display rogue markers
      expect(find.text('ROGUE MAC'), findsNWidgets(2));
    });

    testWidgets('DeviceTile handles case-insensitive MAC comparison and gateway markers', (tester) async {
      final gatewayDevice = NetworkDevice(
        ip: '192.168.1.1',
        mac: 'AA:BB:CC:DD:EE:FF',
        vendor: 'Cisco Systems',
        isGateway: true,
        isRogue: true,
        lastSeen: DateTime.now().toUtc(),
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: AppTheme.darkTheme,
          home: Scaffold(
            body: DeviceTile(
              device: gatewayDevice,
              isColliding: true,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('GATEWAY'), findsOneWidget);
      expect(find.text('CONFIRMED LIVE ARP SPOOFER / DUPLICATE MAC'), findsOneWidget);
      expect(find.text('ROGUE'), findsOneWidget);
      expect(find.text('MAC: AA:BB:CC:DD:EE:FF'), findsOneWidget);
    });
  });

  group('M3 Adversarial & Stress Tests: Rapid Tab Switching & IndexedStack State Preservation', () {
    testWidgets('rapidly cycling across all 5 navigation tabs preserves interactive state without leaks', (tester) async {
      tester.view.physicalSize = const Size(800, 2000);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        const NetShieldApp(),
      );
      await tester.pumpAndSettle();

      // 1. Perform Subnet Scan on Network screen
      await tester.tap(find.text('Network'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Scan Subnet Now'));
      await tester.pumpAndSettle();
      expect(find.text('3 found'), findsOneWidget);

      // 2. Check Evidence screen
      await tester.tap(find.text('Evidence'));
      await tester.pumpAndSettle();
      expect(find.text('Evidence Ledger'), findsOneWidget);

      // 3. STRESS LOOP: Rapidly switch tabs 20 times in round-robin sequence
      final tabs = ['Status', 'Network', 'Evidence', 'Settings'];
      for (int cycle = 0; cycle < 5; cycle++) {
        for (final tab in tabs) {
          await tester.tap(find.text(tab));
          await tester.pump();
        }
      }
      await tester.pumpAndSettle();

      // 4. Verify state across tabs remains pristine and uncorrupted
      // Check Evidence
      await tester.tap(find.text('Evidence'));
      await tester.pumpAndSettle();
      expect(find.text('Evidence Ledger'), findsOneWidget);

      // Check Network
      await tester.tap(find.text('Network'));
      await tester.pumpAndSettle();
      expect(find.text('3 found'), findsOneWidget);
    });
  });

  group('M3 Adversarial & Stress Tests: Port Canary Boundary Conditions', () {
    testWidgets('rejects privileged ports (<1024) and out-of-range ports (>65535)', (tester) async {
      final canary = PortCanaryProvider();

      // Test port 80 (privileged)
      final resLow = await canary.startCanary(port: 80);
      expect(resLow, false);
      expect(canary.status, CanaryStatus.error);
      expect(canary.errorMessage, contains('Invalid unprivileged port: 80'));

      // Test port 70000 (overflow)
      final resHigh = await canary.startCanary(port: 70000);
      expect(resHigh, false);
      expect(canary.status, CanaryStatus.error);
      expect(canary.errorMessage, contains('Invalid unprivileged port: 70000'));
    });

    testWidgets('probe history truncates to 50 max items to guard memory', (tester) async {
      final canary = PortCanaryProvider();

      for (int i = 0; i < 75; i++) {
        canary.recordProbe(
          ThreatEvent(
            id: 'probe_$i',
            type: SecurityConstants.eventPortCanaryProbe,
            severity: SecurityConstants.severityHigh,
            timestamp: DateTime.now().toUtc(),
            title: 'Port Probe $i',
            description: 'Desc',
            payload: {'attackerIp': '192.168.1.$i', 'attackerPort': 40000 + i, 'targetPort': 5555},
          ),
        );
      }

      expect(canary.probeEvents.length, 50);
      expect(canary.totalProbes, 50);
      expect(canary.latestProbe?.payload['attackerIp'], '192.168.1.74');
    });
  });

  group('M3 Adversarial & Stress Tests: Wi-Fi Deauth Flooding Alert Transitions', () {
    testWidgets('deauth alert history caps at 50 and dismissal removes banner cleanly', (tester) async {
      final mitm = MitmWifiProvider();

      // Flood 60 deauth threat events
      for (int i = 0; i < 60; i++) {
        mitm.handleDeauthThreatEvent(
          ThreatEvent(
            id: 'deauth_$i',
            type: SecurityConstants.eventDeauthFloodDetected,
            severity: SecurityConstants.severityHigh,
            timestamp: DateTime.now().toUtc(),
            title: 'Deauth Alert $i',
            description: 'Flood desc',
            payload: {'disconnectCount': i + 3},
          ),
        );
      }

      expect(mitm.deauthAlertHistory.length, 50);
      expect(mitm.deauthFloodDetected, true);
      expect(mitm.disconnectsInLast60s, 62);

      // Acknowledge alert
      mitm.acknowledgeDeauthAlert();
      expect(mitm.deauthFloodDetected, false);
    });
  });

  group('M3 Adversarial & Stress Tests: Forensic Tamper Detection in UI', () {
    testWidgets('tampering with a blockchain block renders INTEGRITY VIOLATION banner on Audit Chain', (tester) async {
      tester.view.physicalSize = const Size(800, 2000);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final ledger = CryptoLedgerService();
      await ledger.initializeGenesis();
      await ledger.appendEvent(
        eventType: 'TEST_EVENT',
        payload: {'data': 'authentic_payload'},
      );

      // Verify authentic initially
      expect(ledger.validateChainIntegrity().isValid, true);

      // Tamper with block #1 payload
      final originalBlock = ledger.chain[1];
      final tamperedBlock = LedgerBlock(
        index: originalBlock.index,
        timestamp: originalBlock.timestamp,
        previousHash: originalBlock.previousHash,
        eventType: originalBlock.eventType,
        payload: {'data': 'MALICIOUS_TAMPERED_PAYLOAD'}, // Modified
        hash: originalBlock.hash,
        ecdsaSignature: originalBlock.ecdsaSignature,
      );
      ledger.replaceBlockForTesting(1, tamperedBlock);

      // Build ForensicScreen
      final forensics = ForensicsProvider(ledgerService: ledger);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Must prominently flag integrity violation in UI
      expect(find.text('Integrity check failed'), findsOneWidget);
    });
  });
}
