import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/providers/forensics_provider.dart';
import 'package:capstone/ui/screens/forensic_screen.dart';
import 'package:capstone/ui/screens/print_screen.dart';

import 'test_helpers.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    TestHelpers.setupMockPlatformChannel();
  });

  tearDown(() {
    TestHelpers.tearDownMockPlatformChannel();
  });

  group('Option A ForensicScreen Widget Tests (§4.2)', () {
    testWidgets('renders Evidence Ledger header, integrity status chip, and export button (Not verifiable for unsigned)', (tester) async {
      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {'ecdsaSignatureBase64': 'TEMP_SIG'},
      );
      await ledger.initializeGenesis();
      final unsignedBlock = ledger.chain[0].copyWith(ecdsaSignature: '');
      ledger.replaceBlockForTesting(0, unsignedBlock);
      final forensics = ForensicsProvider(ledgerService: ledger);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Evidence Ledger'), findsOneWidget);
      expect(find.text('Not verifiable'), findsOneWidget);
      expect(find.text('Export Evidence Report'), findsOneWidget);
    });

    testWidgets('renders Verified chip for signed blocks', (tester) async {
      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {
          'ecdsaSignatureBase64': 'MEUCIQCz3x1234567890abcdef...',
        },
      );
      await ledger.initializeGenesis();
      final forensics = ForensicsProvider(ledgerService: ledger);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Evidence Ledger'), findsOneWidget);
      expect(find.text('Verified'), findsOneWidget);
    });

    testWidgets('renders blockchain list with Genesis block and detail sheet on tap', (tester) async {
      final ledger = CryptoLedgerService();
      await ledger.initializeGenesis();
      final forensics = ForensicsProvider(ledgerService: ledger);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Block #0 · GENESIS'), findsOneWidget);

      // Tap on the block row to open detail sheet (§4.2.3)
      await tester.tap(find.text('Block #0 · GENESIS'));
      await tester.pumpAndSettle();

      expect(find.text('Block #0 Details'), findsOneWidget);
      expect(find.text('blockHash'), findsOneWidget);
      expect(find.text('prevHash'), findsOneWidget);
      expect(find.textContaining('signature'), findsWidgets);
    });

    testWidgets('displays red integrity violation chip when ledger hash chain is tampered', (tester) async {
      final ledger = CryptoLedgerService();
      await ledger.initializeGenesis();
      await ledger.appendEvent(
        eventType: 'TEST_EVENT',
        payload: {'key': 'original_value'},
      );

      // Tamper payload in block 1
      final tamperedBlock = ledger.chain[1].copyWith(
        payload: {'key': 'tampered_malicious_value'},
      );
      ledger.replaceBlockForTesting(1, tamperedBlock);

      final forensics = ForensicsProvider(ledgerService: ledger);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // Must automatically detect violation and show red failure chip
      expect(find.text('Integrity check failed'), findsOneWidget);
    });

    testWidgets('tapping Export Evidence Report opens PrintScreen without crashing (M4)', (tester) async {
      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {'ecdsaSignatureBase64': 'SIG_VAL'},
      );
      await ledger.initializeGenesis();
      final forensics = ForensicsProvider(ledgerService: ledger);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Export Evidence Report'), findsOneWidget);
      await tester.tap(find.text('Export Evidence Report'));
      await tester.pumpAndSettle();

      expect(find.byType(PrintScreen), findsOneWidget);
      expect(find.text('Export Forensic Report'), findsOneWidget);
      expect(find.text('CHAIN EVIDENCE BLOCKS'), findsOneWidget);
    });

    testWidgets('cold start re-validation lifecycle verifies restored blocks without getting stuck (M6)', (tester) async {
      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {'ecdsaSignatureBase64': 'SIG_VAL'},
      );
      final forensics = ForensicsProvider(ledgerService: ledger);

      // Initially empty chain
      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Not yet verifiable'), findsOneWidget);

      // Now chain is restored asynchronously
      await forensics.initialize();
      await tester.pumpAndSettle();

      // Automatically transitions to Verified once chain length updates
      expect(find.text('Verified'), findsOneWidget);
    });

    testWidgets('validateLedgerChain is called exactly once after multiple pumps, not once per frame (M6 Defect 3)', (tester) async {
      final ledger = CryptoLedgerService();
      await ledger.initializeGenesis();
      final countingProvider = CountingForensicsProvider(ledgerService: ledger);

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: countingProvider,
          child: const ForensicScreen(),
        ),
      );

      // Multiple frames/pumps
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      await tester.pump(const Duration(milliseconds: 100));
      await tester.pumpAndSettle();

      expect(countingProvider.validateCallCount, equals(1));
    });

    testWidgets('tapping Share Report in PrintScreen invokes share_plus with report text (M4 Defect 5)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      MethodCall? capturedShareCall;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(const MethodChannel('dev.fluttercommunity.plus/share'), (call) async {
        if (call.method == 'share') {
          capturedShareCall = call;
        }
        return null;
      });

      final ledger = CryptoLedgerService();
      await ledger.initializeGenesis();
      await ledger.appendEvent(
        eventType: 'ARP_SPOOF_ALERT',
        payload: {'mac': 'b4:fb:e4:aa:bb:cc', 'ip': '192.168.1.1'},
      );

      await tester.pumpWidget(
        MaterialApp(
          home: PrintScreen(blocks: ledger.chain, networkName: 'TestWiFi'),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Share Report'), findsOneWidget);
      await tester.tap(find.text('Share Report'));
      await tester.pumpAndSettle();

      expect(capturedShareCall, isNotNull);
      expect(capturedShareCall!.arguments['subject'], contains('NetShield Cryptographic Forensic Evidence Report'));
      final shareText = capturedShareCall!.arguments['text'] as String;
      expect(shareText, contains('NETSHIELD FORENSIC CHAIN REPORT'));
      expect(shareText, contains('GENESIS'));
      expect(shareText, contains('ARP_SPOOF_ALERT'));
    });

    testWidgets('renders ForensicScreen with non-empty chain and displays all blocks (M6 Defect 7)', (tester) async {
      tester.view.physicalSize = const Size(800, 1800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final ledger = CryptoLedgerService();
      await ledger.initializeGenesis();
      await ledger.appendEvent(
        eventType: 'ARP_SPOOF_ALERT',
        payload: {'detector': 'ArpScanner', 'details': 'Duplicate MAC'},
      );
      await ledger.appendEvent(
        eventType: 'ROGUE_CA_ALERT',
        payload: {'detector': 'BadSslProber', 'details': 'Untrusted cert'},
      );

      final forensics = ForensicsProvider(ledgerService: ledger);
      await forensics.validateLedgerChain();

      await tester.pumpWidget(
        TestHelpers.buildTestableWidget(
          cryptoLedger: ledger,
          forensics: forensics,
          child: const ForensicScreen(),
        ),
      );
      await tester.pumpAndSettle();

      // All 3 blocks must be rendered
      expect(find.text('Block #0 · GENESIS'), findsOneWidget);
      expect(find.text('Block #1 · Device identity'), findsOneWidget);
      expect(find.text('Block #2 · Connection encryption'), findsOneWidget);
      expect(find.text('Verified'), findsOneWidget);
    });
  });
}

class CountingForensicsProvider extends ForensicsProvider {
  int validateCallCount = 0;

  CountingForensicsProvider({super.ledgerService});

  @override
  Future<LedgerValidationResult> validateLedgerChain() async {
    validateCallCount++;
    return super.validateLedgerChain();
  }
}
