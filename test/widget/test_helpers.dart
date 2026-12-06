import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/core/theme/app_theme.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/models/network_device.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';
import 'package:capstone/providers/threat_center_provider.dart';
import 'package:capstone/providers/port_canary_provider.dart';
import 'package:capstone/providers/network_scanner_provider.dart';
import 'package:capstone/providers/mitm_wifi_provider.dart';
import 'package:capstone/providers/forensics_provider.dart';

/// TestHelpers provides utilities, mock channels, and app wrappers for headless widget testing.
class TestHelpers {
  TestHelpers._();

  /// Configures default mock responses for the native platform method channel.
  static void setupMockPlatformChannel({
    bool simulateArpSpoof = false,
    bool simulateMitmProxy = false,
    int deauthDisconnects = 0,
    List<Map<String, dynamic>>? customDevices,
  }) {
    const channel = MethodChannel(SecurityConstants.methodChannelName);

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (MethodCall call) async {
      switch (call.method) {
        case 'startPortCanary':
          final port = call.arguments?['port'] ?? 0;
          return {
            'status': 'LISTENING',
            'port': port == 0 ? 49152 : port,
            'bindAddress': '0.0.0.0',
          };

        case 'stopPortCanary':
          return {'status': 'STOPPED'};

        case 'scanSubnet':
          if (simulateArpSpoof) {
            return {
              'arpSpoofDetected': true,
              'spoofedMac': 'b4:fb:e4:aa:bb:cc',
              'collidingIps': ['192.168.1.1', '192.168.1.50'],
              'totalScanned': 254,
              'devices': [
                {
                  'ip': '192.168.1.1',
                  'mac': 'b4:fb:e4:aa:bb:cc',
                  'vendor': 'Cisco Systems',
                  'isGateway': true,
                  'isRogue': true,
                },
                {
                  'ip': '192.168.1.50',
                  'mac': 'b4:fb:e4:aa:bb:cc',
                  'vendor': 'Cisco Systems',
                  'isGateway': false,
                  'isRogue': true,
                },
              ],
            };
          }

          final devices = customDevices ?? [
            {
              'ip': '192.168.1.1',
              'mac': '00:11:22:33:44:55',
              'vendor': 'Cisco Systems',
              'isGateway': true,
              'isRogue': false,
            },
            {
              'ip': '192.168.1.101',
              'mac': '3c:22:fb:aa:bb:cc',
              'vendor': 'Apple, Inc.',
              'isGateway': false,
              'isRogue': false,
            },
            {
              'ip': '192.168.1.102',
              'mac': 'dc:a6:32:11:22:33',
              'vendor': 'Raspberry Pi Foundation',
              'isGateway': false,
              'isRogue': false,
            },
          ];

          return {
            'arpSpoofDetected': false,
            'totalScanned': 254,
            'devices': devices,
          };

        case 'testBadSslMitm':
          if (simulateMitmProxy) {
            return [
              {
                'endpoint': 'https://self-signed.badssl.com',
                'isSecure': false,
                'mitmDetected': true,
                'responseCode': 200,
                'details': 'TLS handshake unexpectedly succeeded (HTTP 200). Active MITM proxy detected!',
              },
              {
                'endpoint': 'https://untrusted-root.badssl.com',
                'isSecure': false,
                'mitmDetected': true,
                'responseCode': 200,
                'details': 'TLS handshake unexpectedly succeeded (HTTP 200). Active MITM proxy detected!',
              },
            ];
          }

          return [
            {
              'endpoint': 'https://self-signed.badssl.com',
              'isSecure': true,
              'mitmDetected': false,
              'details': 'Caught expected SSLHandshakeException: Trust anchor for certification path not found.',
            },
            {
              'endpoint': 'https://untrusted-root.badssl.com',
              'isSecure': true,
              'mitmDetected': false,
              'details': 'Caught expected SSLHandshakeException: CertPathValidatorException.',
            },
          ];

        case 'startDeauthMonitor':
          return {
            'isMonitoring': true,
            'disconnectsInLast60s': deauthDisconnects,
            'threshold': 3,
          };

        case 'stopDeauthMonitor':
          return {'isMonitoring': false};

        case 'getForensicPublicKey':
          return {
            'pem': '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE2wZz2Q...\n-----END PUBLIC KEY-----\n',
            'rawBase64': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEE2wZz2Q...',
            'algorithm': 'EC',
            'curve': 'secp256r1',
          };

        case 'signLedgerBlock':
          return {
            'ecdsaSignatureBase64': 'MEUCIQCz3x1234567890abcdef...',
          };

        case 'persistLedgerBlock':
          return {'success': true};

        case 'loadPersistedLedger':
          return [];

        case 'isIgnoringBatteryOptimizations':
          return {'isIgnoring': true};

        case 'requestBatteryExemption':
          return {'launched': true};

        case 'getConnectivityStatus':
          return {'type': 'wifi', 'label': 'Wi-Fi: TestNet'};

        case 'runDetectorSweep':
          return {'verdict': 'TRUSTED', 'results': []};

        case 'getNetworkVerdict':
          return {'verdict': 'TRUSTED', 'results': []};

        default:
          return null;
      }
    });
  }

  /// Clears the mock platform channel handler.
  static void tearDownMockPlatformChannel() {
    const channel = MethodChannel(SecurityConstants.methodChannelName);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  }

  /// Wraps a screen or widget in MaterialApp and all 5 Providers.
  static Widget buildTestableWidget({
    required Widget child,
    PlatformChannelsService? platformChannels,
    CryptoLedgerService? cryptoLedger,
    ThreatCenterProvider? threatCenter,
    PortCanaryProvider? portCanary,
    NetworkScannerProvider? networkScanner,
    MitmWifiProvider? mitmWifi,
    ForensicsProvider? forensics,
  }) {
    final channels = platformChannels ?? PlatformChannelsService();
    final ledger = cryptoLedger ?? CryptoLedgerService();

    final tc = threatCenter ?? ThreatCenterProvider(
      platformChannels: channels,
      ledgerService: ledger,
    );
    final pc = portCanary ?? PortCanaryProvider(
      platformChannels: channels,
    );
    final ns = networkScanner ?? NetworkScannerProvider(
      platformChannels: channels,
    );
    final mw = mitmWifi ?? MitmWifiProvider(
      platformChannels: channels,
    );
    final fp = forensics ?? ForensicsProvider(
      ledgerService: ledger,
    );

    return MultiProvider(
      providers: [
        Provider<PlatformChannelsService>.value(value: channels),
        Provider<CryptoLedgerService>.value(value: ledger),
        ChangeNotifierProvider<ThreatCenterProvider>.value(value: tc),
        ChangeNotifierProvider<PortCanaryProvider>.value(value: pc),
        ChangeNotifierProvider<NetworkScannerProvider>.value(value: ns),
        ChangeNotifierProvider<MitmWifiProvider>.value(value: mw),
        ChangeNotifierProvider<ForensicsProvider>.value(value: fp),
      ],
      child: MaterialApp(
        title: 'NetShield Test Harness',
        theme: AppTheme.darkTheme,
        home: child,
      ),
    );
  }

  /// Creates a sample ThreatEvent fixture.
  static ThreatEvent createSampleThreatEvent({
    String type = SecurityConstants.eventPortCanaryProbe,
    String severity = SecurityConstants.severityHigh,
    String? title,
    String? description,
    Map<String, dynamic>? payload,
  }) {
    return ThreatEvent(
      id: 'test_threat_${DateTime.now().millisecondsSinceEpoch}',
      type: type,
      severity: severity,
      timestamp: DateTime.now().toUtc(),
      title: title ?? 'Port Canary Probe Detected (192.168.1.100:5555)',
      description: description ?? 'Inbound unauthorized probe intercepted and client severed.',
      payload: payload ?? {
        'attackerIp': '192.168.1.100',
        'attackerPort': 49152,
        'targetPort': 5555,
      },
    );
  }

  /// Creates a sample NetworkDevice fixture.
  static NetworkDevice createSampleDevice({
    String ip = '192.168.1.1',
    String mac = '00:11:22:33:44:55',
    String vendor = 'Cisco Systems',
    bool isGateway = false,
    bool isRogue = false,
  }) {
    return NetworkDevice(
      ip: ip,
      mac: mac,
      vendor: vendor,
      isGateway: isGateway,
      isRogue: isRogue,
      lastSeen: DateTime.now().toUtc(),
    );
  }
}
