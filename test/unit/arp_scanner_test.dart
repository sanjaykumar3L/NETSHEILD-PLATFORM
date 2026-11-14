import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/network_device.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';

class SpoofResult {
  final String spoofedMac;
  final List<String> collidingIps;

  const SpoofResult({required this.spoofedMac, required this.collidingIps});

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is SpoofResult &&
          runtimeType == other.runtimeType &&
          spoofedMac == other.spoofedMac &&
          collidingIps.length == other.collidingIps.length &&
          collidingIps.every(other.collidingIps.contains);

  @override
  int get hashCode => Object.hash(spoofedMac, Object.hashAll(collidingIps));

  @override
  String toString() => 'SpoofResult(spoofedMac: $spoofedMac, collidingIps: $collidingIps)';
}

bool isLoopbackAddress(String ip) {
  final trimmed = ip.trim().toLowerCase();
  return trimmed == '127.0.0.1' ||
      trimmed == '::1' ||
      trimmed == 'localhost' ||
      trimmed.startsWith('127.');
}

bool isEligibleMacForSpoofing(String mac) {
  final lower = mac.toLowerCase().trim();
  if (lower.isEmpty || lower == '00:00:00:00:00:00' || lower == '02:00:00:00:00:00' || lower == 'ff:ff:ff:ff:ff:ff') return false;
  if (lower.startsWith('01:00:5e') || lower.startsWith('33:33')) return false;
  if (lower.startsWith('[')) return false;
  return true;
}

SpoofResult? detectSpoof(Map<String, String> arpMap) {
  final macToIps = <String, List<String>>{};
  for (final entry in arpMap.entries) {
    final lowerMac = entry.value.toLowerCase().trim();
    if (isEligibleMacForSpoofing(lowerMac) && !isLoopbackAddress(entry.key)) {
      macToIps.putIfAbsent(lowerMac, () => []).add(entry.key);
    }
  }
  for (final entry in macToIps.entries) {
    final distinctIps = entry.value.toSet().toList()..sort();
    if (distinctIps.length >= 2) {
      return SpoofResult(spoofedMac: entry.key, collidingIps: distinctIps);
    }
  }
  return null;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('NetworkDevice Model Unit Tests', () {
    test('NetworkDevice parses from platform map with normalization', () {
      final map = {
        'ip': '192.168.1.1',
        'mac': '00:11:22:AA:BB:CC',
        'hostname': 'router.local',
        'vendor': 'Cisco Systems',
        'isGateway': true,
        'isRogue': false,
      };

      final device = NetworkDevice.fromPlatformMap(map);

      expect(device.ip, '192.168.1.1');
      expect(device.mac, '00:11:22:aa:bb:cc'); // Normalized to lowercase
      expect(device.hostname, 'router.local');
      expect(device.vendor, 'Cisco Systems');
      expect(device.isGateway, isTrue);
      expect(device.isRogue, isFalse);
    });

    test('NetworkDevice JSON roundtrip preserves all properties', () {
      final original = NetworkDevice(
        ip: '192.168.1.55',
        mac: 'aa:bb:cc:dd:ee:ff',
        hostname: 'iphone.local',
        vendor: 'Apple, Inc.',
        isGateway: false,
        isRogue: true,
        lastSeen: DateTime.utc(2026, 11, 1, 12, 0, 0),
      );

      final json = original.toJson();
      final revived = NetworkDevice.fromJson(json);

      expect(revived.ip, original.ip);
      expect(revived.mac, original.mac);
      expect(revived.hostname, original.hostname);
      expect(revived.vendor, original.vendor);
      expect(revived.isGateway, original.isGateway);
      expect(revived.isRogue, original.isRogue);
      expect(revived.lastSeen, original.lastSeen);
    });

    test('NetworkDevice copyWith modifies specified attributes', () {
      final dev = NetworkDevice(
        ip: '192.168.1.10',
        mac: '11:22:33:44:55:66',
        lastSeen: DateTime.now().toUtc(),
      );

      final updated = dev.copyWith(isRogue: true, vendor: 'Espressif Systems');

      expect(updated.isRogue, isTrue);
      expect(updated.vendor, 'Espressif Systems');
      expect(updated.ip, dev.ip);
    });
  });

  group('SubnetScanReport Unit Tests', () {
    test('SubnetScanReport parses clean network report correctly', () {
      final reportMap = {
        'arpSpoofDetected': false,
        'spoofedMac': null,
        'collidingIps': null,
        'totalScanned': 254,
        'devices': [
          {
            'ip': '192.168.1.1',
            'mac': '00:11:22:33:44:55',
            'hostname': 'gateway.lan',
            'vendor': 'Cisco Systems',
            'isGateway': true,
          },
          {
            'ip': '192.168.1.50',
            'mac': '3c:22:fb:11:22:33',
            'hostname': 'macbook.lan',
            'vendor': 'Apple, Inc.',
            'isGateway': false,
          },
        ],
      };

      final report = SubnetScanReport.fromMap(reportMap);

      expect(report.arpSpoofDetected, isFalse);
      expect(report.spoofedMac, isNull);
      expect(report.collidingIps, isNull);
      expect(report.totalScanned, 254);
      expect(report.devices.length, 2);
      expect(report.devices.first.isGateway, isTrue);
      expect(report.devices.last.vendor, 'Apple, Inc.');
    });

    test('SubnetScanReport parses confirmed ARP spoofing collision report', () {
      final reportMap = {
        'arpSpoofDetected': true,
        'spoofedMac': 'de:ad:be:ef:ca:fe',
        'collidingIps': ['192.168.1.1', '192.168.1.200'],
        'totalScanned': 254,
        'devices': [
          {
            'ip': '192.168.1.1',
            'mac': 'de:ad:be:ef:ca:fe',
            'vendor': 'Unknown Vendor',
            'isGateway': true,
            'isRogue': true,
          },
          {
            'ip': '192.168.1.200',
            'mac': 'de:ad:be:ef:ca:fe',
            'vendor': 'Unknown Vendor',
            'isGateway': false,
            'isRogue': true,
          },
        ],
      };

      final report = SubnetScanReport.fromMap(reportMap);

      expect(report.arpSpoofDetected, isTrue);
      expect(report.spoofedMac, 'de:ad:be:ef:ca:fe');
      expect(report.collidingIps, containsAll(['192.168.1.1', '192.168.1.200']));
      expect(report.devices.every((d) => d.isRogue), isTrue);
    });

    test('SubnetScanReport parses couldNotRun report on Android 10+ restrictions', () {
      final reportMap = {
        'arpSpoofDetected': false,
        'spoofedMac': null,
        'collidingIps': null,
        'totalScanned': 254,
        'couldNotRun': true,
        'failureReason': 'OS restricted: /proc/net/arp access blocked on Android 10+ (fewer than 2 physical MACs resolved)',
        'devices': [
          {
            'ip': '192.168.1.1',
            'mac': '[RESTRICTED_BY_OS]',
            'vendor': 'Local Network Host',
            'isGateway': true,
          },
        ],
      };

      final report = SubnetScanReport.fromMap(reportMap);

      expect(report.arpSpoofDetected, isFalse);
      expect(report.couldNotRun, isTrue);
      expect(report.failureReason, contains('OS restricted'));
      expect(report.devices.length, 1);
      expect(report.devices.first.mac, '[restricted_by_os]');
    });

    test('Loopback filter rejects 127.0.0.1, ::1, and localhost', () {
      bool isLoopbackAddress(String ip) {
        final trimmed = ip.trim().toLowerCase();
        return trimmed == '127.0.0.1' ||
            trimmed == '::1' ||
            trimmed == 'localhost' ||
            trimmed.startsWith('127.');
      }

      expect(isLoopbackAddress('127.0.0.1'), isTrue);
      expect(isLoopbackAddress('::1'), isTrue);
      expect(isLoopbackAddress('127.0.1.5'), isTrue);
      expect(isLoopbackAddress('localhost'), isTrue);
      expect(isLoopbackAddress('192.168.1.1'), isFalse);
      expect(isLoopbackAddress('10.0.0.1'), isFalse);
    });
  });

  group('Live ARP Spoofing Detection Logic & Corner Cases', () {
    test('detectSpoof returns SpoofResult on colliding IPs sharing MAC', () {
      final result = detectSpoof({
        "192.168.1.1": "aa:bb:cc:dd:ee:ff",
        "192.168.1.50": "aa:bb:cc:dd:ee:ff",
      });

      expect(
        result,
        equals(const SpoofResult(
          spoofedMac: "aa:bb:cc:dd:ee:ff",
          collidingIps: ["192.168.1.1", "192.168.1.50"],
        )),
      );
    });

    test('detectSpoof negative test returns null on disjoint clean MACs', () {
      final result = detectSpoof({
        "192.168.1.1": "aa:bb:cc:dd:ee:ff",
        "192.168.1.50": "11:22:33:44:55:66",
      });

      expect(result, isNull);
    });

    test('couldNotRun is true when gateway MAC is [RESTRICTED_BY_OS] fallback', () {
      bool evaluateCouldNotRun({
        required bool tableReadSuccessfully,
        required List<String> physicalMacs,
        required String gatewayMac,
      }) {
        final gatewayValid = isEligibleMacForSpoofing(gatewayMac);
        final distinctPhysical = physicalMacs.where(isEligibleMacForSpoofing).toSet().length;
        return !(tableReadSuccessfully && distinctPhysical >= 2 && gatewayValid);
      }

      // Case 1: table read ok, 2 physical MACs, but gateway is [RESTRICTED_BY_OS]
      expect(
        evaluateCouldNotRun(
          tableReadSuccessfully: true,
          physicalMacs: ['aa:bb:cc:dd:ee:01', 'aa:bb:cc:dd:ee:02'],
          gatewayMac: '[RESTRICTED_BY_OS]',
        ),
        isTrue,
      );

      // Case 2: table read fails
      expect(
        evaluateCouldNotRun(
          tableReadSuccessfully: false,
          physicalMacs: ['aa:bb:cc:dd:ee:01', 'aa:bb:cc:dd:ee:02'],
          gatewayMac: '00:11:22:33:44:55',
        ),
        isTrue,
      );

      // Case 3: fewer than 2 physical MACs resolved
      expect(
        evaluateCouldNotRun(
          tableReadSuccessfully: true,
          physicalMacs: ['aa:bb:cc:dd:ee:01'],
          gatewayMac: '00:11:22:33:44:55',
        ),
        isTrue,
      );

      // Case 4: All 3 criteria met -> couldNotRun is false
      expect(
        evaluateCouldNotRun(
          tableReadSuccessfully: true,
          physicalMacs: ['00:11:22:33:44:55', 'aa:bb:cc:dd:ee:02'],
          gatewayMac: '00:11:22:33:44:55',
        ),
        isFalse,
      );
    });
    test('Multimap collision detection detects multiple IPs sharing identical MAC', () {
      final devices = [
        {'ip': '192.168.1.1', 'mac': '11:22:33:44:55:01'}, // Genuine Gateway
        {'ip': '192.168.1.100', 'mac': '11:22:33:44:55:01'}, // Rogue host poisoning gateway!
        {'ip': '192.168.1.55', 'mac': 'aa:bb:cc:dd:ee:02'},
      ];

      final macToIps = <String, List<String>>{};
      for (final dev in devices) {
        final mac = (dev['mac'] as String).toLowerCase();
        macToIps.putIfAbsent(mac, () => []).add(dev['ip'] as String);
      }

      final collisions = macToIps.entries.where((e) => e.value.toSet().length > 1).toList();

      expect(collisions.length, 1);
      expect(collisions.first.key, '11:22:33:44:55:01');
      expect(collisions.first.value, containsAll(['192.168.1.1', '192.168.1.100']));
    });

    test('Special MACs (broadcast, multicast, zeroes, restricted) are excluded from spoofing', () {
      bool isEligible(String mac) {
        final lower = mac.toLowerCase();
        if (lower.isEmpty || lower == '00:00:00:00:00:00' || lower == 'ff:ff:ff:ff:ff:ff') return false;
        if (lower.startsWith('01:00:5e') || lower.startsWith('33:33')) return false;
        if (lower.startsWith('[')) return false;
        return true;
      }

      expect(isEligible('ff:ff:ff:ff:ff:ff'), isFalse);
      expect(isEligible('00:00:00:00:00:00'), isFalse);
      expect(isEligible('01:00:5e:00:00:fb'), isFalse);
      expect(isEligible('33:33:00:00:00:01'), isFalse);
      expect(isEligible('[RESTRICTED_BY_OS]'), isFalse);
      expect(isEligible('00:11:22:33:44:55'), isTrue);
    });

    test('OUI Vendor resolution correctly matches known manufacturer prefixes', () {
      String resolveOui(String mac) {
        final clean = mac.replaceAll(':', '').replaceAll('-', '').toUpperCase();
        if (clean.length < 6) return 'Unknown Vendor';
        final prefix = clean.substring(0, 6);
        switch (prefix) {
          case '000393':
          case '3C22FB':
            return 'Apple, Inc.';
          case '001A11':
          case '3C5AB4':
            return 'Google LLC';
          case '001122':
            return 'Cisco Systems';
          case 'B827EB':
            return 'Raspberry Pi Foundation';
          case 'FCF152':
            return 'Espressif Systems';
          default:
            return 'Unknown Vendor';
        }
      }

      expect(resolveOui('00:03:93:aa:bb:cc'), 'Apple, Inc.');
      expect(resolveOui('3c-22-fb-12-34-56'), 'Apple, Inc.');
      expect(resolveOui('001A11223344'), 'Google LLC');
      expect(resolveOui('00:11:22:33:44:55'), 'Cisco Systems');
      expect(resolveOui('b8:27:eb:aa:bb:cc'), 'Raspberry Pi Foundation');
      expect(resolveOui('fc:f1:52:11:22:33'), 'Espressif Systems');
      expect(resolveOui('12:34:56:78:90:ab'), 'Unknown Vendor');
    });
  });

  group('Platform Channel Subnet Scan Invocations', () {
    const channelName = SecurityConstants.methodChannelName;
    late MethodChannel testChannel;

    setUp(() {
      testChannel = const MethodChannel(channelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (MethodCall call) async {
        if (call.method == 'scanSubnet') {
          return {
            'arpSpoofDetected': true,
            'spoofedMac': 'aa:bb:cc:dd:ee:01',
            'collidingIps': ['192.168.1.1', '192.168.1.155'],
            'totalScanned': 254,
            'devices': [
              {
                'ip': '192.168.1.1',
                'mac': 'aa:bb:cc:dd:ee:01',
                'hostname': 'router.local',
                'vendor': 'Cisco Systems',
                'isGateway': true,
                'isRogue': true,
              },
              {
                'ip': '192.168.1.155',
                'mac': 'aa:bb:cc:dd:ee:01',
                'hostname': 'attacker.local',
                'vendor': 'Cisco Systems',
                'isGateway': false,
                'isRogue': true,
              },
            ],
          };
        }
        return null;
      });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, null);
    });

    test('scanSubnet invokes platform channel and parses SubnetScanReport', () async {
      final service = PlatformChannelsService(methodChannel: testChannel);
      final report = await service.scanSubnet(timeoutMs: 150);

      expect(report.arpSpoofDetected, isTrue);
      expect(report.spoofedMac, 'aa:bb:cc:dd:ee:01');
      expect(report.collidingIps, containsAll(['192.168.1.1', '192.168.1.155']));
      expect(report.devices.length, 2);
      expect(report.devices.first.isGateway, isTrue);
    });

    test('scanSubnet handles PlatformException gracefully with empty safe report', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (call) async {
        throw PlatformException(code: 'PERMISSION_DENIED', message: 'Location permission needed');
      });

      final service = PlatformChannelsService(methodChannel: testChannel);
      final report = await service.scanSubnet();

      expect(report.arpSpoofDetected, isFalse);
      expect(report.devices.isEmpty, isTrue);
      expect(report.totalScanned, 0);
    });
  });

  group('ARP Spoof Threat Stream & Ledger Integration', () {
    test('ThreatEvent from ARP_SPOOF_ALERT platform map parses correctly', () {
      final alertMap = {
        'type': 'ARP_SPOOF_ALERT',
        'severity': 'CRITICAL',
        'spoofedMac': '00:11:22:33:44:55',
        'collidingIps': ['192.168.1.1', '192.168.1.199'],
        'timestamp': 1762000500000,
      };

      final event = ThreatEvent.fromPlatformMap(alertMap);

      expect(event.type, SecurityConstants.eventArpSpoofDetected);
      expect(event.severity, SecurityConstants.severityCritical);
      expect(event.isCritical, isTrue);
      expect(event.payload['spoofedMac'], '00:11:22:33:44:55');
      expect(event.title, contains('00:11:22:33:44:55'));
    });

    test('bindLedger records ARP spoofing threat alert into CryptoLedgerService', () async {
      final streamController = StreamController<dynamic>();
      final service = PlatformChannelsService(customEventStream: streamController.stream);

      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {
          'ecdsaSignatureBase64': 'SIG_$hash',
          'hmacHex': 'HMAC_$hash',
        },
      );

      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      service.bindLedger(ledger);

      streamController.add({
        'type': 'ARP_SPOOF_ALERT',
        'severity': 'CRITICAL',
        'spoofedMac': '00:1a:2b:3c:4d:5e',
        'collidingIps': ['192.168.1.1', '192.168.1.123'],
        'timestamp': 1762000600000,
      });

      await pumpEventQueue();

      expect(ledger.length, 2);
      final block = ledger.tip!;
      expect(block.eventType, SecurityConstants.eventArpSpoofDetected);
      expect(block.payload['spoofedMac'], '00:1a:2b:3c:4d:5e');
      expect(block.payload['collidingIps'], contains('192.168.1.1'));
      expect(block.verifyDigest(), isTrue);

      final integrity = ledger.validateChainIntegrity(verifyHmac: false);
      expect(integrity.isValid, isTrue);

      service.dispose();
      await streamController.close();
    });
  });
}
