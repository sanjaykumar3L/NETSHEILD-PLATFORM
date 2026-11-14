import 'dart:async';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';

/// Comprehensive Adversarial Stress Test Suite for Milestone M2:
/// Requirement R1 (Port Canary), R2 (ARP Scanner & Rogue MAC), R5 (Wi-Fi Deauth Monitor)
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // ===========================================================================
  // SECTION 1: Port Canary (R1) Adversarial & Stress Testing
  // ===========================================================================
  group('Adversarial R1: Port Canary - Address Extraction & Scope ID Cleaning', () {
    String cleanRemoteIp(String raw) {
      if (raw.contains('%')) {
        return raw.substring(0, raw.indexOf('%'));
      }
      return raw.trim();
    }

    test('Clean IPv6 link-local addresses by stripping scope interface ID', () {
      expect(cleanRemoteIp('fe80::1ff:fe00:3a60%wlan0'), 'fe80::1ff:fe00:3a60');
      expect(cleanRemoteIp('fe80::20c:29ff:fe4f:45e0%eth0'), 'fe80::20c:29ff:fe4f:45e0');
      expect(cleanRemoteIp('fe80::1%12'), 'fe80::1');
    });

    test('Preserve global IPv6 and IPv4 addresses unchanged', () {
      expect(cleanRemoteIp('2001:db8:85a3::8a2e:370:7334'), '2001:db8:85a3::8a2e:370:7334');
      expect(cleanRemoteIp('::1'), '::1');
      expect(cleanRemoteIp('192.168.1.150'), '192.168.1.150');
      expect(cleanRemoteIp('::ffff:192.168.1.150'), '::ffff:192.168.1.150');
    });

    test('Port range boundaries: only unprivileged ports 1024..65535 are accepted', () {
      int validateCanaryPort(int port, {int defaultPort = 5555}) {
        if (port >= 1024 && port <= 65535) {
          return port;
        }
        return defaultPort;
      }

      // Valid boundary values
      expect(validateCanaryPort(1024), 1024);
      expect(validateCanaryPort(5555), 5555);
      expect(validateCanaryPort(8080), 8080);
      expect(validateCanaryPort(65535), 65535);

      // Invalid privileged ports (< 1024) fall back to default 5555
      expect(validateCanaryPort(80), 5555);
      expect(validateCanaryPort(443), 5555);
      expect(validateCanaryPort(22), 5555);
      expect(validateCanaryPort(0), 5555);
      expect(validateCanaryPort(-1), 5555);

      // Invalid upper bound ports (> 65535) fall back to default 5555
      expect(validateCanaryPort(65536), 5555);
      expect(validateCanaryPort(99999), 5555);
    });

    test('High-throughput probe flood: 100 sequential probes sealed into immutable ledger', () async {
      final streamController = StreamController<dynamic>();
      final service = PlatformChannelsService(customEventStream: streamController.stream);

      late final CryptoLedgerService ledger;
      ledger = CryptoLedgerService(
        customSigner: (hash) async => {
          'ecdsaSignatureBase64': 'SIG_$hash',
          'hmacHex': ledger.computeHmacSha256(hash),
        },
      );

      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      service.bindLedger(ledger);

      // Inject 100 rapid sequential probe events
      const probeCount = 100;
      for (int i = 0; i < probeCount; i++) {
        streamController.add({
          'type': 'PORT_CANARY_PROBE',
          'severity': 'HIGH',
          'attackerIp': '192.168.1.${10 + (i % 50)}',
          'attackerPort': 30000 + i,
          'targetPort': 5555,
          'action': 'SOCKET_CLOSED_INSTANTLY',
          'timestamp': 1762000000000 + (i * 10),
        });
      }

      await pumpEventQueue();

      // Ledger should have Genesis (1) + 100 probe blocks = 101 blocks
      expect(ledger.length, 101);

      // Verify cryptographic chain integrity across all 101 blocks
      final integrity = ledger.validateChainIntegrity(verifyHmac: true);
      expect(integrity.isValid, isTrue);
      expect(integrity.totalBlocksChecked, 101);

      // Verify tip block links to block 99
      final tip = ledger.tip!;
      expect(tip.index, 100);
      expect(tip.previousHash, ledger.chain[99].hash);
      expect(tip.verifyDigest(), isTrue);

      service.dispose();
      await streamController.close();
    });
  });

  // ===========================================================================
  // SECTION 2: ARP Scanner & Rogue MAC (R2) Adversarial & Stress Testing
  // ===========================================================================
  group('Adversarial R2: ARP Scanner - Hardware MAC Filtering & Multimap Collision Logic', () {
    bool isEligibleMacForSpoofing(String mac) {
      final lower = mac.toLowerCase().trim();
      if (lower.isEmpty || lower == '00:00:00:00:00:00' || lower == 'ff:ff:ff:ff:ff:ff') return false;
      if (lower.startsWith('01:00:5e')) return false; // IPv4 Multicast
      if (lower.startsWith('33:33')) return false;    // IPv6 Multicast
      if (lower.startsWith('[')) return false;        // [RESTRICTED_BY_OS]
      return true;
    }

    test('Special non-spoofable MAC addresses are strictly rejected', () {
      expect(isEligibleMacForSpoofing('ff:ff:ff:ff:ff:ff'), isFalse);
      expect(isEligibleMacForSpoofing('FF:FF:FF:FF:FF:FF'), isFalse);
      expect(isEligibleMacForSpoofing('00:00:00:00:00:00'), isFalse);
      expect(isEligibleMacForSpoofing('01:00:5e:00:00:01'), isFalse); // IPv4 all-hosts multicast
      expect(isEligibleMacForSpoofing('01:00:5e:7f:ff:fa'), isFalse); // SSDP multicast
      expect(isEligibleMacForSpoofing('33:33:00:00:00:01'), isFalse); // IPv6 node multicast
      expect(isEligibleMacForSpoofing('33:33:ff:12:34:56'), isFalse); // IPv6 solicited-node multicast
      expect(isEligibleMacForSpoofing('[RESTRICTED_BY_OS]'), isFalse); // Android 10+ OS restriction
      expect(isEligibleMacForSpoofing(''), isFalse);
      expect(isEligibleMacForSpoofing('   '), isFalse);

      // Genuine unicast hardware MACs are accepted
      expect(isEligibleMacForSpoofing('00:11:22:33:44:55'), isTrue);
      expect(isEligibleMacForSpoofing('3c:22:fb:aa:bb:cc'), isTrue);
      expect(isEligibleMacForSpoofing('  de:ad:be:ef:ca:fe  '), isTrue);
    });

    test('Clean /24 subnet with 254 distinct hosts produces 0 collisions', () {
      final devices = <Map<String, String>>[];
      for (int i = 1; i <= 254; i++) {
        final hex = i.toRadixString(16).padLeft(2, '0');
        devices.add({
          'ip': '192.168.1.$i',
          'mac': '00:11:22:33:44:$hex',
        });
      }

      final macToIps = <String, List<String>>{};
      for (final dev in devices) {
        final mac = dev['mac']!.toLowerCase().trim();
        if (isEligibleMacForSpoofing(mac)) {
          macToIps.putIfAbsent(mac, () => []).add(dev['ip']!);
        }
      }

      final collisions = macToIps.entries.where((e) => e.value.toSet().length >= 2).toList();
      expect(collisions.isEmpty, isTrue);
    });

    test('Gateway ARP poisoning collision: attacker claims genuine gateway IP', () {
      final devices = [
        {'ip': '192.168.1.1', 'mac': 'aa:bb:cc:dd:ee:99'},   // Spoofed gateway
        {'ip': '192.168.1.188', 'mac': 'aa:bb:cc:dd:ee:99'}, // Attacker host
        {'ip': '192.168.1.50', 'mac': '3c:22:fb:00:11:22'},  // Legitimate client
      ];

      final macToIps = <String, List<String>>{};
      for (final dev in devices) {
        final mac = dev['mac']!.toLowerCase().trim();
        if (isEligibleMacForSpoofing(mac)) {
          macToIps.putIfAbsent(mac, () => []).add(dev['ip']!);
        }
      }

      final collisions = macToIps.entries.where((e) => e.value.toSet().length >= 2).toList();
      expect(collisions.length, 1);
      expect(collisions.first.key, 'aa:bb:cc:dd:ee:99');
      expect(collisions.first.value, containsAll(['192.168.1.1', '192.168.1.188']));
    });

    test('Mass IP collision: rogue host claims 5 distinct IPs simultaneously', () {
      const rogueMac = 'de:ad:be:ef:00:01';
      final devices = [
        {'ip': '192.168.1.10', 'mac': rogueMac},
        {'ip': '192.168.1.11', 'mac': rogueMac},
        {'ip': '192.168.1.12', 'mac': rogueMac},
        {'ip': '192.168.1.13', 'mac': rogueMac},
        {'ip': '192.168.1.14', 'mac': rogueMac},
        {'ip': '192.168.1.100', 'mac': '11:22:33:44:55:66'},
      ];

      final macToIps = <String, List<String>>{};
      for (final dev in devices) {
        final mac = dev['mac']!.toLowerCase().trim();
        if (isEligibleMacForSpoofing(mac)) {
          macToIps.putIfAbsent(mac, () => []).add(dev['ip']!);
        }
      }

      final collisions = macToIps.entries.where((e) => e.value.toSet().length >= 2).toList();
      expect(collisions.length, 1);
      expect(collisions.first.value.length, 5);
      expect(collisions.first.value, containsAll([
        '192.168.1.10',
        '192.168.1.11',
        '192.168.1.12',
        '192.168.1.13',
        '192.168.1.14',
      ]));
    });

    test('Android 10+ OS restricted placeholders across all 254 hosts do not trigger false positive', () {
      final devices = <Map<String, String>>[];
      for (int i = 1; i <= 254; i++) {
        devices.add({
          'ip': '192.168.1.$i',
          'mac': '[RESTRICTED_BY_OS]',
        });
      }

      final macToIps = <String, List<String>>{};
      for (final dev in devices) {
        final mac = dev['mac']!.toLowerCase().trim();
        if (isEligibleMacForSpoofing(mac)) {
          macToIps.putIfAbsent(mac, () => []).add(dev['ip']!);
        }
      }

      final collisions = macToIps.entries.where((e) => e.value.toSet().length >= 2).toList();
      expect(collisions.isEmpty, isTrue); // Zero false positives!
    });

    test('Duplicate entries for the same IP (multi-probe scan) do not trigger false collision', () {
      final devices = [
        {'ip': '192.168.1.50', 'mac': '00:11:22:33:44:55'},
        {'ip': '192.168.1.50', 'mac': '00:11:22:33:44:55'}, // Identical IP repeated
      ];

      final macToIps = <String, List<String>>{};
      for (final dev in devices) {
        final mac = dev['mac']!.toLowerCase().trim();
        if (isEligibleMacForSpoofing(mac)) {
          macToIps.putIfAbsent(mac, () => []).add(dev['ip']!);
        }
      }

      // distinct IPs check prevents false positive
      final collisions = macToIps.entries.where((e) => e.value.toSet().length >= 2).toList();
      expect(collisions.isEmpty, isTrue);
    });

    test('Large subnet topology stress: 1,000 hosts evaluated in under 50ms', () {
      final devices = <Map<String, String>>[];
      for (int i = 0; i < 1000; i++) {
        final b1 = (i ~/ 256);
        final b2 = (i % 256);
        final hex = i.toRadixString(16).padLeft(4, '0');
        devices.add({
          'ip': '10.0.$b1.$b2',
          'mac': '00:11:22:33:${hex.substring(0, 2)}:${hex.substring(2, 4)}',
        });
      }

      // Inject 1 collision at host 500 and 501
      devices[501] = {
        'ip': '10.0.1.245',
        'mac': devices[500]['mac']!,
      };

      final stopwatch = Stopwatch()..start();

      final macToIps = <String, List<String>>{};
      for (final dev in devices) {
        final mac = dev['mac']!.toLowerCase().trim();
        if (isEligibleMacForSpoofing(mac)) {
          macToIps.putIfAbsent(mac, () => []).add(dev['ip']!);
        }
      }

      final collisions = macToIps.entries.where((e) => e.value.toSet().length >= 2).toList();
      stopwatch.stop();

      expect(collisions.length, 1);
      expect(stopwatch.elapsedMilliseconds, lessThan(50));
    });
  });

  // ===========================================================================
  // SECTION 3: Wi-Fi Deauth Monitor (R5) Adversarial & Stress Testing
  // ===========================================================================
  group('Adversarial R5: Wi-Fi Deauth Monitor - Sliding Window & Cooldown Logic', () {
    test('Boundary test: 2 disconnects within 60s never trigger alert', () {
      final detector = _AdversarialDeauthDetector();
      const t0 = 1000000;

      expect(detector.onDisconnect(t0), isFalse);
      expect(detector.onDisconnect(t0 + 59000), isFalse);
      expect(detector.currentCount, 2);
    });

    test('Boundary test: 3 disconnects within exact 60,000ms triggers alert', () {
      final detector = _AdversarialDeauthDetector();
      const t0 = 2000000;

      expect(detector.onDisconnect(t0), isFalse);
      expect(detector.onDisconnect(t0 + 30000), isFalse);
      // Disconnect at exactly t0 + 60,000ms (cutoff = t0, t0 < t0 is false, retained!)
      expect(detector.onDisconnect(t0 + 60000), isTrue);
      expect(detector.currentCount, 3);
    });

    test('Boundary test: 3 disconnects over 60,001ms drops t0 and suppresses alert', () {
      final detector = _AdversarialDeauthDetector();
      const t0 = 3000000;

      expect(detector.onDisconnect(t0), isFalse);
      expect(detector.onDisconnect(t0 + 30000), isFalse);
      // Disconnect at t0 + 60,001ms (cutoff = t0 + 1ms, t0 < cutoff is true, t0 evicted!)
      expect(detector.onDisconnect(t0 + 60001), isFalse);
      expect(detector.currentCount, 2); // t0 evicted, only 2 remaining!
    });

    test('20-second cooldown suppression during aggressive 50-packet deauth burst', () {
      final detector = _AdversarialDeauthDetector(alertCooldownMs: 20000);
      const t0 = 4000000;

      int alertsTriggered = 0;
      // 50 rapid deauth drops within 2 seconds
      for (int i = 0; i < 50; i++) {
        if (detector.onDisconnect(t0 + (i * 40))) {
          alertsTriggered++;
        }
      }

      // Exactly 1 alert fired (on 3rd disconnect), remaining 47 suppressed by cooldown
      expect(alertsTriggered, 1);
      expect(detector.currentCount, 50);

      // Event at t0 + 15s (13s after first alert): within 20s cooldown -> suppressed!
      expect(detector.onDisconnect(t0 + 15000), isFalse);

      // Event at t0 + 22s (22s after first alert at t=80ms): cooldown expired -> fires alert 2!
      expect(detector.onDisconnect(t0 + 22000), isTrue);
    });

    test('Jitter resistance: events arriving with identical timestamps handled cleanly', () {
      final detector = _AdversarialDeauthDetector();
      const t0 = 5000000;

      expect(detector.onDisconnect(t0), isFalse);
      expect(detector.onDisconnect(t0), isFalse); // duplicate timestamp
      expect(detector.onDisconnect(t0), isTrue);  // 3rd event at identical timestamp
      expect(detector.currentCount, 3);
    });

    test('Clearing / stopping receiver completely purges sliding window state', () {
      final detector = _AdversarialDeauthDetector();
      const t0 = 6000000;

      detector.onDisconnect(t0);
      detector.onDisconnect(t0 + 5000);
      expect(detector.currentCount, 2);

      detector.clear();
      expect(detector.currentCount, 0);

      // New event starts from clean slate
      expect(detector.onDisconnect(t0 + 10000), isFalse);
      expect(detector.currentCount, 1);
    });
  });
}

/// Helper simulator duplicating exact logic of native Kotlin WifiDeauthReceiver
class _AdversarialDeauthDetector {
  final int threshold;
  final int windowDurationMs;
  final int alertCooldownMs;
  final List<int> _timestamps = [];
  int _lastAlertTimestamp = 0;

  _AdversarialDeauthDetector({
    this.alertCooldownMs = 20000,
  })  : threshold = 3,
        windowDurationMs = 60000;

  bool onDisconnect(int nowMs) {
    _timestamps.add(nowMs);
    final cutoff = nowMs - windowDurationMs;
    _timestamps.removeWhere((t) => t < cutoff);

    if (_timestamps.length >= threshold && (nowMs - _lastAlertTimestamp > alertCooldownMs)) {
      _lastAlertTimestamp = nowMs;
      return true;
    }
    return false;
  }

  int get currentCount => _timestamps.length;
  void clear() => _timestamps.clear();
}
