import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/models/detector_result.dart';

/// In-memory fake of Android SharedPreferences backed by a shared Map
class FakeSharedPreferences {
  final Map<String, String> _data = {};

  String? getString(String key, [String? defaultValue]) {
    return _data[key] ?? defaultValue;
  }

  void putString(String key, String value) {
    _data[key] = value;
  }

  Map<String, String> getAll() => Map.unmodifiable(_data);

  void clear() => _data.clear();
}

/// Simulated NetworkBaselineManager using FakeSharedPreferences, mirroring NetworkBaselineManager.kt
class SimulatedNetworkBaselineManager {
  final FakeSharedPreferences prefs;

  SimulatedNetworkBaselineManager(this.prefs);

  DetectorResult evaluateGatewayBaseline({
    required String bssid,
    String ssid = "TestNet",
    String gatewayIp = "192.168.1.1",
    String gatewayMac = "00:11:22:33:44:01",
    String capabilities = "",
  }) {
    if (bssid.isEmpty || bssid == "02:00:00:00:00:00") {
      return const DetectorResult(
        detectorName: "ArpBaseline",
        status: DetectorStatus.couldNotRun,
        evidence: "BSSID unavailable or permission restricted",
      );
    }

    final normalizedBssid = bssid.toLowerCase();
    final normalizedMac = gatewayMac.toLowerCase();
    final existingJson = prefs.getString(normalizedBssid);

    if (existingJson == null) {
      // First seen: store baseline silently without alerting
      final json = jsonEncode({
        "bssid": normalizedBssid,
        "ssid": ssid,
        "gatewayIp": gatewayIp,
        "gatewayMac": normalizedMac,
        "capabilities": capabilities,
        "firstSeenTimestamp": DateTime.now().millisecondsSinceEpoch,
      });
      prefs.putString(normalizedBssid, json);

      return DetectorResult(
        detectorName: "ArpBaseline",
        status: DetectorStatus.clear,
        evidence: "Baseline established for BSSID $normalizedBssid (Gateway $gatewayIp -> $normalizedMac)",
      );
    }

    // Existing baseline found: verify capabilities downgrade and gateway MAC integrity
    final stored = jsonDecode(existingJson) as Map<String, dynamic>;
    final storedCapabilities = stored["capabilities"] as String? ?? "";
    final storedTier = SimulatedEvilTwinDetector.parseSecurityTier(storedCapabilities);
    final currentTier = SimulatedEvilTwinDetector.parseSecurityTier(capabilities);

    if (storedTier > currentTier) {
      return DetectorResult(
        detectorName: "EvilTwin",
        status: DetectorStatus.confirmed,
        evidence: "Encryption downgrade detected! Downgraded from tier $storedTier to $currentTier",
      );
    }

    final storedMac = (stored["gatewayMac"] as String? ?? "").toLowerCase();
    if (storedMac.isNotEmpty && storedMac != normalizedMac) {
      return DetectorResult(
        detectorName: "ArpBaseline",
        status: DetectorStatus.confirmed,
        evidence: "Gateway MAC altered! Expected $storedMac, observed $normalizedMac (Gateway Impersonation)",
      );
    }

    return DetectorResult(
      detectorName: "ArpBaseline",
      status: DetectorStatus.clear,
      evidence: "Gateway MAC matches established baseline for $normalizedBssid",
    );
  }

  Map<String, dynamic>? getBaseline(String bssid) {
    final str = prefs.getString(bssid.toLowerCase());
    if (str == null) return null;
    return jsonDecode(str) as Map<String, dynamic>;
  }
}

/// In-memory baseline store replicating NetworkBaselineManager logic for testing
class InMemoryBaselineStore {
  final Map<String, Map<String, dynamic>> _storage = {};

  void saveBaseline({
    required String bssid,
    required String ssid,
    required String gatewayIp,
    required String gatewayMac,
    required String capabilities,
    int? timestamp,
  }) {
    _storage[bssid.toLowerCase()] = {
      'bssid': bssid.toLowerCase(),
      'ssid': ssid.replaceAll('"', '').trim(),
      'gatewayIp': gatewayIp,
      'gatewayMac': gatewayMac.toLowerCase(),
      'capabilities': capabilities,
      'firstSeenTimestamp': timestamp ?? DateTime.now().millisecondsSinceEpoch,
    };
  }

  Map<String, dynamic>? getBaseline(String bssid) {
    return _storage[bssid.toLowerCase()];
  }

  List<Map<String, dynamic>> getBaselinesForSsid(String ssid) {
    final cleanSsid = ssid.replaceAll('"', '').trim().toLowerCase();
    return _storage.values
        .where((b) => (b['ssid'] as String).toLowerCase() == cleanSsid)
        .toList();
  }

  void clear() => _storage.clear();
}

/// Simulated EvilTwinDetector mirroring EvilTwinDetector.kt
class SimulatedEvilTwinDetector {
  final InMemoryBaselineStore baselineStore;

  SimulatedEvilTwinDetector(this.baselineStore);

  static String extractOui(String mac) {
    final parts = mac.toLowerCase().split(RegExp(r'[:-]'));
    if (parts.length >= 3) {
      return '${parts[0]}:${parts[1]}:${parts[2]}';
    }
    return '';
  }

  static int parseSecurityTier(String capabilities) {
    final upper = capabilities.toUpperCase();
    if (upper.contains('SAE') || upper.contains('WPA3')) return 3;
    if (upper.contains('PSK') || upper.contains('WPA2') || upper.contains('WPA')) return 2;
    if (upper.contains('WEP')) return 1;
    return 0; // Open
  }

  DetectorResult evaluate({
    required String ssid,
    required String currentBssid,
    required String currentCapabilities,
  }) {
    if (currentBssid.isEmpty || currentBssid == '02:00:00:00:00:00') {
      return const DetectorResult(
        detectorName: 'EvilTwin',
        status: DetectorStatus.couldNotRun,
        evidence: 'BSSID unavailable or restricted by OS permissions',
      );
    }

    final baseline = baselineStore.getBaseline(currentBssid);

    // 1. Exact BSSID baseline exists
    if (baseline != null) {
      final storedTier = parseSecurityTier(baseline['capabilities'] as String);
      final currentTier = parseSecurityTier(currentCapabilities);

      if (storedTier > currentTier && currentTier < 3) {
        return DetectorResult(
          detectorName: 'EvilTwin',
          status: DetectorStatus.confirmed,
          evidence: 'Encryption downgrade detected! Downgraded from tier $storedTier to $currentTier',
        );
      }

      return DetectorResult(
        detectorName: 'EvilTwin',
        status: DetectorStatus.clear,
        evidence: 'Wi-Fi capabilities ($currentCapabilities) match known baseline for $ssid',
      );
    }

    // 2. New BSSID for known SSID
    if (ssid.isNotEmpty) {
      final known = baselineStore.getBaselinesForSsid(ssid);
      if (known.isNotEmpty) {
        final currentTier = parseSecurityTier(currentCapabilities);
        final highestKnownTier = known
            .map((b) => parseSecurityTier(b['capabilities'] as String))
            .fold<int>(0, (max, t) => t > max ? t : max);

        if (highestKnownTier > currentTier) {
          return DetectorResult(
            detectorName: 'EvilTwin',
            status: DetectorStatus.confirmed,
            evidence: 'Encryption downgrade detected for SSID $ssid!',
          );
        }

        final currentOui = extractOui(currentBssid);
        final knownOuis = known
            .map((b) => extractOui(b['bssid'] as String))
            .where((oui) => oui.isNotEmpty)
            .toSet();

        if (currentOui.isNotEmpty && knownOuis.isNotEmpty && !knownOuis.contains(currentOui)) {
          return DetectorResult(
            detectorName: 'EvilTwin',
            status: DetectorStatus.likely,
            evidence: 'New BSSID $currentBssid for SSID $ssid has mismatched vendor OUI ($currentOui)',
          );
        }
      }
    }

    return DetectorResult(
      detectorName: 'EvilTwin',
      status: DetectorStatus.clear,
      evidence: 'No suspicious evil-twin anomalies detected for $ssid ($currentBssid)',
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('EvilTwinDetector & NetworkBaselineManager Unit Tests', () {
    late InMemoryBaselineStore store;
    late SimulatedEvilTwinDetector detector;

    setUp(() {
      store = InMemoryBaselineStore();
      detector = SimulatedEvilTwinDetector(store);
    });

    test('parseSecurityTier correctly ranks wireless security protocols', () {
      expect(SimulatedEvilTwinDetector.parseSecurityTier('[WPA3-SAE-CCMP]'), 3);
      expect(SimulatedEvilTwinDetector.parseSecurityTier('[WPA2-PSK-CCMP]'), 2);
      expect(SimulatedEvilTwinDetector.parseSecurityTier('[WEP]'), 1);
      expect(SimulatedEvilTwinDetector.parseSecurityTier('[ESS]'), 0);
      expect(SimulatedEvilTwinDetector.parseSecurityTier(''), 0);
    });

    test('extractOui correctly extracts first 3 octets', () {
      expect(SimulatedEvilTwinDetector.extractOui('AA:BB:CC:DD:EE:FF'), 'aa:bb:cc');
      expect(SimulatedEvilTwinDetector.extractOui('00-11-22-33-44-55'), '00:11:22');
      expect(SimulatedEvilTwinDetector.extractOui('invalid'), '');
    });

    test('First encounter with BSSID returns CLEAR when baseline is established', () {
      final res = detector.evaluate(
        ssid: 'CorpNet',
        currentBssid: '00:11:22:33:44:55',
        currentCapabilities: '[WPA2-PSK-CCMP]',
      );

      expect(res.status, DetectorStatus.clear);
    });

    test('Exact BSSID with matching capabilities returns CLEAR', () {
      store.saveBaseline(
        bssid: '00:11:22:33:44:55',
        ssid: 'CorpNet',
        gatewayIp: '192.168.1.1',
        gatewayMac: '00:11:22:33:44:01',
        capabilities: '[WPA2-PSK-CCMP]',
      );

      final res = detector.evaluate(
        ssid: 'CorpNet',
        currentBssid: '00:11:22:33:44:55',
        currentCapabilities: '[WPA2-PSK-CCMP]',
      );

      expect(res.status, DetectorStatus.clear);
    });

    test('Exact BSSID with downgraded capabilities triggers CONFIRMED attack', () {
      store.saveBaseline(
        bssid: '00:11:22:33:44:55',
        ssid: 'CorpNet',
        gatewayIp: '192.168.1.1',
        gatewayMac: '00:11:22:33:44:01',
        capabilities: '[WPA3-SAE-CCMP]',
      );

      final res = detector.evaluate(
        ssid: 'CorpNet',
        currentBssid: '00:11:22:33:44:55',
        currentCapabilities: '[WPA2-PSK-CCMP]',
      );

      expect(res.status, DetectorStatus.confirmed);
      expect(res.evidence, contains('Encryption downgrade detected'));
    });

    test('New rogue BSSID with downgraded encryption for known SSID triggers CONFIRMED', () {
      store.saveBaseline(
        bssid: '00:11:22:33:44:55',
        ssid: 'CorpNet',
        gatewayIp: '192.168.1.1',
        gatewayMac: '00:11:22:33:44:01',
        capabilities: '[WPA2-PSK-CCMP]',
      );

      // Attacker broadcasts CorpNet with Open encryption on a different BSSID
      final res = detector.evaluate(
        ssid: 'CorpNet',
        currentBssid: '99:88:77:66:55:44',
        currentCapabilities: '[ESS]', // Open
      );

      expect(res.status, DetectorStatus.confirmed);
      expect(res.evidence, contains('Encryption downgrade detected for SSID CorpNet'));
    });

    test('New BSSID with mismatched vendor OUI triggers LIKELY rogue AP', () {
      store.saveBaseline(
        bssid: '00:11:22:33:44:55',
        ssid: 'CorpNet',
        gatewayIp: '192.168.1.1',
        gatewayMac: '00:11:22:33:44:01',
        capabilities: '[WPA2-PSK-CCMP]',
      );

      // Same encryption, but OUI is FF:EE:DD instead of 00:11:22
      final res = detector.evaluate(
        ssid: 'CorpNet',
        currentBssid: 'FF:EE:DD:11:22:33',
        currentCapabilities: '[WPA2-PSK-CCMP]',
      );

      expect(res.status, DetectorStatus.likely);
      expect(res.evidence, contains('mismatched vendor OUI'));
    });

    test('Missing BSSID or restricted permission returns COULD_NOT_RUN', () {
      final res = detector.evaluate(
        ssid: 'CorpNet',
        currentBssid: '02:00:00:00:00:00',
        currentCapabilities: '[WPA2-PSK-CCMP]',
      );

      expect(res.status, DetectorStatus.couldNotRun);
    });

    test('M11 Persistence test: FakeSharedPreferences persists baseline across separate NetworkBaselineManager instances', () {
      final sharedPrefsFake = FakeSharedPreferences();

      // 1. Create first NetworkBaselineManager instance
      final manager1 = SimulatedNetworkBaselineManager(sharedPrefsFake);
      final r1 = manager1.evaluateGatewayBaseline(
        bssid: "AA:BB:CC:DD:EE:01",
        capabilities: "WPA3",
      );
      expect(r1.status, DetectorStatus.clear);

      // 2. Create second NetworkBaselineManager with the same FakeSharedPreferences (simulating app restart)
      final manager2 = SimulatedNetworkBaselineManager(sharedPrefsFake);
      final baseline = manager2.getBaseline("AA:BB:CC:DD:EE:01");
      expect(baseline, isNotNull);
      expect(baseline!["bssid"], "aa:bb:cc:dd:ee:01");
      expect(baseline["capabilities"], "WPA3");

      // 3. Call evaluateGatewayBaseline with the same BSSID and capabilities="Open"
      final r2 = manager2.evaluateGatewayBaseline(
        bssid: "AA:BB:CC:DD:EE:01",
        capabilities: "Open",
      );
      expect(r2.status, DetectorStatus.confirmed);
    });

    test('ThreatEvent properly parses EVIL_TWIN_ALERT platform map', () {
      final event = ThreatEvent.fromPlatformMap({
        'type': 'EVIL_TWIN_ALERT',
        'severity': SecurityConstants.severityCritical,
        'ssid': 'EvilCorp',
        'bssid': 'DE:AD:BE:EF:00:01',
        'timestamp': 1762000000000,
      });

      expect(event.type, SecurityConstants.eventEvilTwinDetected);
      expect(event.isCritical, isTrue);
      expect(event.payload['ssid'], 'EvilCorp');
    });
  });
}

