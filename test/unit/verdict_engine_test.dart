import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/models/detector_result.dart';

void main() {
  group('computeVerdict Tests (H1 & H2)', () {
    test('all couldNotRun results returns UNKNOWN (H1)', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
      ];
      expect(computeVerdict(results), NetworkVerdict.unknown);
    });

    test('empty results list returns UNKNOWN (H1)', () {
      expect(computeVerdict([]), NetworkVerdict.unknown);
    });

    test('4 couldNotRun + 2 clear returns CAUTION (Defect 5)', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
      ];
      expect(computeVerdict(results), NetworkVerdict.caution);
    });

    test('1 couldNotRun + 5 clear returns CAUTION (Defect 5)', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
      ];
      expect(computeVerdict(results), NetworkVerdict.caution);
    });

    test('1 couldNotRun + 1 confirmed (ARP) + 4 clear returns UNSAFE (Defect 5)', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.confirmed, evidence: 'MAC collision'),
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.unsafe);
    });

    test('1 couldNotRun + 1 confirmed (PortCanary) + 4 clear returns CAUTION (Defect 5)', () {
      final results = [
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.confirmed, evidence: 'Probe intercepted'),
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.couldNotRun, evidence: 'N/A'),
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.caution);
    });

    test('all clear results returns TRUSTED', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.trusted);
    });

    test('any likely result returns CAUTION', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.likely, evidence: 'CGNAT proxy'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.caution);
    });

    test('portCanary confirmed alone returns CAUTION (never UNSAFE)', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.confirmed, evidence: 'Probe intercepted'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.caution);
    });

    test('wifiDisconnect confirmed alone returns CAUTION (never UNSAFE)', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.clear, evidence: 'Nominal'),
        const DetectorResult(detectorName: 'WifiDisconnect', status: DetectorStatus.confirmed, evidence: 'Rapid disconnects'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.caution);
    });

    test('arpScanner confirmed returns UNSAFE', () {
      final results = [
        const DetectorResult(detectorName: 'ArpScanner', status: DetectorStatus.confirmed, evidence: 'MAC collision'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.unsafe);
    });

    test('badSslProber confirmed returns UNSAFE', () {
      final results = [
        const DetectorResult(detectorName: 'BadSslProber', status: DetectorStatus.confirmed, evidence: 'Rogue CA'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.unsafe);
    });

    test('dnsIntegrity confirmed returns UNSAFE', () {
      final results = [
        const DetectorResult(detectorName: 'DnsIntegrity', status: DetectorStatus.confirmed, evidence: 'Bogon IP'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.unsafe);
    });

    test('evilTwin confirmed returns UNSAFE', () {
      final results = [
        const DetectorResult(detectorName: 'EvilTwin', status: DetectorStatus.confirmed, evidence: 'Downgraded security'),
        const DetectorResult(detectorName: 'PortCanary', status: DetectorStatus.clear, evidence: 'Nominal'),
      ];
      expect(computeVerdict(results), NetworkVerdict.unsafe);
    });
  });
}
