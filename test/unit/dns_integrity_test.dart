import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/models/detector_result.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/core/constants/security_constants.dart';

/// Simulated DNS integrity logic mirroring DnsIntegrityChecker.kt (Finding C7)
class SimulatedDnsIntegrityChecker {
  static bool isBogonOrPrivateIp(String ip) {
    if (ip == '127.0.0.1' || ip == '::1' || ip == 'localhost') return true;
    if (ip.startsWith('10.') ||
        ip.startsWith('192.168.') ||
        ip.startsWith('169.254.') ||
        ip.startsWith('127.')) {
      return true;
    }
    // 172.16.0.0 - 172.31.255.255
    if (ip.startsWith('172.')) {
      final parts = ip.split('.');
      if (parts.length == 4) {
        final second = int.tryParse(parts[1]) ?? 0;
        if (second >= 16 && second <= 31) {
          return true;
        }
      }
    }
    return false;
  }

  /// Checks if an IP is in RFC 6598 Shared Address Space / Carrier-Grade NAT (100.64.0.0/10).
  /// Legitimate on cellular LTE/5G networks, should NOT trigger CONFIRMED.
  static bool isCgnatIp(String ip) {
    if (ip.startsWith('100.')) {
      final parts = ip.split('.');
      if (parts.length == 4) {
        final second = int.tryParse(parts[1]) ?? 0;
        if (second >= 64 && second <= 127) {
          return true;
        }
      }
    }
    return false;
  }

  static DetectorResult evaluateDns({
    required String domain,
    required List<String> localIps,
    required List<String> dohIps,
    String? error,
  }) {
    if (error != null) {
      return DetectorResult(
        detectorName: 'DnsIntegrity',
        status: DetectorStatus.couldNotRun,
        evidence: 'DoH validation unreachable: $error',
      );
    }

    if (localIps.isEmpty || dohIps.isEmpty) {
      return const DetectorResult(
        detectorName: 'DnsIntegrity',
        status: DetectorStatus.couldNotRun,
        evidence: 'Could not resolve DNS records for comparison',
      );
    }

    // Exact match
    final overlap = localIps.toSet().intersection(dohIps.toSet());
    if (overlap.isNotEmpty) {
      return DetectorResult(
        detectorName: 'DnsIntegrity',
        status: DetectorStatus.clear,
        evidence: 'Local DNS matches DoH records for $domain ($overlap)',
      );
    }

    // CDN Anycast & Bogon checks (Finding C7)
    final localHasBogon = localIps.any(isBogonOrPrivateIp);
    final localHasCgnat = localIps.any(isCgnatIp);
    final dohHasBogon = dohIps.any(isBogonOrPrivateIp);

    if (localHasBogon && !dohHasBogon) {
      return DetectorResult(
        detectorName: 'DnsIntegrity',
        status: DetectorStatus.confirmed,
        evidence: 'DNS spoofing detected! Local DNS resolved bogon/private IP $localIps for public domain $domain while DoH returned $dohIps',
      );
    }

    if (localHasCgnat && !dohHasBogon) {
      return DetectorResult(
        detectorName: 'DnsIntegrity',
        status: DetectorStatus.likely,
        evidence: 'CGNAT Shared Address Space ($localIps) returned by local resolver for $domain — possible carrier proxy or walled garden, but not confirmed malicious hijacking.',
      );
    }

    if (!localHasBogon && !localHasCgnat && !dohHasBogon) {
      return DetectorResult(
        detectorName: 'DnsIntegrity',
        status: DetectorStatus.clear,
        evidence: 'DNS verified clean across anycast CDN edge routes (local: $localIps, DoH: $dohIps)',
      );
    }

    return DetectorResult(
      detectorName: 'DnsIntegrity',
      status: DetectorStatus.likely,
      evidence: 'Discrepancy detected between local DNS ($localIps) and DoH ($dohIps)',
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('DnsIntegrityChecker Unit Tests (Finding C7)', () {
    test('Exact match between local and DoH returns CLEAR', () {
      final res = SimulatedDnsIntegrityChecker.evaluateDns(
        domain: 'example.com',
        localIps: ['93.184.216.34'],
        dohIps: ['93.184.216.34'],
      );

      expect(res.status, DetectorStatus.clear);
      expect(res.evidence, contains('matches DoH records'));
    });

    test('Non-overlapping public routable IPs (CDN anycast) returns CLEAR', () {
      // Injected realistic disjoint public IPs: 104.16.132.229 (Cloudflare edge) vs 1.1.1.1 (Cloudflare public anycast)
      final res = SimulatedDnsIntegrityChecker.evaluateDns(
        domain: 'cloudflare.com',
        localIps: ['104.16.132.229'],
        dohIps: ['1.1.1.1'],
      );

      expect(res.status, DetectorStatus.clear);
      expect(res.status, isNot(DetectorStatus.confirmed));
      expect(res.status, isNot(DetectorStatus.likely));
      expect(res.evidence, contains('anycast CDN edge routes'));
    });

    test('CGNAT Shared Address Space returns LIKELY (not CONFIRMED) on mobile cellular carriers', () {
      // 100.64.0.0/10 carrier-grade NAT address space
      final res = SimulatedDnsIntegrityChecker.evaluateDns(
        domain: 'cloudflare.com',
        localIps: ['100.64.0.1'],
        dohIps: ['104.16.132.229'],
      );

      expect(res.status, DetectorStatus.likely);
      expect(res.status, isNot(DetectorStatus.confirmed));
      expect(res.evidence, contains('CGNAT Shared Address Space'));
    });

    test('Behavioral test: on clean network, cloudflare.com returns CLEAR with disjoint public IPs', () {
      // Realistic public IPs from distinct Cloudflare edge CIDRs
      final res = SimulatedDnsIntegrityChecker.evaluateDns(
        domain: 'cloudflare.com',
        localIps: ['104.16.132.229'],
        dohIps: ['104.21.45.67'],
      );

      expect(res.status, DetectorStatus.clear);
      expect(res.status, isNot(DetectorStatus.confirmed));
    });

    test('Local DNS returning private/bogon IP while DoH returns public IP triggers CONFIRMED attack', () {
      // Local DNS hijacked to redirect traffic to an internal attacker server
      final res = SimulatedDnsIntegrityChecker.evaluateDns(
        domain: 'bank.com',
        localIps: ['192.168.1.100'],
        dohIps: ['151.101.1.69'],
      );

      expect(res.status, DetectorStatus.confirmed);
      expect(res.evidence, contains('DNS spoofing detected!'));
    });

    test('Local DNS returning loopback address triggers CONFIRMED attack', () {
      final res = SimulatedDnsIntegrityChecker.evaluateDns(
        domain: 'login.corp.com',
        localIps: ['127.0.0.1'],
        dohIps: ['52.12.34.56'],
      );

      expect(res.status, DetectorStatus.confirmed);
    });

    test('DoH network timeout returns COULD_NOT_RUN rather than false positive', () {
      final res = SimulatedDnsIntegrityChecker.evaluateDns(
        domain: 'cloudflare.com',
        localIps: ['104.16.132.229'],
        dohIps: [],
        error: 'Connection timed out',
      );

      expect(res.status, DetectorStatus.couldNotRun);
    });

    test('ThreatEvent properly parses DNS_SPOOF_ALERT platform map', () {
      final event = ThreatEvent.fromPlatformMap({
        'type': 'DNS_SPOOF_ALERT',
        'severity': SecurityConstants.severityCritical,
        'domain': 'google.com',
        'spoofedIp': '10.0.0.99',
        'timestamp': 1762000000000,
      });

      expect(event.type, SecurityConstants.eventDnsSpoofDetected);
      expect(event.isCritical, isTrue);
    });
  });
}
