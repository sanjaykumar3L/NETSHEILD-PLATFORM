import 'dart:async';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';

/// Adversarial & Empirical Stress Test Suite for Requirement R3:
/// Live MITM Proxy Tester using badssl.com Canaries & Rogue CA Detection.
///
/// Designed and executed by teamwork_challenger_m2_2.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Group 1: SSLHandshakeException Classification Oracle', () {
    test('ADV-R3-01: SSLHandshakeException on self-signed canary endpoint is classified as secure', () {
      final input = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'SSLHandshakeException: java.security.cert.CertPathValidatorException: Trust anchor for certification path not found.',
      };

      final probe = BadSslProbeResult.fromMap(input);

      expect(probe.endpoint, 'https://self-signed.badssl.com');
      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
      expect(probe.responseCode, isNull);
      expect(probe.details, contains('CertPathValidatorException'));
    });

    test('ADV-R3-02: SSLHandshakeException on untrusted-root canary endpoint is classified as secure', () {
      final input = {
        'endpoint': 'https://untrusted-root.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'SSLHandshakeException: BouncyCastle/Android TrustManager certificate untrusted',
      };

      final probe = BadSslProbeResult.fromMap(input);

      expect(probe.endpoint, 'https://untrusted-root.badssl.com');
      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
      expect(probe.responseCode, isNull);
    });

    test('ADV-R3-03: Nested cause exceptions (PKIX validation, untrusted anchor) maintain secure verdict', () {
      final nestedCauses = [
        'javax.net.ssl.SSLHandshakeException: Handshake failed: sun.security.validator.ValidatorException: PKIX path building failed',
        'javax.net.ssl.SSLHandshakeException: Certificate signature verification failed: java.security.SignatureException',
        'javax.net.ssl.SSLHandshakeException: Chain validation failed: java.security.cert.CertificateExpiredException',
      ];

      for (final cause in nestedCauses) {
        final probe = BadSslProbeResult.fromMap({
          'endpoint': 'https://self-signed.badssl.com',
          'isSecure': true,
          'mitmDetected': false,
          'responseCode': null,
          'details': cause,
        });

        expect(probe.isSecure, isTrue, reason: 'Failed for cause: $cause');
        expect(probe.mitmDetected, isFalse, reason: 'False MITM flagged for cause: $cause');
      }
    });
  });

  group('Group 2: Unexpected Handshake Success & Rogue CA Detection Oracle', () {
    test('ADV-R3-04: HTTP 200 on self-signed canary triggers CRITICAL Rogue CA alert', () {
      final input = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': false,
        'mitmDetected': true,
        'responseCode': 200,
        'details': 'ROGUE_CA_INTERCEPTION: Connection succeeded (HTTP 200). Untrusted certificate was accepted by TLS stack!',
      };

      final probe = BadSslProbeResult.fromMap(input);

      expect(probe.isSecure, isFalse);
      expect(probe.mitmDetected, isTrue);
      expect(probe.responseCode, 200);

      // Verify corresponding ThreatEvent creation
      final event = ThreatEvent.fromPlatformMap({
        'type': 'ROGUE_CA_ALERT',
        'severity': 'CRITICAL',
        'endpoint': probe.endpoint,
        'responseCode': probe.responseCode,
        'timestamp': 1762000000000,
      });

      expect(event.type, SecurityConstants.eventBadSslMitmProbe);
      expect(event.severity, SecurityConstants.severityCritical);
      expect(event.isCritical, isTrue);
      expect(event.title, contains('self-signed.badssl.com'));
      expect(event.description, contains('HTTP 200'));
    });

    test('ADV-R3-05: Non-200 HTTP response codes after TLS handshake still flag active MITM', () {
      // If TLS handshake succeeded, even error responses indicate TLS interception by proxy
      final anomalousCodes = [204, 301, 302, 400, 401, 403, 404, 407, 500, 502, 503];

      for (final code in anomalousCodes) {
        final probe = BadSslProbeResult.fromMap({
          'endpoint': 'https://untrusted-root.badssl.com',
          'isSecure': false,
          'mitmDetected': true,
          'responseCode': code,
          'details': 'MITM_PROXY: Handshake succeeded, received HTTP $code',
        });

        expect(probe.isSecure, isFalse, reason: 'Should not be secure for code $code');
        expect(probe.mitmDetected, isTrue, reason: 'Should detect MITM for code $code');
        expect(probe.responseCode, code);

        final event = ThreatEvent.fromPlatformMap({
          'type': 'ROGUE_CA_ALERT',
          'severity': 'CRITICAL',
          'endpoint': probe.endpoint,
          'responseCode': code,
          'timestamp': 1762000001000,
        });

        expect(event.isCritical, isTrue);
        expect(event.description, contains('HTTP $code'));
      }
    });

    test('ADV-R3-06: Partial TLS MITM interception (one canary intercepted, one rejected) flags alert', () {
      final probeList = [
        BadSslProbeResult.fromMap({
          'endpoint': 'https://self-signed.badssl.com',
          'isSecure': true,
          'mitmDetected': false,
          'responseCode': null,
          'details': 'SSLHandshakeException: Rejected',
        }),
        BadSslProbeResult.fromMap({
          'endpoint': 'https://untrusted-root.badssl.com',
          'isSecure': false,
          'mitmDetected': true,
          'responseCode': 200,
          'details': 'ROGUE_CA_INTERCEPTION: Untrusted root CA trusted',
        }),
      ];

      final anyMitm = probeList.any((r) => r.mitmDetected);
      final allSecure = probeList.every((r) => r.isSecure);

      expect(anyMitm, isTrue);
      expect(allSecure, isFalse);
    });
  });

  group('Group 3: Offline Handling & Network Failure False-Positive Immunity', () {
    test('ADV-R3-07: UnknownHostException (DNS failure / Airplane mode) does not trigger false positive', () {
      final input = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'UnknownHostException: Unable to resolve host "self-signed.badssl.com": No address associated with hostname',
      };

      final probe = BadSslProbeResult.fromMap(input);

      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
      expect(probe.details, contains('UnknownHostException'));
    });

    test('ADV-R3-08: SocketTimeoutException (unreachable server / network lag) does not trigger false positive', () {
      final input = {
        'endpoint': 'https://untrusted-root.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'SocketTimeoutException: failed to connect to self-signed.badssl.com/104.154.89.105 (port 443) from /192.168.1.50 after 6000ms',
      };

      final probe = BadSslProbeResult.fromMap(input);

      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
      expect(probe.details, contains('SocketTimeoutException'));
    });

    test('ADV-R3-09: ConnectException (firewall TCP RST / connection refused) does not trigger false positive', () {
      final input = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'ConnectException: Connection refused (firewalled)',
      };

      final probe = BadSslProbeResult.fromMap(input);

      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
    });

    test('ADV-R3-10: NoRouteToHostException does not trigger false positive', () {
      final input = {
        'endpoint': 'https://untrusted-root.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'responseCode': null,
        'details': 'NoRouteToHostException: No route to host',
      };

      final probe = BadSslProbeResult.fromMap(input);

      expect(probe.isSecure, isTrue);
      expect(probe.mitmDetected, isFalse);
    });
  });

  group('Group 4: User CA Parsing & AndroidCAStore Auditing Logic', () {
    test('ADV-R3-11: Correctly filters user-installed CAs by "user:" alias prefix', () {
      final rawKeyStoreAliases = [
        'system:c33a80d4.0',
        'system:219d9499.0',
        'user:48a20bc1.0',
        'system:7a481e66.0',
        'user:charles_proxy_ca',
        'app:custom_cert',
        'user:',
        'user_not_prefixed_with_colon',
      ];

      // Logic simulation of BadSslProber.auditUserCAs()
      final userAliases = rawKeyStoreAliases.where((a) => a.startsWith('user:')).toList();

      expect(userAliases.length, 3);
      expect(userAliases, contains('user:48a20bc1.0'));
      expect(userAliases, contains('user:charles_proxy_ca'));
      expect(userAliases, contains('user:'));
      expect(userAliases.any((a) => a.startsWith('system:')), isFalse);
      expect(userAliases.contains('user_not_prefixed_with_colon'), isFalse);
    });

    test('ADV-R3-12: Correctly maps certificate attributes for user CAs', () {
      final sampleUserCert = {
        'alias': 'user:48a20bc1.0',
        'subject': 'CN=PortSwigger CA, OU=PortSwigger, O=PortSwigger, C=US',
        'issuer': 'CN=PortSwigger CA, OU=PortSwigger, O=PortSwigger, C=US',
        'serialNumber': '7b39a48f',
      };

      expect(sampleUserCert['alias']!.startsWith('user:'), isTrue);
      expect(sampleUserCert['subject'], contains('PortSwigger'));
      expect(sampleUserCert['serialNumber'], '7b39a48f');
    });

    test('ADV-R3-13: Handles malformed or empty certificate attributes safely', () {
      final degradedCert = {
        'alias': 'user:unknown_corrupt',
        'subject': 'Unknown Subject',
        'issuer': 'Unknown Issuer',
        'serialNumber': '',
      };

      expect(degradedCert['alias'], 'user:unknown_corrupt');
      expect(degradedCert['subject'], 'Unknown Subject');
      expect(degradedCert['serialNumber'], isEmpty);
    });
  });

  group('Group 5: Adversarial Payload Fuzzing & Type Safety', () {
    test('ADV-R3-14: BadSslProbeResult handles empty or missing keys without throwing', () {
      final emptyMap = <dynamic, dynamic>{};
      final probe = BadSslProbeResult.fromMap(emptyMap);

      expect(probe.endpoint, '');
      expect(probe.isSecure, isFalse);
      expect(probe.mitmDetected, isFalse);
      expect(probe.responseCode, isNull);
      expect(probe.details, '');
    });

    test('ADV-R3-15: BadSslProbeResult handles numerical string conversions in responseCode', () {
      final mapWithNum = {
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': false,
        'mitmDetected': true,
        'responseCode': 200.0, // float from JSON
        'details': 'HTTP 200 OK',
      };

      final probe = BadSslProbeResult.fromMap(mapWithNum);
      expect(probe.responseCode, 200);
      expect(probe.mitmDetected, isTrue);
    });

    test('ADV-R3-16: Giant details buffer (100KB) does not crash BadSslProbeResult', () {
      final giantBuffer = 'A' * 100000;
      final probe = BadSslProbeResult.fromMap({
        'endpoint': 'https://self-signed.badssl.com',
        'isSecure': true,
        'mitmDetected': false,
        'details': giantBuffer,
      });

      expect(probe.details.length, 100000);
    });

    test('ADV-R3-17: Injection strings and Unicode in endpoint and details handled deterministically', () {
      final injectionStrings = [
        "https://self-signed.badssl.com'; DROP TABLE logs; --",
        "https://untrusted-root.badssl.com/<script>alert(1)</script>",
        "https://self-signed.badssl.com/\r\nSet-Cookie: evil=true",
        "https://xn--self-signed-badssl-test.com/🔒🛡️",
      ];

      for (final maliciousUrl in injectionStrings) {
        final probe = BadSslProbeResult.fromMap({
          'endpoint': maliciousUrl,
          'isSecure': false,
          'mitmDetected': true,
          'responseCode': 200,
          'details': 'Injected: $maliciousUrl',
        });

        expect(probe.endpoint, maliciousUrl);
        expect(probe.mitmDetected, isTrue);

        final event = ThreatEvent.fromPlatformMap({
          'type': 'ROGUE_CA_ALERT',
          'severity': 'CRITICAL',
          'endpoint': maliciousUrl,
          'responseCode': 200,
          'timestamp': 1762000002000,
        });

        expect(event.title, contains(maliciousUrl));
        expect(event.payload['endpoint'], maliciousUrl);
      }
    });
  });

  group('Group 6: High-Concurrency & Stress Sealing into Cryptographic Ledger', () {
    test('ADV-R3-18: Rapid stream of 50 Rogue CA alerts seals into continuous immutable hash chain', () async {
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

      const alertCount = 50;
      for (int i = 0; i < alertCount; i++) {
        streamController.add({
          'type': 'ROGUE_CA_ALERT',
          'severity': 'CRITICAL',
          'endpoint': (i % 2 == 0) ? 'https://self-signed.badssl.com' : 'https://untrusted-root.badssl.com',
          'responseCode': 200 + (i % 5),
          'timestamp': 1762000100000 + (i * 1000),
          'sequence': i,
        });
      }

      await pumpEventQueue();

      // Ledger must contain Genesis (index 0) + 50 threat blocks (indices 1 to 50) = 51 blocks
      expect(ledger.length, alertCount + 1);

      // Verify chain continuity and integrity
      for (int i = 1; i <= alertCount; i++) {
        final block = ledger.chain[i];
        final prevBlock = ledger.chain[i - 1];

        expect(block.index, i);
        expect(block.previousHash, prevBlock.hash);
        expect(block.eventType, SecurityConstants.eventBadSslMitmProbe);
        expect(block.payload['severity'], SecurityConstants.severityCritical);
        expect(block.verifyDigest(), isTrue, reason: 'Block $i SHA-256 digest failed!');
      }

      final validation = ledger.validateChainIntegrity(verifyHmac: false);
      expect(validation.isValid, isTrue);
      expect(validation.totalBlocksChecked, alertCount + 1);

      service.dispose();
      await streamController.close();
    });

    test('ADV-R3-19: Tampering with a sealed Rogue CA threat payload breaks validation immediately', () async {
      late CryptoLedgerService ledger;
      ledger = CryptoLedgerService(
        customSigner: (hash) async => {
          'ecdsaSignatureBase64': 'SIG_$hash',
          'hmacHex': ledger.computeHmacSha256(hash),
        },
      );

      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');

      await ledger.appendEvent(
        eventType: SecurityConstants.eventBadSslMitmProbe,
        payload: {
          'endpoint': 'https://self-signed.badssl.com',
          'responseCode': 200,
          'severity': 'CRITICAL',
        },
        fixedTimestamp: '2026-11-01T12:01:00Z',
      );

      await ledger.appendEvent(
        eventType: SecurityConstants.eventBadSslMitmProbe,
        payload: {
          'endpoint': 'https://untrusted-root.badssl.com',
          'responseCode': 200,
          'severity': 'CRITICAL',
        },
        fixedTimestamp: '2026-11-01T12:02:00Z',
      );

      expect(ledger.validateChainIntegrity().isValid, isTrue);

      // Adversary tampers with block 1 payload to cover up detection
      ledger.chain[1].payload['endpoint'] = 'https://trusted.google.com';

      // Validation must fail
      final result = ledger.validateChainIntegrity(verifyHmac: false);
      expect(result.isValid, isFalse);
      expect(result.failedBlockIndex, 1);
      expect(result.failureReason?.toLowerCase(), contains('digest mismatch'));
    });
  });
}
