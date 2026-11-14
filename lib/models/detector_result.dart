import 'block_severity.dart';

/// Status tiers for individual security detectors as specified in Directive Section 1.
enum DetectorStatus {
  clear,
  likely,
  confirmed,
  couldNotRun,
}

/// High-level tiered network verdict.
enum NetworkVerdict {
  trusted,
  caution,
  unsafe,
  unknown,
}

/// Result object for an individual detector inspection.
class DetectorResult {
  final String detectorName;
  final DetectorStatus status;
  final String evidence;

  const DetectorResult({
    required this.detectorName,
    required this.status,
    required this.evidence,
  });

  factory DetectorResult.fromMap(Map<dynamic, dynamic> map) {
    final statusStr = map['status']?.toString().toUpperCase() ?? 'COULD_NOT_RUN';
    DetectorStatus parsedStatus;
    switch (statusStr) {
      case 'CONFIRMED':
        parsedStatus = DetectorStatus.confirmed;
        break;
      case 'LIKELY':
        parsedStatus = DetectorStatus.likely;
        break;
      case 'COULD_NOT_RUN':
        parsedStatus = DetectorStatus.couldNotRun;
        break;
      case 'CLEAR':
        parsedStatus = DetectorStatus.clear;
        break;
      default:
        parsedStatus = DetectorStatus.couldNotRun;
        break;
    }

    return DetectorResult(
      detectorName: map['detectorName']?.toString() ?? 'UnknownDetector',
      status: parsedStatus,
      evidence: map['evidence']?.toString() ?? 'No evidence supplied.',
    );
  }

  Map<String, dynamic> toMap() {
    return {
      'detectorName': detectorName,
      'status': status == DetectorStatus.couldNotRun ? 'COULD_NOT_RUN' : status.name.toUpperCase(),
      'evidence': evidence,
    };
  }

  String get displayName {
    switch (detectorName) {
      case 'ArpScanner':
      case 'ArpBaseline':
        return 'ARP / Gateway Guard';
      case 'BadSslProber':
        return 'BadSSL TLS Prober';
      case 'DnsIntegrity':
        return 'DNS Spoof Integrity';
      case 'EvilTwin':
        return 'Evil-Twin Sentry';
      case 'PortCanary':
        return 'Port Canary Honeypot';
      case 'WifiDisconnect':
      case 'WifiDeauth':
        return 'Wi-Fi Disconnect Anomaly';
      default:
        return detectorName;
    }
  }

  String get statusLabel {
    switch (status) {
      case DetectorStatus.clear:
        return 'CLEAR';
      case DetectorStatus.likely:
        return 'LIKELY';
      case DetectorStatus.confirmed:
        return 'CONFIRMED';
      case DetectorStatus.couldNotRun:
        return 'COULD NOT RUN';
    }
  }
}

/// Evaluates overall network trustworthiness from detector results.
/// Rule from Directive Section 1 & Section 10:
/// - Only network-level detectors (ArpScanner, BadSslProber, DnsIntegrity, EvilTwin)
///   may drive the verdict to UNSAFE.
/// - WifiDisconnectReceiver and PortCanaryServer must NEVER independently drive the verdict to UNSAFE.
/// - If PortCanary intercepts a probe, or ANY detector reports LIKELY -> CAUTION
/// - Otherwise -> TRUSTED
NetworkVerdict computeVerdict(List<DetectorResult> results) {
  final ranCount = results.where((r) => r.status != DetectorStatus.couldNotRun).length;
  final confirmedThreats = results.where((r) => r.status == DetectorStatus.confirmed).toList();

  final hasConfirmedNetworkThreat = confirmedThreats.any(
    (r) => detectorSeverity(r.detectorName) == BlockSeverity.confirmed,
  );

  if (ranCount == 0) return NetworkVerdict.unknown;
  if (hasConfirmedNetworkThreat) return NetworkVerdict.unsafe;
  if (ranCount < results.length) return NetworkVerdict.caution; // partial coverage
  if (results.any((r) => r.status == DetectorStatus.likely) || confirmedThreats.isNotEmpty) {
    return NetworkVerdict.caution;
  }
  return NetworkVerdict.trusted;
}
