import 'ledger_block.dart';

/// Categorical severity classification for individual ledger blocks,
/// aligning forensic display with the Tiered Verdict Engine (§1.3 & §4.2.2).
enum BlockSeverity {
  clear,
  likely,
  confirmed,
  unknown,
}

/// Shared detector-to-severity mapping table (Directive Section 1 & Finding H9).
///
/// Determines the maximum severity classification a given detector or event category can produce,
/// aligning forensic display with the Tiered Verdict Engine (§1.3 & §10).
BlockSeverity detectorSeverity(String detectorName) {
  switch (detectorName) {
    case 'ArpScanner':
    case 'ARP_SCANNER':
    case 'ARP_SPOOF_ALERT':
    case 'ARP_SPOOF_DETECTED':
    case 'Device identity':
      return BlockSeverity.confirmed;

    case 'BadSslProber':
    case 'BADSSL_PROBER':
    case 'ROGUE_CA_ALERT':
    case 'BADSSL_MITM_PROBE':
    case 'Connection encryption':
      return BlockSeverity.confirmed;

    case 'DnsIntegrity':
    case 'DnsIntegrityChecker':
    case 'DNS_INTEGRITY':
    case 'DNS_SPOOF_DETECTED':
    case 'DNS_SPOOF_ALERT':
    case 'DNS integrity':
      return BlockSeverity.confirmed;

    case 'EvilTwin':
    case 'EvilTwinDetector':
    case 'EVIL_TWIN':
    case 'EVIL_TWIN_ALERT':
    case 'EVIL_TWIN_DETECTED':
    case 'Network identity':
      return BlockSeverity.confirmed;

    case 'PortCanary':
    case 'PORT_CANARY':
    case 'PORT_CANARY_PROBE':
    case 'Direct probe watch':
      return BlockSeverity.likely;

    case 'WifiDisconnect':
    case 'WIFI_DISCONNECT':
    case 'WifiDeauth':
    case 'WIFI_DEAUTH':
    case 'DEAUTH_FLOOD_ALERT':
    case 'DEAUTH_FLOOD_DETECTED':
    case 'DISCONNECT_ANOMALY':
    case 'Connection stability':
      return BlockSeverity.likely;

    case 'GENESIS':
    case 'SYSTEM_BOOT':
    case 'AUDIT_SNAPSHOT':
    case 'DETECTOR_SWEEP_COMPLETED':
      return BlockSeverity.clear;

    default:
      return BlockSeverity.unknown;
  }
}

/// Computes the unified categorical severity for a given [LedgerBlock].
///
/// Prevents heuristic desynchronization where port canaries or likely anomalies
/// were mistakenly displayed as confirmed/critical violations (Finding H9).
BlockSeverity blockSeverity(LedgerBlock block) {
  switch (block.eventType) {
    case 'PORT_CANARY_PROBE':
      return BlockSeverity.likely;

    case 'ARP_SPOOF_ALERT':
    case 'ARP_SPOOF_DETECTED':
      return BlockSeverity.confirmed;

    case 'DEAUTH_FLOOD_ALERT':
    case 'DEAUTH_FLOOD_DETECTED':
    case 'DISCONNECT_ANOMALY':
      return BlockSeverity.likely;

    case 'ROGUE_CA_ALERT':
    case 'BADSSL_MITM_PROBE':
      return BlockSeverity.confirmed;

    case 'DNS_SPOOF_DETECTED':
    case 'DNS_SPOOF_ALERT':
      final status = block.payload['status']?.toString().toUpperCase();
      if (status == 'LIKELY') return BlockSeverity.likely;
      return BlockSeverity.confirmed;

    case 'EVIL_TWIN_ALERT':
    case 'EVIL_TWIN_DETECTED':
      return BlockSeverity.confirmed;

    case 'GENESIS':
    case 'SYSTEM_BOOT':
    case 'AUDIT_SNAPSHOT':
    case 'DETECTOR_SWEEP_COMPLETED':
      return BlockSeverity.clear;

    default:
      final detector = block.payload['detectorName']?.toString() ??
          block.payload['detector']?.toString() ??
          block.eventType;
      final severityFromDetector = detectorSeverity(detector);
      if (severityFromDetector != BlockSeverity.unknown) {
        return severityFromDetector;
      }
      return BlockSeverity.unknown;
  }
}

