class SecurityConstants {
  static const String appName = 'NetShield';
  static const String appVersion = '4.0.0';
  static const String reportSchemaVersion = '1.0.0';

  // Platform Channels
  static const String methodChannelName = 'com.netshield.defense/security_channel';
  static const String eventChannelName = 'com.netshield.defense/security_events';

  // Cryptographic Constants
  static const String genesisPreviousHash =
      '0000000000000000000000000000000000000000000000000000000000000000';
  static const String ecdsaAlgorithm = 'SHA256withECDSA';
  static const String ecdsaCurve = 'secp256r1';
  static const String hmacAlgorithm = 'HmacSHA256';

  // Event Types
  static const String eventGenesis = 'GENESIS';
  static const String eventPortCanaryProbe = 'PORT_CANARY_PROBE';
  static const String eventArpSpoofDetected = 'ARP_SPOOF_DETECTED';
  static const String eventBadSslMitmProbe = 'BADSSL_MITM_PROBE';
  static const String eventDisconnectAnomaly = 'DISCONNECT_ANOMALY';
  @Deprecated('Renamed to eventDisconnectAnomaly in Finding C8 for naming honesty')
  static const String eventDeauthFloodDetected = eventDisconnectAnomaly;
  static const String eventDnsSpoofDetected = 'DNS_SPOOF_DETECTED';
  static const String eventEvilTwinDetected = 'EVIL_TWIN_DETECTED';
  static const String eventDetectorSweepCompleted = 'DETECTOR_SWEEP_COMPLETED';
  static const String eventAuditSnapshot = 'AUDIT_SNAPSHOT';

  // Detector Canonical IDs
  static const String detectorArpScanner = 'ArpScanner';
  static const String detectorBadSslProber = 'BadSslProber';
  static const String detectorDnsIntegrity = 'DnsIntegrity';
  static const String detectorEvilTwin = 'EvilTwin';
  static const String detectorPortCanary = 'PortCanary';
  static const String detectorWifiDisconnect = 'WifiDisconnect';
  @Deprecated('Renamed to detectorWifiDisconnect in Finding C8 for naming honesty')
  static const String detectorWifiDeauth = detectorWifiDisconnect;

  static const Map<String, String> detectorDisplayToId = {
    'Device identity': detectorArpScanner,
    'Connection encryption': detectorBadSslProber,
    'DNS integrity': detectorDnsIntegrity,
    'Network identity': detectorEvilTwin,
    'Direct probe watch': detectorPortCanary,
    'Connection stability': detectorWifiDisconnect,
  };

  // Threat Severities
  static const String severityInfo = 'INFO';
  static const String severityLow = 'LOW';
  static const String severityMedium = 'MEDIUM';
  static const String severityHigh = 'HIGH';
  static const String severityCritical = 'CRITICAL';
}
