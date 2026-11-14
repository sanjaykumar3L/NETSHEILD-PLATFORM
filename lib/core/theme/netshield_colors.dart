import 'package:flutter/material.dart';

/// NetShield canonical design tokens for "Option A: Trustworthy" visual direction.
/// Defined per NetShield UI Implementation Directive Section 1.
class NetShieldColors {
  NetShieldColors._();

  // 1.2 Base palette (calm/default state)
  static const Color bgBase = Color(0xFFF6F7F9);
  static const Color surfaceCard = Color(0xFFFFFFFF);
  static const Color surfaceCardShadow = Color(0x0A101828); // rgba(16,24,40,.04)
  static const Color textPrimary = Color(0xFF16304F);
  static const Color textSecondary = Color(0xFF6B7280);
  static const Color textMuted = Color(0xFF9AA2AE);
  static const Color accentTeal = Color(0xFF4FD1C5);
  static const Color borderNeutral = Color(0xFFEDEDF0);

  // 1.3 Verdict-tier tokens
  // TRUSTED / CLEAR
  static const Color trustedText = Color(0xFF15A866);
  static const Color trustedBg = Color(0xFFEAFBF2);
  static const Color trustedHeroBg = Color(0xFF15371F);
  static const Color trustedHeroText = Color(0xFFE7FBEF);
  static const Color trustedHeroIcon = Color(0xFF4ADE80);

  // CAUTION / LIKELY
  static const Color cautionText = Color(0xFFB8860B);
  static const Color cautionBg = Color(0xFFFFF6E0);
  static const Color cautionHeroBg = Color(0xFF332505);
  static const Color cautionHeroText = Color(0xFFFEF3C7);
  static const Color cautionHeroIcon = Color(0xFFFBBF24);

  // UNSAFE / CONFIRMED
  static const Color unsafeText = Color(0xFFFF4136);
  static const Color unsafeIconDark = Color(0xFFFF6B5E);
  static const Color unsafeHeroBg = Color(0xFF2B0E0E);
  static const Color unsafeHeroText = Color(0xFFFEE2E2);

  // COULD_NOT_RUN
  static const Color couldNotRunText = Color(0xFF6B7280);
  static const Color couldNotRunBg = Color(0xFFF1F2F4);

  // 1.4 Alert surface tokens (Used only by Threat Alert)
  static const Color alertBg = Color(0xFF2B0E0E);
  static const Color alertIconCircle = Color(0xFF4A1414);
  static const Color alertIconStroke = Color(0xFFFF6B5E);
  static const Color alertLabel = Color(0xFFFF8A7F);
  static const Color alertBodyText = Color(0xFFE8B7B2);
  static const Color alertEvidenceCardBg = Color(0xFF3A1212);
  static const Color alertEvidenceLabel = Color(0xFFC98E88);
  static const Color alertEvidenceText = Color(0xFFF2D6D2);
  static const Color alertButtonPrimaryBg = Color(0xFFFF4136);
  static const Color alertButtonSecondaryBg = Color(0xFF4A1414);
  static const Color alertButtonSecondaryText = Color(0xFFFFD9D4);
  static const Color alertButtonTertiaryText = Color(0xFFC98E88);
}

/// Helper mapping detectorName -> display label per Directive Section 3.3.
String mapDetectorDisplayName(String detectorName) {
  switch (detectorName) {
    case 'ArpScanner':
    case 'ARP_SCANNER':
    case 'ARP_SPOOF_ALERT':
    case 'ARP_SPOOF_DETECTED':
    case 'ARP / Gateway Guard':
    case 'Device identity':
      return 'Device identity';
    case 'BadSslProber':
    case 'BADSSL_PROBER':
    case 'ROGUE_CA_ALERT':
    case 'BADSSL_MITM_PROBE':
    case 'BadSSL TLS Prober':
    case 'Connection encryption':
      return 'Connection encryption';
    case 'DnsIntegrityChecker':
    case 'DnsIntegrity':
    case 'DNS_INTEGRITY':
    case 'DNS_SPOOF_DETECTED':
    case 'DNS_SPOOF_ALERT':
    case 'DNS Spoof Integrity':
    case 'DNS integrity':
      return 'DNS integrity';
    case 'EvilTwinDetector':
    case 'EvilTwin':
    case 'EVIL_TWIN':
    case 'EVIL_TWIN_ALERT':
    case 'EVIL_TWIN_DETECTED':
    case 'Evil-Twin Sentry':
    case 'Network identity':
      return 'Network identity';
    case 'PortCanary':
    case 'PORT_CANARY':
    case 'PORT_CANARY_PROBE':
    case 'Port Canary Honeypot':
    case 'Direct probe watch':
      return 'Direct probe watch';
    case 'WifiDisconnect':
    case 'WIFI_DISCONNECT':
    case 'WifiDeauth':
    case 'WIFI_DEAUTH':
    case 'DEAUTH_FLOOD_ALERT':
    case 'DEAUTH_FLOOD_DETECTED':
    case 'DISCONNECT_ANOMALY':
    case 'Wi-Fi Disconnect Anomaly':
    case 'Connection stability':
      return 'Connection stability';
    case 'SYSTEM_BOOT':
      return 'System Initialization';
    case 'AUDIT_SNAPSHOT':
      return 'Forensic Snapshot';
    case 'DETECTOR_SWEEP_COMPLETED':
      return 'Sweep Completed';
    default:
      return detectorName;
  }
}

