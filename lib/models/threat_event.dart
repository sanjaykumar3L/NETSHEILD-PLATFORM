import 'package:capstone/core/constants/security_constants.dart';

/// ThreatEvent represents an immutable security threat detected by native
/// network monitors or cryptographic verification systems.
class ThreatEvent {
  final String id;
  final String type;
  final String severity;
  final DateTime timestamp;
  final String title;
  final String description;
  final Map<String, dynamic> payload;

  const ThreatEvent({
    required this.id,
    required this.type,
    required this.severity,
    required this.timestamp,
    required this.title,
    required this.description,
    required this.payload,
  });

  /// Factory constructor parsing raw platform channel EventChannel map payloads
  factory ThreatEvent.fromPlatformMap(Map<dynamic, dynamic> map) {
    final type = map['type']?.toString() ?? SecurityConstants.eventGenesis;
    final severity = map['severity']?.toString() ?? SecurityConstants.severityInfo;
    final timestampMs = map['timestamp'] is int
        ? map['timestamp'] as int
        : (map['timestamp'] is num
            ? (map['timestamp'] as num).toInt()
            : DateTime.now().millisecondsSinceEpoch);
    final timestamp = DateTime.fromMillisecondsSinceEpoch(timestampMs, isUtc: true);

    // Normalize type string across variations (e.g. ARP_SPOOF_ALERT vs ARP_SPOOF_DETECTED)
    final normalizedType = _normalizeEventType(type);

    final cleanPayload = <String, dynamic>{};
    map.forEach((key, value) {
      cleanPayload[key.toString()] = value;
    });

    final title = _deriveTitle(normalizedType, cleanPayload);
    final description = _deriveDescription(normalizedType, cleanPayload);
    final id = 'threat_${timestampMs}_${cleanPayload.hashCode.abs()}';

    return ThreatEvent(
      id: id,
      type: normalizedType,
      severity: severity,
      timestamp: timestamp,
      title: title,
      description: description,
      payload: cleanPayload,
    );
  }

  /// Factory constructor for JSON deserialization
  factory ThreatEvent.fromJson(Map<String, dynamic> json) {
    return ThreatEvent(
      id: json['id'] as String? ?? 'threat_${DateTime.now().millisecondsSinceEpoch}',
      type: json['type'] as String? ?? SecurityConstants.eventGenesis,
      severity: json['severity'] as String? ?? SecurityConstants.severityInfo,
      timestamp: json['timestamp'] != null
          ? DateTime.parse(json['timestamp'] as String)
          : DateTime.now().toUtc(),
      title: json['title'] as String? ?? 'Security Event',
      description: json['description'] as String? ?? '',
      payload: json['payload'] is Map
          ? Map<String, dynamic>.from(json['payload'] as Map)
          : <String, dynamic>{},
    );
  }

  /// Serializes ThreatEvent to JSON
  Map<String, dynamic> toJson() {
    return {
      'id': id,
      'type': type,
      'severity': severity,
      'timestamp': timestamp.toIso8601String(),
      'title': title,
      'description': description,
      'payload': payload,
    };
  }

  /// Converts threat event to payload structure expected by CryptoLedgerService
  Map<String, dynamic> toLedgerPayload() {
    final map = Map<String, dynamic>.from(payload);
    map['threatId'] = id;
    map['eventType'] = type;
    map['severity'] = severity;
    map['eventTitle'] = title;
    map['eventDescription'] = description;
    map['eventIsoTimestamp'] = timestamp.toIso8601String();
    return map;
  }

  bool get isCritical => severity == SecurityConstants.severityCritical;
  bool get isHigh => severity == SecurityConstants.severityHigh;
  bool get isMedium => severity == SecurityConstants.severityMedium;
  bool get isLow => severity == SecurityConstants.severityLow;

  static String _normalizeEventType(String rawType) {
    switch (rawType) {
      case SecurityConstants.eventPortCanaryProbe:
        return SecurityConstants.eventPortCanaryProbe;
      case 'ARP_SPOOF_ALERT':
      case SecurityConstants.eventArpSpoofDetected:
        return SecurityConstants.eventArpSpoofDetected;
      case 'ROGUE_CA_ALERT':
      case SecurityConstants.eventBadSslMitmProbe:
        return SecurityConstants.eventBadSslMitmProbe;
      case 'DISCONNECT_ANOMALY':
      case 'DEAUTH_FLOOD_ALERT':
      case 'DEAUTH_FLOOD_DETECTED':
      case SecurityConstants.eventDisconnectAnomaly:
        return SecurityConstants.eventDisconnectAnomaly;
      case 'DNS_SPOOF_ALERT':
      case SecurityConstants.eventDnsSpoofDetected:
        return SecurityConstants.eventDnsSpoofDetected;
      case 'EVIL_TWIN_ALERT':
      case SecurityConstants.eventEvilTwinDetected:
        return SecurityConstants.eventEvilTwinDetected;
      default:
        return rawType;
    }
  }

  static String _deriveTitle(String type, Map<String, dynamic> payload) {
    switch (type) {
      case SecurityConstants.eventPortCanaryProbe:
        final attackerIp = payload['attackerIp'] ?? 'Unknown Host';
        final targetPort = payload['targetPort'] ?? 'unknown';
        return 'Port Canary Probe Detected ($attackerIp:$targetPort)';
      case SecurityConstants.eventArpSpoofDetected:
        final spoofedMac = payload['spoofedMac'] ?? 'Unknown MAC';
        return 'Confirmed Live ARP Spoofing Attack ($spoofedMac)';
      case SecurityConstants.eventBadSslMitmProbe:
        final endpoint = payload['endpoint'] ?? 'badssl.com';
        return 'Rogue CA / TLS Interception Detected ($endpoint)';
      case SecurityConstants.eventDeauthFloodDetected:
        final count = payload['disconnectCount'] ?? 3;
        return 'Wi-Fi Disconnect Anomaly ($count drops / 60s)';
      case SecurityConstants.eventDnsSpoofDetected:
        final domain = payload['targetDomain'] ?? 'domain';
        return 'Confirmed DNS Spoofing / Hijacking ($domain)';
      case SecurityConstants.eventEvilTwinDetected:
        final ssid = payload['ssid'] ?? 'Wi-Fi';
        return 'Evil-Twin / AP Security Anomaly ($ssid)';
      default:
        return 'Security Threat Event: $type';
    }
  }

  static String _deriveDescription(String type, Map<String, dynamic> payload) {
    if (payload['description'] != null && payload['description'].toString().isNotEmpty) {
      return payload['description'].toString();
    }
    switch (type) {
      case SecurityConstants.eventPortCanaryProbe:
        final ip = payload['attackerIp'] ?? 'Unknown';
        final port = payload['attackerPort'] ?? 0;
        final target = payload['targetPort'] ?? 'unknown';
        return 'Decoy honeypot on port $target intercepted an unauthorized inbound probe from $ip:$port. Client socket closed instantly.';
      case SecurityConstants.eventArpSpoofDetected:
        final mac = payload['spoofedMac'] ?? 'Unknown MAC';
        final ips = payload['collidingIps'];
        return 'Multiple IP addresses ($ips) share hardware MAC address $mac. Active MITM ARP cache poisoning in progress!';
      case SecurityConstants.eventBadSslMitmProbe:
        final endpoint = payload['endpoint'] ?? 'badssl.com';
        final code = payload['responseCode'];
        return 'Connection to untrusted endpoint $endpoint unexpectedly succeeded (HTTP $code). Rogue root CA or TLS proxy interception confirmed.';
      case SecurityConstants.eventDeauthFloodDetected:
        final count = payload['disconnectCount'] ?? 3;
        final sec = payload['windowSeconds'] ?? 60;
        return 'Detected $count Wi-Fi supplicant disconnections within $sec seconds. Unusual disconnect pattern — possible disruption attack (low-confidence heuristic).';
      case SecurityConstants.eventDnsSpoofDetected:
        final domain = payload['targetDomain'] ?? 'domain';
        final ips = payload['localIps'] ?? payload['collidingIps'] ?? '';
        return 'Local DNS for $domain resolved to bogon / diverted IP(s) $ips diverging from DoH.';
      case SecurityConstants.eventEvilTwinDetected:
        final ssid = payload['ssid'] ?? 'network';
        return 'Security profile anomaly detected on SSID $ssid: encryption downgrade or rogue BSSID detected.';
      default:
        return payload.toString();
    }
  }

  @override
  String toString() => 'ThreatEvent(id: $id, type: $type, severity: $severity, title: $title)';

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is ThreatEvent &&
          runtimeType == other.runtimeType &&
          id == other.id &&
          type == other.type &&
          severity == other.severity;

  @override
  int get hashCode => id.hashCode ^ type.hashCode ^ severity.hashCode;
}
