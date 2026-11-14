/// NetworkDevice represents an active host discovered during local subnet scanning.
class NetworkDevice {
  final String ip;
  final String mac;
  final String hostname;
  final String vendor;
  final bool isGateway;
  final bool isRogue;
  final DateTime lastSeen;

  const NetworkDevice({
    required this.ip,
    required this.mac,
    this.hostname = '',
    this.vendor = 'Unknown Vendor',
    this.isGateway = false,
    this.isRogue = false,
    required this.lastSeen,
  });

  /// Factory constructor for parsing native platform channel maps
  factory NetworkDevice.fromPlatformMap(Map<dynamic, dynamic> map) {
    return NetworkDevice(
      ip: map['ip']?.toString() ?? '0.0.0.0',
      mac: (map['mac']?.toString() ?? '00:00:00:00:00:00').toLowerCase(),
      hostname: map['hostname']?.toString() ?? '',
      vendor: map['vendor']?.toString() ?? 'Unknown Vendor',
      isGateway: map['isGateway'] == true,
      isRogue: map['isRogue'] == true,
      lastSeen: DateTime.now().toUtc(),
    );
  }

  /// Factory constructor for JSON deserialization
  factory NetworkDevice.fromJson(Map<String, dynamic> json) {
    return NetworkDevice(
      ip: json['ip'] as String? ?? '0.0.0.0',
      mac: (json['mac'] as String? ?? '00:00:00:00:00:00').toLowerCase(),
      hostname: json['hostname'] as String? ?? '',
      vendor: json['vendor'] as String? ?? 'Unknown Vendor',
      isGateway: json['isGateway'] as bool? ?? false,
      isRogue: json['isRogue'] as bool? ?? false,
      lastSeen: json['lastSeen'] != null
          ? DateTime.parse(json['lastSeen'] as String)
          : DateTime.now().toUtc(),
    );
  }

  /// Serializes NetworkDevice to JSON
  Map<String, dynamic> toJson() {
    return {
      'ip': ip,
      'mac': mac,
      'hostname': hostname,
      'vendor': vendor,
      'isGateway': isGateway,
      'isRogue': isRogue,
      'lastSeen': lastSeen.toIso8601String(),
    };
  }

  NetworkDevice copyWith({
    String? ip,
    String? mac,
    String? hostname,
    String? vendor,
    bool? isGateway,
    bool? isRogue,
    DateTime? lastSeen,
  }) {
    return NetworkDevice(
      ip: ip ?? this.ip,
      mac: mac ?? this.mac,
      hostname: hostname ?? this.hostname,
      vendor: vendor ?? this.vendor,
      isGateway: isGateway ?? this.isGateway,
      isRogue: isRogue ?? this.isRogue,
      lastSeen: lastSeen ?? this.lastSeen,
    );
  }

  @override
  String toString() =>
      'NetworkDevice(ip: $ip, mac: $mac, vendor: $vendor, isGateway: $isGateway, isRogue: $isRogue)';

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is NetworkDevice &&
          runtimeType == other.runtimeType &&
          ip == other.ip &&
          mac == other.mac &&
          isGateway == other.isGateway &&
          isRogue == other.isRogue;

  @override
  int get hashCode => ip.hashCode ^ mac.hashCode ^ isGateway.hashCode ^ isRogue.hashCode;
}
