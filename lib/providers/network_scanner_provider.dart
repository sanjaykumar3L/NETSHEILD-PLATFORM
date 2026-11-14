import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/network_device.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/platform_channels.dart';

/// NetworkScannerProvider manages local subnet host discovery and live ARP spoofing detection (Requirement R2).
///
/// Responsibilities:
/// 1. Triggers subnet discovery sweeps via [PlatformChannelsService.scanSubnet].
/// 2. Manages active list of discovered [NetworkDevice] hosts with IP, MAC, and vendor.
/// 3. Detects and flags confirmed live ARP spoofing attacks (multiple IPs sharing the same MAC).
/// 4. Categorizes devices into Gateways, Rogues, Known Vendors, and Unknowns.
class NetworkScannerProvider extends ChangeNotifier {
  final PlatformChannelsService _platformChannels;

  bool _isScanning = false;
  List<NetworkDevice> _devices = [];
  int _totalScanned = 0;
  bool _arpSpoofDetected = false;
  String? _spoofedMac;
  List<String> _collidingIps = [];
  DateTime? _lastScanTimestamp;
  String? _errorMessage;
  String _subnetRange = '192.168.1.0/24';

  NetworkScannerProvider({
    PlatformChannelsService? platformChannels,
  }) : _platformChannels = platformChannels ?? PlatformChannelsService() {
    _initSubscription();
  }

  StreamSubscription<ThreatEvent>? _arpSubscription;

  void _initSubscription() {
    _arpSubscription = _platformChannels.threatEvents.listen(
      (event) {
        if (event.type == SecurityConstants.eventArpSpoofDetected) {
          handleArpThreatEvent(event);
        }
      },
      onError: (_) {},
      cancelOnError: false,
    );
  }

  @override
  void dispose() {
    _arpSubscription?.cancel();
    super.dispose();
  }

  // ---------------------------------------------------------------------------
  // Getters
  // ---------------------------------------------------------------------------

  /// Whether a subnet scan is currently running.
  bool get isScanning => _isScanning;

  /// Unmodifiable list of all discovered network devices.
  List<NetworkDevice> get devices => List.unmodifiable(_devices);

  /// Number of active hosts discovered on the subnet.
  int get deviceCount => _devices.length;

  /// Total number of subnet addresses probed during the last scan.
  int get totalScanned => _totalScanned;

  /// Whether a confirmed live ARP spoofing attack is detected.
  bool get arpSpoofDetected => _arpSpoofDetected;

  /// MAC address involved in the active ARP spoofing attack, if detected.
  String? get spoofedMac => _spoofedMac;

  /// IP addresses colliding on the same MAC address during an ARP spoofing attack.
  List<String> get collidingIps => List.unmodifiable(_collidingIps);

  /// Timestamp when the most recent subnet scan completed.
  DateTime? get lastScanTimestamp => _lastScanTimestamp;

  /// Compatibility alias for UI last scan time.
  DateTime? get lastScanTime => _lastScanTimestamp;

  /// Error message from last failed scan, if any.
  String? get errorMessage => _errorMessage;

  /// Subnet target range descriptor.
  String get subnetRange => _subnetRange;

  /// Gateway devices discovered on the network.
  List<NetworkDevice> get gatewayDevices =>
      _devices.where((d) => d.isGateway).toList();

  /// Confirmed rogue or ARP-colliding devices discovered on the network.
  List<NetworkDevice> get rogueDevices => _devices.where((d) {
        if (d.isRogue) return true;
        if (_spoofedMac != null && d.mac.toLowerCase() == _spoofedMac!.toLowerCase()) {
          return true;
        }
        return false;
      }).toList();

  /// Unknown vendor devices requiring user attention.
  List<NetworkDevice> get unknownVendorDevices =>
      _devices.where((d) => d.vendor == 'Unknown Vendor' && !d.isGateway).toList();

  // ---------------------------------------------------------------------------
  // Operations
  // ---------------------------------------------------------------------------

  /// Initiates a local subnet discovery scan.
  /// [timeoutMs] specifies the per-socket non-blocking probe timeout in milliseconds.
  Future<SubnetScanReport> scanSubnet({int timeoutMs = 200}) async {
    _isScanning = true;
    _errorMessage = null;
    notifyListeners();

    try {
      final report = await _platformChannels.scanSubnet(timeoutMs: timeoutMs);

      _devices = List<NetworkDevice>.from(report.devices);
      _totalScanned = report.totalScanned;
      _errorMessage = report.couldNotRun ? report.failureReason ?? 'ARP unavailable.' : null;
      _arpSpoofDetected = report.arpSpoofDetected;
      _spoofedMac = report.spoofedMac;
      _collidingIps = report.collidingIps != null
          ? List<String>.from(report.collidingIps!)
          : [];
      _lastScanTimestamp = DateTime.now();

      _isScanning = false;
      notifyListeners();
      return report;
    } catch (e) {
      _isScanning = false;
      _errorMessage = 'Subnet scan failed: $e';
      notifyListeners();

      return SubnetScanReport(
        arpSpoofDetected: false,
        totalScanned: 0,
        devices: _devices,
      );
    }
  }

  /// Handles incoming live ARP spoofing threat event from native event stream.
  void handleArpThreatEvent(ThreatEvent event) {
    if (event.type != SecurityConstants.eventArpSpoofDetected) return;

    _arpSpoofDetected = true;
    _spoofedMac = event.payload['spoofedMac']?.toString();

    final colliding = event.payload['collidingIps'];
    if (colliding is List) {
      _collidingIps = colliding.map((e) => e.toString()).toList();
    }

    notifyListeners();
  }

  /// Clears discovered devices and active spoof alert state.
  void clearResults() {
    _lastScanTimestamp = null;
    _errorMessage = null;
    _devices.clear();
    _totalScanned = 0;
    _arpSpoofDetected = false;
    _spoofedMac = null;
    _collidingIps.clear();
    notifyListeners();
  }

  /// Updates configured subnet descriptor.
  void setSubnetRange(String subnet) {
    _subnetRange = subnet;
    notifyListeners();
  }
}
