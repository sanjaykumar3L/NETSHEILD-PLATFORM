import 'dart:async';
import 'package:flutter/services.dart';
import '../core/constants/security_constants.dart';
import '../models/threat_event.dart';
import '../models/network_device.dart';
import 'crypto_ledger_service.dart';

/// SubnetScanReport encapsulates the results of an ARP discovery scan.
class SubnetScanReport {
  final bool arpSpoofDetected;
  final String? spoofedMac;
  final List<String>? collidingIps;
  final int totalScanned;
  final List<NetworkDevice> devices;
  final bool couldNotRun;
  final String? failureReason;

  const SubnetScanReport({
    required this.arpSpoofDetected,
    this.spoofedMac,
    this.collidingIps,
    required this.totalScanned,
    required this.devices,
    this.couldNotRun = false,
    this.failureReason,
  });

  factory SubnetScanReport.fromMap(Map<dynamic, dynamic> map) {
    final rawDevices = map['devices'] as List? ?? [];
    final devicesList = rawDevices.map((d) {
      if (d is Map) {
        return NetworkDevice.fromPlatformMap(d);
      }
      return NetworkDevice(
        ip: '0.0.0.0',
        mac: '00:00:00:00:00:00',
        lastSeen: DateTime.now().toUtc(),
      );
    }).toList();

    List<String>? colliding;
    if (map['collidingIps'] is List) {
      colliding = (map['collidingIps'] as List).map((e) => e.toString()).toList();
    }

    return SubnetScanReport(
      arpSpoofDetected: map['arpSpoofDetected'] == true,
      spoofedMac: map['spoofedMac']?.toString(),
      collidingIps: colliding,
      totalScanned: (map['totalScanned'] as num?)?.toInt() ?? devicesList.length,
      devices: devicesList,
      couldNotRun: map['couldNotRun'] == true,
      failureReason: map['failureReason']?.toString(),
    );
  }
}

/// BadSslProbeResult encapsulates the outcome of a single BadSSL endpoint TLS probe.
class BadSslProbeResult {
  final String endpoint;
  final bool isSecure;
  final bool mitmDetected;
  final bool couldNotRun;
  final int? responseCode;
  final String details;

  const BadSslProbeResult({
    required this.endpoint,
    required this.isSecure,
    required this.mitmDetected,
    this.couldNotRun = false,
    this.responseCode,
    required this.details,
  });

  factory BadSslProbeResult.fromMap(Map<dynamic, dynamic> map) {
    return BadSslProbeResult(
      endpoint: map['endpoint']?.toString() ?? '',
      isSecure: map['isSecure'] == true,
      mitmDetected: map['mitmDetected'] == true,
      couldNotRun: map['couldNotRun'] == true,
      responseCode: (map['responseCode'] as num?)?.toInt(),
      details: map['details']?.toString() ?? '',
    );
  }
}

/// PlatformChannelsService coordinates all communication between Flutter
/// and native Android security services (Port Canary, ARP Scanner, BadSSL Prober,
/// and Wi-Fi Deauth Monitor), and streams threat events into the cryptographic ledger.
class PlatformChannelsService {
  static const MethodChannel _defaultMethodChannel =
      MethodChannel(SecurityConstants.methodChannelName);
  static const EventChannel _defaultEventChannel =
      EventChannel(SecurityConstants.eventChannelName);
  static const EventChannel _defaultConnectivityChannel =
      EventChannel('com.netshield.defense/connectivity_events');

  final MethodChannel _methodChannel;
  final EventChannel _eventChannel;
  final EventChannel _connectivityChannel;
  final Stream<dynamic>? _customEventStream;
  final Stream<dynamic>? _customConnectivityStream;

  StreamSubscription<ThreatEvent>? _ledgerSubscription;
  StreamController<ThreatEvent>? _internalEventController;

  PlatformChannelsService({
    MethodChannel methodChannel = _defaultMethodChannel,
    EventChannel eventChannel = _defaultEventChannel,
    EventChannel connectivityChannel = _defaultConnectivityChannel,
    Stream<dynamic>? customEventStream,
    Stream<dynamic>? customConnectivityStream,
  })  : _methodChannel = methodChannel,
        _eventChannel = eventChannel,
        _connectivityChannel = connectivityChannel,
        _customEventStream = customEventStream,
        _customConnectivityStream = customConnectivityStream;

  // ---------------------------------------------------------------------------
  // Requirement R1: Inbound Port Canary Honeypot
  // ---------------------------------------------------------------------------

  /// Starts the native background ServerSocket honeypot on [port] (default: 5555).
  Future<Map<String, dynamic>> startPortCanary({int port = 5555}) async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'startPortCanary',
        {'port': port},
      );
      return Map<String, dynamic>.from(result ?? {'status': 'ERROR', 'error': 'No listener status returned.'});
    } on PlatformException catch (e) {
      return {'status': 'ERROR', 'error': e.message};
    }
  }

  /// Stops the native background ServerSocket honeypot.
  Future<Map<String, dynamic>> stopPortCanary() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'stopPortCanary',
      );
      return Map<String, dynamic>.from(result ?? {'status': 'STOPPED'});
    } on PlatformException catch (e) {
      return {'status': 'ERROR', 'error': e.message};
    }
  }

  // ---------------------------------------------------------------------------
  // Requirement R2: Subnet Discovery & Live ARP Spoofing Detection
  // ---------------------------------------------------------------------------

  /// Performs a concurrent subnet scan and returns the discovered devices and ARP spoof status.
  Future<SubnetScanReport> scanSubnet({int timeoutMs = 200}) async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'scanSubnet',
        {'timeoutMs': timeoutMs},
      );
      if (result != null) {
        return SubnetScanReport.fromMap(result);
      }
      return const SubnetScanReport(
        arpSpoofDetected: false,
        totalScanned: 0,
        couldNotRun: true,
        failureReason: 'No native scan result available.',
        devices: [],
      );
    } on PlatformException catch (_) {
      return const SubnetScanReport(
        arpSpoofDetected: false,
        totalScanned: 0,
        couldNotRun: true,
        failureReason: 'No native scan result available.',
        devices: [],
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Requirement R3: Live BadSSL MITM Tester
  // ---------------------------------------------------------------------------

  /// Probes badssl.com canary endpoints and validates Android TLS handshake rejection.
  Future<List<BadSslProbeResult>> testBadSslMitm() async {
    try {
      final result = await _methodChannel.invokeListMethod<dynamic>(
        'testBadSslMitm',
      );
      if (result == null) return [];
      return result.map((item) {
        if (item is Map) {
          return BadSslProbeResult.fromMap(item);
        }
        return const BadSslProbeResult(
          endpoint: '',
          isSecure: false,
          couldNotRun: true,
          mitmDetected: false,
          details: 'Invalid result format',
        );
      }).toList();
    } on PlatformException catch (_) {
      return [];
    }
  }

  // ---------------------------------------------------------------------------
  // Requirement R5: Wi-Fi Disconnect Pattern Anomaly Monitor
  // ---------------------------------------------------------------------------

  /// Starts the native supplicant state BroadcastReceiver.
  Future<Map<String, dynamic>> startDisconnectMonitor() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'startDisconnectMonitor',
      );
      return Map<String, dynamic>.from(result ?? {'isMonitoring': true, 'threshold': 3});
    } on PlatformException catch (e) {
      return {'isMonitoring': false, 'error': e.message};
    }
  }

  /// Stops the native supplicant state BroadcastReceiver.
  Future<Map<String, dynamic>> stopDisconnectMonitor() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'stopDisconnectMonitor',
      );
      return Map<String, dynamic>.from(result ?? {'isMonitoring': false});
    } on PlatformException catch (e) {
      return {'isMonitoring': false, 'error': e.message};
    }
  }

  /// Historical backwards-compatibility alias for [startDisconnectMonitor].
  Future<Map<String, dynamic>> startDeauthMonitor() => startDisconnectMonitor();

  /// Historical backwards-compatibility alias for [stopDisconnectMonitor].
  Future<Map<String, dynamic>> stopDeauthMonitor() => stopDisconnectMonitor();

  // ---------------------------------------------------------------------------
  // Foreground Guard Service & Emergency Disconnect
  // ---------------------------------------------------------------------------

  /// Starts the Android Foreground GuardService for persistent background defense.
  Future<bool> startGuardService() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'startGuardService',
      );
      return result?['isGuardRunning'] == true;
    } on PlatformException {
      return false;
    }
  }

  /// Stops the Android Foreground GuardService.
  Future<bool> stopGuardService() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'stopGuardService',
      );
      return result?['isGuardRunning'] == true;
    } on PlatformException {
      return false;
    }
  }

  /// Checks if the background GuardService is currently active.
  Future<bool> isGuardServiceRunning() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'isGuardServiceRunning',
      );
      return result?['isGuardRunning'] == true;
    } on PlatformException {
      return false;
    }
  }

  /// Initiates immediate user-confirmed emergency disconnection from hostile Wi-Fi.
  Future<Map<String, dynamic>> emergencyDisconnectWifi() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'emergencyDisconnectWifi',
      );
      return Map<String, dynamic>.from(result ?? {'success': false});
    } on PlatformException catch (e) {
      return {'success': false, 'error': e.message};
    }
  }

  // ---------------------------------------------------------------------------
  // Battery Optimization Exemption (Directive Section 3)
  // ---------------------------------------------------------------------------

  /// Checks if the app is currently exempt from battery optimization.
  Future<bool> isIgnoringBatteryOptimizations() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'isIgnoringBatteryOptimizations',
      );
      return result?['isIgnoring'] == true;
    } on PlatformException {
      return true;
    }
  }

  /// Requests battery optimization exemption dialog.
  Future<bool> requestBatteryExemption({bool forcePrompt = false}) async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'requestBatteryExemption',
        {'forcePrompt': forcePrompt},
      );
      return result?['launched'] == true;
    } on PlatformException {
      return false;
    }
  }

  // ---------------------------------------------------------------------------
  // Detector Sweep & Verdict (Directive Section 1 & 3B)
  // ---------------------------------------------------------------------------

  /// Runs an on-demand full sweep across all active security detectors.
  Future<Map<String, dynamic>> runDetectorSweep() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'runDetectorSweep',
      );
      return Map<String, dynamic>.from(result ?? {});
    } on PlatformException catch (e) {
      return {'error': e.message};
    }
  }

  /// Gets the latest computed network verdict and detector results.
  Future<Map<String, dynamic>> getNetworkVerdict() async {
    try {
      final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
        'getNetworkVerdict',
      );
      return Map<String, dynamic>.from(result ?? {});
    } on PlatformException catch (e) {
      return {'error': e.message};
    }
  }

  // ---------------------------------------------------------------------------
  // M1 Cryptographic KeyStore Operations
  // ---------------------------------------------------------------------------

  /// Retrieves the hardware-isolated ECDSA public key from Android KeyStore.
  Future<Map<String, dynamic>> getForensicPublicKey() async {
    final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
      'getForensicPublicKey',
    );
    return Map<String, dynamic>.from(result ?? {});
  }

  /// Fetches real network connectivity status and active transport label from the OS (Finding H10).
  Future<Map<String, dynamic>> getConnectivityStatus() async {
    try {
      final res = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>('getConnectivityStatus');
      if (res != null) {
        return Map<String, dynamic>.from(res);
      }
    } catch (_) {}
    return {'type': 'none', 'label': 'No connection'};
  }

  /// Sets whether a specific detector is enabled for sweeps.
  Future<void> setDetectorEnabled(String detector, bool enabled) async {
    try {
      await _methodChannel.invokeMethod<void>(
        'setDetectorEnabled',
        {'detector': detector, 'enabled': enabled},
      );
    } catch (_) {}
  }

  /// Requests hardware-isolated signing of a block hash via ECDSA and HMAC.
  Future<Map<String, dynamic>> signLedgerBlock(String blockHashHex) async {
    final result = await _methodChannel.invokeMethod<Map<dynamic, dynamic>>(
      'signLedgerBlock',
      {'blockHashHex': blockHashHex},
    );
    return Map<String, dynamic>.from(result ?? {});
  }

  // ---------------------------------------------------------------------------
  // Asynchronous Threat Stream (EventChannel) & Crypto Ledger Binding
  // ---------------------------------------------------------------------------

  /// Stream of real-time security threat events received from native Android listeners.
  Stream<ThreatEvent> get threatEvents {
    final sourceStream = _customEventStream ?? _eventChannel.receiveBroadcastStream();
    return sourceStream
        .where((event) => event is Map)
        .map((event) => ThreatEvent.fromPlatformMap(event as Map));
  }

  /// Stream of real-time network transport state updates from native OS (Finding H10).
  Stream<Map<String, dynamic>> get connectivityEvents {
    final sourceStream = _customConnectivityStream ?? _connectivityChannel.receiveBroadcastStream();
    return sourceStream
        .where((event) => event is Map)
        .map((event) => Map<String, dynamic>.from(event as Map));
  }

  /// Binds incoming native threat events directly to [CryptoLedgerService],
  /// automatically recording each threat event into an immutable SHA-256 block.
  StreamSubscription<ThreatEvent> bindLedger(CryptoLedgerService ledger) {
    _ledgerSubscription?.cancel();
    _ledgerSubscription = threatEvents.listen(
      (threat) async {
        try {
          await ledger.appendEvent(
            eventType: threat.type,
            payload: threat.toLedgerPayload(),
          );
        } catch (_) {
          // Prevent unhandled stream errors from breaking the event listener
        }
      },
    );
    return _ledgerSubscription!;
  }

  /// Cancels active ledger stream subscription and frees resources.
  void dispose() {
    _ledgerSubscription?.cancel();
    _ledgerSubscription = null;
    _internalEventController?.close();
    _internalEventController = null;
  }
}
