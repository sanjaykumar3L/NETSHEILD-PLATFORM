import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/platform_channels.dart';

/// CanaryStatus defines the operational lifecycle state of the ServerSocket honeypot.
enum CanaryStatus {
  stopped,
  starting,
  listening,
  stopping,
  error,
}

/// PortCanaryProvider manages the inbound TCP port canary honeypot (Requirement R1).
///
/// Responsibilities:
/// 1. Lifecycle management for native background ServerSocket (listening/stopped).
/// 2. OS-assigned or user-selected decoy port.
/// 3. Invocations of [PlatformChannelsService.startPortCanary] and [PlatformChannelsService.stopPortCanary].
/// 4. Recording and tracking unauthorized probe attempts, attacker IPs, and timestamps.
class PortCanaryProvider extends ChangeNotifier {
  final PlatformChannelsService _platformChannels;
  StreamSubscription<ThreatEvent>? _canarySubscription;

  CanaryStatus _status = CanaryStatus.stopped;
  int _selectedPort = 0;
  int? _activePort;
  final List<ThreatEvent> _probeEvents = [];
  String? _errorMessage;

  PortCanaryProvider({
    PlatformChannelsService? platformChannels,
  }) : _platformChannels = platformChannels ?? PlatformChannelsService() {
    _initSubscription();
  }

  void _initSubscription() {
    _canarySubscription = _platformChannels.threatEvents.listen(
      (event) {
        if (event.type == SecurityConstants.eventPortCanaryProbe) {
          recordProbe(event);
        }
      },
      onError: (_) {},
      cancelOnError: false,
    );
  }

  @override
  void dispose() {
    _canarySubscription?.cancel();
    super.dispose();
  }

  // ---------------------------------------------------------------------------
  // Getters
  // ---------------------------------------------------------------------------

  /// Current lifecycle state of the canary honeypot.
  CanaryStatus get status => _status;

  /// Whether the canary ServerSocket is currently open and actively listening.
  bool get isListening => _status == CanaryStatus.listening;

  /// Whether the canary is currently starting up or shutting down.
  bool get isBusy => _status == CanaryStatus.starting || _status == CanaryStatus.stopping;

  /// Compatibility alias for UI loading state.
  bool get isLoading => isBusy;

  /// Currently configured decoy port (0 requests an OS-assigned port).
  int get selectedPort => _selectedPort;

  /// Port currently bound and listening natively, or selected decoy port if stopped.
  int get activePort => _activePort ?? _selectedPort;

  /// Unmodifiable list of intercepted probe incidents.
  List<ThreatEvent> get probeEvents => List.unmodifiable(_probeEvents);

  /// Compatibility alias for UI probe list.
  List<ThreatEvent> get probesList => probeEvents;

  /// Total count of unauthorized probes detected.
  int get totalProbes => _probeEvents.length;

  /// The most recent probe incident, or null if no probes recorded.
  ThreatEvent? get latestProbe => _probeEvents.isNotEmpty ? _probeEvents.first : null;

  /// IP address of the most recent probe attacker.
  String? get lastAttackerIp => latestProbe?.payload['attackerIp']?.toString();

  /// Source port of the most recent probe attacker.
  int? get lastAttackerPort => (latestProbe?.payload['attackerPort'] as num?)?.toInt();

  /// Timestamp of the most recent probe.
  DateTime? get lastProbeTimestamp => latestProbe?.timestamp;

  /// Error message from last operation failure, if any.
  String? get errorMessage => _errorMessage;

  // ---------------------------------------------------------------------------
  // Operations
  // ---------------------------------------------------------------------------

  /// Starts the native background ServerSocket honeypot on [port] (or [_selectedPort]).
  Future<bool> startCanary({int? port}) async {
    final targetPort = port ?? _selectedPort;

    // Validate port range
    if (targetPort != 0 && (targetPort < 1024 || targetPort > 65535)) {
      _errorMessage = 'Invalid unprivileged port: $targetPort (must be 1024-65535)';
      _status = CanaryStatus.error;
      notifyListeners();
      return false;
    }

    _status = CanaryStatus.starting;
    _errorMessage = null;
    notifyListeners();

    try {
      final response = await _platformChannels.startPortCanary(port: targetPort);
      final statusStr = response['status']?.toString();

      final activePort = (response['port'] as num?)?.toInt() ?? targetPort;
      if (statusStr == 'LISTENING' && activePort >= 1024 && activePort <= 65535) {
        _status = CanaryStatus.listening;
        _activePort = activePort;
        _selectedPort = targetPort;
        notifyListeners();
        return true;
      } else {
        _status = CanaryStatus.error;
        _errorMessage = response['error']?.toString() ?? 'Failed to bind port canary';
        notifyListeners();
        return false;
      }
    } catch (e) {
      _status = CanaryStatus.error;
      _errorMessage = e.toString();
      notifyListeners();
      return false;
    }
  }

  /// Stops the active native ServerSocket honeypot.
  Future<bool> stopCanary() async {
    _status = CanaryStatus.stopping;
    notifyListeners();

    try {
      final response = await _platformChannels.stopPortCanary();
      final statusStr = response['status']?.toString();

      if (statusStr == 'STOPPED' || statusStr == null) {
        _status = CanaryStatus.stopped;
        _activePort = null;
        notifyListeners();
        return true;
      } else {
        _status = CanaryStatus.error;
        _errorMessage = response['error']?.toString() ?? 'Failed to stop port canary';
        notifyListeners();
        return false;
      }
    } catch (e) {
      _status = CanaryStatus.error;
      _errorMessage = e.toString();
      notifyListeners();
      return false;
    }
  }

  /// Convenient toggle method for UI switch/button controls.
  Future<bool> toggleCanary() async {
    if (isListening) {
      return await stopCanary();
    } else {
      return await startCanary();
    }
  }

  /// Sets the desired decoy port.
  /// If the canary is already listening, restarts it on the new port.
  Future<void> setSelectedPort(int port) async {
    if (port != 0 && (port < 1024 || port > 65535)) {
      _errorMessage = 'Invalid unprivileged port: $port';
      notifyListeners();
      return;
    }

    _selectedPort = port;
    if (isListening) {
      await stopCanary();
      await startCanary(port: port);
    } else {
      notifyListeners();
    }
  }

  /// Compatibility alias for setSelectedPort.
  Future<void> setPort(int port) => setSelectedPort(port);

  /// Records an incoming probe event emitted by the native event channel.
  void recordProbe(ThreatEvent event) {
    if (event.type != SecurityConstants.eventPortCanaryProbe) return;

    _probeEvents.insert(0, event);
    if (_probeEvents.length > 50) {
      _probeEvents.removeLast();
    }
    notifyListeners();
  }

  /// Compatibility alias for widget tests.
  void recordProbeEvent(ThreatEvent event) => recordProbe(event);

  /// Clears recorded probe history.
  void clearProbeHistory() {
    _probeEvents.clear();
    notifyListeners();
  }
}
