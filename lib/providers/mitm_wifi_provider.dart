import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/platform_channels.dart';

/// MitmWifiProvider integrates live BadSSL canary TLS testing (Requirement R3)
/// and native 802.11 Wi-Fi Deauthentication flooding anomaly monitoring (Requirement R5).
///
/// Responsibilities:
/// 1. Executes real TLS handshakes to badssl.com canaries (self-signed, untrusted-root).
/// 2. Verifies expected SSLHandshakeException rejections; flags unexpected success as active MITM proxy / rogue CA injection.
/// 3. Controls native Wi-Fi supplicant BroadcastReceiver (startDeauthMonitor/stopDeauthMonitor).
/// 4. Detects and alerts on rapid 802.11 deauth drops within a sliding 60-second window.
class MitmWifiProvider extends ChangeNotifier {
  final PlatformChannelsService _platformChannels;

  // ---------------------------------------------------------------------------
  // BadSSL MITM Prober State
  // ---------------------------------------------------------------------------
  bool _isProbingMitm = false;
  List<BadSslProbeResult> _mitmProbeResults = [];
  bool _mitmDetected = false;
  DateTime? _lastMitmProbeTimestamp;
  String? _mitmErrorMessage;

  // ---------------------------------------------------------------------------
  // Wi-Fi Deauthentication Anomaly Monitor State
  // ---------------------------------------------------------------------------
  bool _isDeauthMonitoring = false;
  int _deauthThreshold = 3;
  int _disconnectsInLast60s = 0;
  bool _deauthFloodDetected = false;
  DateTime? _lastDeauthAlertTimestamp;
  final List<ThreatEvent> _deauthAlertHistory = [];
  String? _deauthErrorMessage;

  MitmWifiProvider({
    PlatformChannelsService? platformChannels,
  }) : _platformChannels = platformChannels ?? PlatformChannelsService() {
    _initSubscription();
  }

  StreamSubscription<ThreatEvent>? _deauthSubscription;

  void _initSubscription() {
    _deauthSubscription = _platformChannels.threatEvents.listen(
      (event) {
        if (event.type == SecurityConstants.eventDisconnectAnomaly ||
            event.type == 'DEAUTH_FLOOD_ALERT') {
          handleDeauthThreatEvent(event);
        }
      },
      onError: (_) {},
      cancelOnError: false,
    );
  }

  @override
  void dispose() {
    _deauthSubscription?.cancel();
    super.dispose();
  }

  // ---------------------------------------------------------------------------
  // MITM Getters
  // ---------------------------------------------------------------------------

  /// Whether a live BadSSL probe is currently underway.
  bool get isProbingMitm => _isProbingMitm;

  /// Compatibility alias for prober state in UI/tests.
  bool get isProbing => _isProbingMitm;

  /// Unmodifiable list of probe outcomes across badssl.com canary endpoints.
  List<BadSslProbeResult> get mitmProbeResults =>
      List.unmodifiable(_mitmProbeResults);

  /// Compatibility alias for probe results list.
  List<BadSslProbeResult> get probeResults => mitmProbeResults;

  /// Whether an active MITM proxy or rogue CA was detected.
  bool get mitmDetected => _mitmDetected;

  /// Compatibility alias for UI alert checks.
  bool get rogueCaDetected => _mitmDetected;

  /// Timestamp when the most recent BadSSL probe completed.
  DateTime? get lastMitmProbeTimestamp => _lastMitmProbeTimestamp;

  /// Error message from last failed probe execution, if any.
  String? get mitmErrorMessage => _mitmErrorMessage;

  /// Whether all tested canary endpoints successfully rejected untrusted TLS certificates.
  bool get isTlsStackSecure =>
      _mitmProbeResults.isNotEmpty &&
      !_mitmDetected &&
      _mitmProbeResults.every((r) => r.isSecure);

  // ---------------------------------------------------------------------------
  // Wi-Fi Deauth Monitor Getters
  // ---------------------------------------------------------------------------

  /// Whether native 802.11 supplicant state monitoring is active.
  bool get isDeauthMonitoring => _isDeauthMonitoring;

  /// Sliding 60-second window threshold for triggering a deauth flood alert (default: 3).
  int get deauthThreshold => _deauthThreshold;

  /// Compatibility alias for threshold.
  int get threshold => _deauthThreshold;

  /// Number of Wi-Fi disconnect events observed in the current 60-second window.
  int get disconnectsInLast60s => _disconnectsInLast60s;

  /// Compatibility alias for disconnect count in UI.
  int get disconnectCountIn60s => _disconnectsInLast60s;

  /// Whether rapid 802.11 deauthentication flooding is actively flagged.
  bool get deauthFloodDetected => _deauthFloodDetected;

  /// Timestamp of the most recent deauth flood alert.
  DateTime? get lastDeauthAlertTimestamp => _lastDeauthAlertTimestamp;

  /// Unmodifiable list of historical deauth flood alerts.
  List<ThreatEvent> get deauthAlertHistory =>
      List.unmodifiable(_deauthAlertHistory);

  /// Error message from last deauth monitor command, if any.
  String? get deauthErrorMessage => _deauthErrorMessage;

  // ---------------------------------------------------------------------------
  // MITM Operations (Requirement R3)
  // ---------------------------------------------------------------------------

  /// Probes live badssl.com canary endpoints (self-signed, untrusted-root).
  ///
  /// Android's default TrustManager MUST reject these certificates with an SSLHandshakeException.
  /// If a handshake succeeds, an active rogue CA or TLS interception proxy is confirmed.
  Future<List<BadSslProbeResult>> executeBadSslProbe() async {
    _isProbingMitm = true;
    _mitmErrorMessage = null;
    notifyListeners();

    try {
      final results = await _platformChannels.testBadSslMitm();
      _mitmProbeResults = List<BadSslProbeResult>.from(results);
      _mitmDetected = results.any((r) => r.mitmDetected || !r.isSecure);
      _lastMitmProbeTimestamp = DateTime.now();

      _isProbingMitm = false;
      notifyListeners();
      return results;
    } catch (e) {
      _isProbingMitm = false;
      _mitmErrorMessage = 'BadSSL probe failed: $e';
      notifyListeners();
      return [];
    }
  }

  /// Compatibility alias for executeBadSslProbe.
  Future<List<BadSslProbeResult>> runBadSslProbes() => executeBadSslProbe();

  /// Resets MITM probe results and alert flags.
  void resetMitmStatus() {
    _mitmProbeResults.clear();
    _mitmDetected = false;
    _mitmErrorMessage = null;
    notifyListeners();
  }

  /// Executes immediate user-confirmed disconnection from hostile Wi-Fi network.
  Future<Map<String, dynamic>> emergencyDisconnect() async {
    final result = await _platformChannels.emergencyDisconnectWifi();
    notifyListeners();
    return result;
  }

  // ---------------------------------------------------------------------------
  // Wi-Fi Deauth Operations (Requirement R5)
  // ---------------------------------------------------------------------------

  /// Registers and starts the native supplicant state BroadcastReceiver.
  Future<bool> startDeauthMonitor() async {
    _deauthErrorMessage = null;
    notifyListeners();

    try {
      final res = await _platformChannels.startDeauthMonitor();
      if (res['isMonitoring'] == true) {
        _isDeauthMonitoring = true;
        _deauthThreshold = (res['threshold'] as num?)?.toInt() ?? 3;
        notifyListeners();
        return true;
      } else {
        _deauthErrorMessage = res['error']?.toString() ?? 'Failed to start deauth monitor';
        notifyListeners();
        return false;
      }
    } catch (e) {
      _deauthErrorMessage = e.toString();
      notifyListeners();
      return false;
    }
  }

  /// Unregisters and stops the native supplicant state BroadcastReceiver.
  Future<bool> stopDeauthMonitor() async {
    try {
      final res = await _platformChannels.stopDeauthMonitor();
      if (res['isMonitoring'] == false || res['status'] == 'STOPPED') {
        _isDeauthMonitoring = false;
        notifyListeners();
        return true;
      }
      return false;
    } catch (e) {
      _deauthErrorMessage = e.toString();
      notifyListeners();
      return false;
    }
  }

  /// Convenient toggle method for UI controls.
  Future<bool> toggleDeauthMonitor() async {
    if (isDeauthMonitoring) {
      return await stopDeauthMonitor();
    } else {
      return await startDeauthMonitor();
    }
  }

  /// Handles incoming [ThreatEvent] for deauth flood received from the event stream.
  void handleDeauthThreatEvent(ThreatEvent event) {
    if (event.type != SecurityConstants.eventDisconnectAnomaly &&
        event.type != 'DEAUTH_FLOOD_ALERT') return;

    _deauthFloodDetected = true;
    _disconnectsInLast60s = (event.payload['disconnectCount'] as num?)?.toInt() ?? _deauthThreshold;
    _lastDeauthAlertTimestamp = event.timestamp;
    _deauthAlertHistory.insert(0, event);

    if (_deauthAlertHistory.length > 50) {
      _deauthAlertHistory.removeLast();
    }

    notifyListeners();
  }

  /// Injects simulated deauth flood alert for widget testing.
  void injectDeauthFloodAlert({int disconnectCount = 3}) {
    _deauthFloodDetected = true;
    _disconnectsInLast60s = disconnectCount;
    notifyListeners();
  }

  /// Acknowledges and dismisses the active deauth flood alert banner.
  void acknowledgeDeauthAlert() {
    _deauthFloodDetected = false;
    notifyListeners();
  }
}
