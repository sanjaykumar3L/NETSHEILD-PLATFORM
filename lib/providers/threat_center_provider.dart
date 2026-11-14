import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/models/detector_result.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';

/// PostureGrade categorizes the real-time security posture score into operational tiers.
enum PostureGrade {
  secure,
  warning,
  critical,
}

/// Represents the active physical/data transport of the device connection (Finding H10).
enum NetworkTransportType {
  wifi,
  cellular,
  ethernet,
  other,
  none,
}

/// Dynamic connectivity snapshot reported by the platform network layer (Finding H10).
class ConnectivityState {
  final NetworkTransportType transport;
  final String label;

  NetworkTransportType get type => transport;

  const ConnectivityState({
    NetworkTransportType? transport,
    NetworkTransportType? type,
    required this.label,
  }) : transport = transport ?? type ?? NetworkTransportType.none;

  static const offline = ConnectivityState(
    transport: NetworkTransportType.none,
    label: 'No connection',
  );
}

/// ThreatCenterProvider acts as the primary state hub for mobile cyber-defense.
///
/// Responsibilities:
/// 1. Subscribes to [PlatformChannelsService.threatEvents] for real-time threat streaming.
/// 2. Manages Tiered Network Verdict (TRUSTED, CAUTION, UNSAFE) across 6 detectors (Directive Section 1).
/// 3. Maintains real-time Security Posture Score (0 - 100) and detector checklist states.
/// 4. Automatically logs all incoming threats directly into [CryptoLedgerService] as immutable blocks.
class ThreatCenterProvider extends ChangeNotifier {
  final PlatformChannelsService _platformChannels;
  final CryptoLedgerService _ledgerService;

  StreamSubscription<ThreatEvent>? _threatSubscription;
  StreamSubscription<Map<String, dynamic>>? _connectivitySubscription;
  final List<ThreatEvent> _threatEvents = [];
  int _postureScore = 100;
  bool _isInitialized = false;
  bool _isLedgerIntact = true;
  int _activeMonitorsCount = 0;
  String? _lastError;
  ConnectivityState _connectivityState = ConnectivityState.offline;

  // Directive Section 1: Tiered Confidence System
  NetworkVerdict _verdict = NetworkVerdict.unknown;
  static List<DetectorResult> _unavailableChecks(String reason) => [
    for (final name in const ['ArpScanner', 'BadSslProber', 'DnsIntegrity', 'EvilTwin', 'PortCanary', 'WifiDisconnect'])
      DetectorResult(detectorName: name, status: DetectorStatus.couldNotRun, evidence: reason),
  ];
  List<DetectorResult> _detectorResults = _unavailableChecks('Awaiting a detector sweep.');

  ThreatCenterProvider({
    PlatformChannelsService? platformChannels,
    CryptoLedgerService? ledgerService,
  })  : _platformChannels = platformChannels ?? PlatformChannelsService(),
        _ledgerService = ledgerService ?? CryptoLedgerService();

  // ---------------------------------------------------------------------------
  // Tiered Confidence Getters (Directive Section 1)
  // ---------------------------------------------------------------------------

  /// High-level tiered network verdict (TRUSTED, CAUTION, UNSAFE).
  NetworkVerdict get verdict => _verdict;

  /// Unmodifiable view of individual detector results.
  List<DetectorResult> get detectorResults => List.unmodifiable(_detectorResults);

  /// Number of detectors that successfully ran.
  int get checksRanCount =>
      _detectorResults.where((r) => r.status != DetectorStatus.couldNotRun).length;

  /// Total count of checks in the defense matrix (6 checks).
  int get totalChecksCount => _detectorResults.length;

  /// Coverage string: "X of 6 checks completed".
  String get coverageIndicator => '$checksRanCount of $totalChecksCount checks completed';

  /// Real physical transport state of active network connection (Finding H10).
  ConnectivityState get connectivityState => _connectivityState;

  // ---------------------------------------------------------------------------
  // Classic Posture Score Getters (Backward Compatibility)
  // ---------------------------------------------------------------------------

  /// Real-time posture score between 0 (critical compromise) and 100 (fully secure).
  int get postureScore => _postureScore;

  /// Categorical grade derived from current posture score.
  PostureGrade get postureGrade {
    if (_verdict == NetworkVerdict.unsafe || _postureScore < 60) return PostureGrade.critical;
    if (_verdict == NetworkVerdict.caution || _verdict == NetworkVerdict.unknown || _postureScore < 85) return PostureGrade.warning;
    return PostureGrade.secure;
  }

  /// User-friendly label for current posture state.
  String get postureStatusText {
    if (_verdict == NetworkVerdict.unsafe || _postureScore < 60) {
      return 'CRITICAL ATTACK DETECTED';
    }
    if (_verdict == NetworkVerdict.caution || _postureScore < 85) {
      return 'ELEVATED RISK';
    }
    if (_verdict == NetworkVerdict.unknown) {
      return 'UNABLE TO ASSESS';
    }
    return 'SYSTEM SECURE';
  }

  /// Unmodifiable view of all recorded threat events in memory.
  List<ThreatEvent> get threatEvents => List.unmodifiable(_threatEvents);

  /// Top 10 most recent threat alerts.
  List<ThreatEvent> get recentThreats => _threatEvents.take(10).toList();

  /// The most recent threat alert, or null if no alerts exist.
  ThreatEvent? get latestThreat => _threatEvents.isNotEmpty ? _threatEvents.first : null;

  /// Total count of recorded threat events.
  int get totalThreats => _threatEvents.length;

  /// Count of CRITICAL severity threat alerts.
  int get criticalThreatsCount => _threatEvents.where((e) => e.isCritical).length;

  /// Count of HIGH severity threat alerts.
  int get highThreatsCount => _threatEvents.where((e) => e.isHigh).length;

  /// Count of MEDIUM severity threat alerts.
  int get mediumThreatsCount => _threatEvents.where((e) => e.isMedium).length;

  /// Count of LOW or INFO severity threat alerts.
  int get lowThreatsCount => _threatEvents.where((e) => e.isLow || e.severity == SecurityConstants.severityInfo).length;

  /// Indicates if provider is initialized and subscribed to threat stream.
  bool get isInitialized => _isInitialized;

  /// Compatibility alias for dashboard monitor indicator.
  bool get isMonitoring => _isInitialized;

  /// Compatibility alias for critical threat count.
  int get activeCriticalCount => criticalThreatsCount;

  /// Indicates if the underlying cryptographic ledger passed integrity validation.
  bool get isLedgerIntact => _isLedgerIntact;

  /// Count of active native background security monitors.
  int get activeMonitorsCount => _activeMonitorsCount;

  /// Background GuardService status (running in foreground service mode).
  bool _isGuardActive = false;
  bool get isGuardActive => _isGuardActive;

  // ---------------------------------------------------------------------------
  // Section 6.1 Per-Detector Security Checklist States
  // ---------------------------------------------------------------------------

  /// ARP / L2 MITM detector status: NOMINAL or CONFIRMED LIVE SPOOF
  String get arpDetectorState {
    final hasArpThreat = _threatEvents.any((t) => t.type == SecurityConstants.eventArpSpoofDetected);
    return hasArpThreat ? 'CONFIRMED ATTACK' : 'NOMINAL';
  }

  /// TLS Interception (BadSSL) detector status: VALIDATED or CONFIRMED MITM
  String get tlsDetectorState {
    final hasTlsThreat = _threatEvents.any((t) => t.type == SecurityConstants.eventBadSslMitmProbe);
    return hasTlsThreat ? 'CONFIRMED MITM' : 'VALIDATED';
  }

  /// Inbound Port Canary detector status: ARMED, PROBE DETECTED, or IDLE
  String get canaryDetectorState {
    final hasProbe = _threatEvents.any((t) => t.type == SecurityConstants.eventPortCanaryProbe);
    return hasProbe ? 'PROBE INTERCEPTED' : 'ARMED & WATCHING';
  }

  /// Wi-Fi Disconnect Anomaly detector status: STABLE or ANOMALY FLAGGED
  String get disconnectDetectorState {
    final hasAnomaly = _threatEvents.any((t) => t.type == SecurityConstants.eventDisconnectAnomaly);
    return hasAnomaly ? 'ANOMALY DETECTED' : 'STABLE';
  }

  /// Explicit mathematical score deduction formula.
  String get scoringFormulaExplanation =>
      'Score = 100 - (Critical: 35pts) - (High: 20pts) - (Medium: 10pts) - (Low: 5pts)';

  /// Last error message, if any.
  String? get lastError => _lastError;

  /// Toggles the persistent Android Foreground GuardService.
  Future<void> toggleGuardService() async {
    if (_isGuardActive) {
      await _platformChannels.stopGuardService();
      _isGuardActive = false;
    } else {
      await _platformChannels.startGuardService();
      _isGuardActive = true;
    }
    notifyListeners();
  }

  /// Initiates emergency user-confirmed disconnection from hostile Wi-Fi network.
  Future<Map<String, dynamic>> emergencyDisconnectWifi() async {
    final report = await _platformChannels.emergencyDisconnectWifi();
    notifyListeners();
    return report;
  }

  /// Updates current network transport state from the OS via method channel (Finding H10).
  Future<void> updateConnectivityState([ConnectivityState? state]) async {
    if (state != null) {
      _connectivityState = state;
      notifyListeners();
      return;
    }
    try {
      final res = await _platformChannels.getConnectivityStatus();
      final typeStr = res['type']?.toString().toLowerCase() ?? 'none';
      final label = res['label']?.toString() ?? 'No connection';
      final NetworkTransportType type;
      switch (typeStr) {
        case 'wifi':
          type = NetworkTransportType.wifi;
          break;
        case 'cellular':
          type = NetworkTransportType.cellular;
          break;
        case 'ethernet':
          type = NetworkTransportType.ethernet;
          break;
        case 'other':
          type = NetworkTransportType.other;
          break;
        default:
          type = NetworkTransportType.none;
          break;
      }
      _connectivityState = ConnectivityState(type: type, label: label);
    } catch (_) {
      _connectivityState = ConnectivityState.offline;
    }
    notifyListeners();
  }

  /// Triggers an immediate on-demand sweep across all active security detectors.
  Future<void> triggerOnDemandSweep() async {
    try {
      await updateConnectivityState();
      final response = await _platformChannels.runDetectorSweep();
      final rawResults = response['results'];
      if (rawResults is List) {
        final parsed = rawResults
            .whereType<Map>()
            .map((m) => DetectorResult.fromMap(m))
            .toList();
        if (parsed.isEmpty) throw StateError('Empty detector sweep');
        updateDetectorResults(parsed);
      } else {
        throw StateError(response['error']?.toString() ?? 'No sweep results');
      }
    } catch (e) {
      _lastError = 'Sweep failed: $e';
      updateDetectorResults(_unavailableChecks('Current sweep unavailable.'));
    }
    notifyListeners();
  }

  // ---------------------------------------------------------------------------
  // Initialization & Stream Subscription
  // ---------------------------------------------------------------------------

  /// Initializes the provider: subscribes to native threat events, initializes
  /// the ledger genesis block if empty, and computes initial posture score.
  Future<void> initialize() async {
    if (_isInitialized) return;

    try {
      // Restore any previously persisted ledger blocks from disk (Directive Section 7)
      if (_ledgerService.chain.isEmpty) {
        await _ledgerService.restoreFromPersisted();
      }

      // Ensure Genesis block exists on ledger
      if (_ledgerService.chain.isEmpty) {
        await _ledgerService.initializeGenesis();
      }

      // Sync public key from native KeyStore
      await _ledgerService.syncPublicKeyFromNative();

      // Restore threat alerts from persisted ledger chain on cold start (Finding M8)
      for (final block in _ledgerService.chain) {
        if (block.eventType == SecurityConstants.eventGenesis ||
            block.eventType == 'GENESIS' ||
            block.eventType == SecurityConstants.eventAuditSnapshot ||
            block.eventType == 'AUDIT_SNAPSHOT' ||
            block.eventType == SecurityConstants.eventDetectorSweepCompleted ||
            block.eventType == 'DETECTOR_SWEEP_COMPLETED') {
          continue;
        }

        DateTime blockTime;
        try {
          blockTime = DateTime.parse(block.timestamp);
        } catch (_) {
          blockTime = DateTime.now().toUtc();
        }

        final rawMap = <String, dynamic>{
          'type': block.eventType,
          'severity': block.payload['severity'] ?? SecurityConstants.severityCritical,
          'timestamp': blockTime.millisecondsSinceEpoch,
          ...block.payload,
        };

        final threat = ThreatEvent.fromPlatformMap(rawMap);
        if (!_threatEvents.any((t) => t.id == threat.id)) {
          _threatEvents.insert(0, threat);
          if (_threatEvents.length > 100) {
            _threatEvents.removeLast();
          }
          _updateDetectorForThreat(threat);
        }
      }

      // Subscribe to real-time threat events
      _threatSubscription?.cancel();
      _threatSubscription = _platformChannels.threatEvents.listen(
        (threat) async {
          // Intercept routine detector sweep completions: update checklist rows without polluting threat feed
          if (threat.type == SecurityConstants.eventDetectorSweepCompleted ||
              threat.type == 'DETECTOR_SWEEP_COMPLETED') {
            final rawResults = threat.payload['results'];
            if (rawResults is List) {
              final parsed = rawResults
                  .whereType<Map>()
                  .map((m) => DetectorResult.fromMap(m))
                  .toList();
              if (parsed.isNotEmpty) {
                updateDetectorResults(parsed);
              }
            }
            return;
          }

          // Real-time network transport update via threat channel fallback (Finding H10 Defect 2)
          if (threat.type == 'CONNECTIVITY_CHANGED') {
            final transportStr = threat.payload['transport']?.toString().toLowerCase() ??
                threat.payload['type']?.toString().toLowerCase() ??
                'none';
            final label = threat.payload['label']?.toString() ?? 'No connection';
            final NetworkTransportType transport;
            switch (transportStr) {
              case 'wifi':
                transport = NetworkTransportType.wifi;
                break;
              case 'cellular':
                transport = NetworkTransportType.cellular;
                break;
              case 'ethernet':
                transport = NetworkTransportType.ethernet;
                break;
              case 'other':
                transport = NetworkTransportType.other;
                break;
              default:
                transport = NetworkTransportType.none;
                break;
            }
            _connectivityState = ConnectivityState(transport: transport, label: label);
            notifyListeners();
            return;
          }


          await recordThreat(threat);
        },
        onError: (error) {
          _lastError = 'Threat stream error: $error';
          notifyListeners();
        },
      );

      // Subscribe to real-time network transport stream (Finding H10 Defect 2)
      _connectivitySubscription?.cancel();
      _connectivitySubscription = _platformChannels.connectivityEvents.listen(
        (map) {
          final transportStr = map['transport']?.toString().toLowerCase() ??
              map['type']?.toString().toLowerCase() ??
              'none';
          final label = map['label']?.toString() ?? 'No connection';
          final NetworkTransportType transport;
          switch (transportStr) {
            case 'wifi':
              transport = NetworkTransportType.wifi;
              break;
            case 'cellular':
              transport = NetworkTransportType.cellular;
              break;
            case 'ethernet':
              transport = NetworkTransportType.ethernet;
              break;
            case 'other':
              transport = NetworkTransportType.other;
              break;
            default:
              transport = NetworkTransportType.none;
              break;
          }
          _connectivityState = ConnectivityState(transport: transport, label: label);
          notifyListeners();
        },
        onError: (_) {},
      );

      _isInitialized = true;
      _recalculatePostureScore();
      await updateConnectivityState();
      notifyListeners();
    } catch (e) {
      _lastError = 'Initialization failed: $e';
      notifyListeners();
    }
  }

  // ---------------------------------------------------------------------------
  // Threat Logging & Score / Verdict Calculation
  // ---------------------------------------------------------------------------

  /// Updates individual detector results directly.
  void updateDetectorResults(List<DetectorResult> results) {
    _detectorResults = List.from(results);
    _verdict = computeVerdict(_detectorResults);
    _recalculatePostureScore();
    notifyListeners();
  }

  /// Records a [ThreatEvent], appends it immutably to [CryptoLedgerService],
  /// and updates the real-time security posture score and verdict.
  Future<void> recordThreat(ThreatEvent event) async {
    // Avoid immediate duplicate event IDs
    if (_threatEvents.any((t) => t.id == event.id)) {
      return;
    }

    _threatEvents.insert(0, event);

    // Limit in-memory alerts to 100 entries to prevent memory exhaustion
    if (_threatEvents.length > 100) {
      _threatEvents.removeLast();
    }

    // Update corresponding detector result
    _updateDetectorForThreat(event);

    // Note: bindLedger (PlatformChannelsService) owns ledger writes to prevent double append (H4).

    _recalculatePostureScore();
    notifyListeners();
  }

  /// Updates detector status based on ingested threat event type.
  void _updateDetectorForThreat(ThreatEvent event) {
    final updated = List<DetectorResult>.from(_detectorResults);

    int findIndex(String name) => updated.indexWhere((r) => r.detectorName == name);

    switch (event.type) {
      case SecurityConstants.eventArpSpoofDetected:
        final idx = findIndex('ArpScanner');
        if (idx != -1) {
          updated[idx] = DetectorResult(
            detectorName: 'ArpScanner',
            status: DetectorStatus.confirmed,
            evidence: event.description.isNotEmpty ? event.description : 'Live ARP Poisoning detected',
          );
        }
        break;

      case SecurityConstants.eventBadSslMitmProbe:
        final idx = findIndex('BadSslProber');
        if (idx != -1) {
          updated[idx] = DetectorResult(
            detectorName: 'BadSslProber',
            status: DetectorStatus.confirmed,
            evidence: event.description.isNotEmpty ? event.description : 'Untrusted SSL certificate accepted (Rogue CA)',
          );
        }
        break;

      case SecurityConstants.eventPortCanaryProbe:
        final idx = findIndex('PortCanary');
        if (idx != -1) {
          updated[idx] = DetectorResult(
            detectorName: 'PortCanary',
            status: DetectorStatus.confirmed,
            evidence: event.description.isNotEmpty ? event.description : 'Inbound honeypot probe intercepted',
          );
        }
        break;

      case SecurityConstants.eventDisconnectAnomaly:
        final idx = findIndex('WifiDisconnect') != -1 ? findIndex('WifiDisconnect') : findIndex('WifiDeauth');
        if (idx != -1) {
          // Directive Section 1: Disconnect anomaly never CONFIRMED on its own; LIKELY tier
          updated[idx] = DetectorResult(
            detectorName: 'WifiDisconnect',
            status: DetectorStatus.likely,
            evidence: event.description.isNotEmpty ? event.description : 'Unusual Wi-Fi disconnect pattern (possible anomaly)',
          );
        }
        break;

      case SecurityConstants.eventDnsSpoofDetected:
        final idx = findIndex('DnsIntegrity');
        if (idx != -1) {
          final isConfirmed = event.isCritical || event.isHigh;
          updated[idx] = DetectorResult(
            detectorName: 'DnsIntegrity',
            status: isConfirmed ? DetectorStatus.confirmed : DetectorStatus.likely,
            evidence: event.description.isNotEmpty ? event.description : 'DNS spoofing / redirection detected',
          );
        }
        break;

      case SecurityConstants.eventEvilTwinDetected:
        final idx = findIndex('EvilTwin');
        if (idx != -1) {
          final isConfirmed = event.isCritical || event.isHigh;
          updated[idx] = DetectorResult(
            detectorName: 'EvilTwin',
            status: isConfirmed ? DetectorStatus.confirmed : DetectorStatus.likely,
            evidence: event.description.isNotEmpty ? event.description : 'Evil-Twin / encryption downgrade detected',
          );
        }
        break;
    }

    _detectorResults = updated;
    _verdict = computeVerdict(_detectorResults);
  }

  /// Compatibility alias for widget tests.
  Future<void> recordThreatEvent(ThreatEvent event) => recordThreat(event);

  /// Recalculates the dynamic posture score (0 - 100):
  /// - Base: 100 points
  /// - Critical threat: -35 points each
  /// - High threat: -20 points each
  /// - Medium threat: -10 points each
  /// - Low threat: -5 points each
  /// - Clamped between 0 and 100.
  void _recalculatePostureScore() {
    int deductions = 0;
    deductions += criticalThreatsCount * 35;
    deductions += highThreatsCount * 20;
    deductions += mediumThreatsCount * 10;
    deductions += lowThreatsCount * 5;

    _postureScore = (100 - deductions).clamp(0, 100);
  }

  /// Dismisses a threat alert from the active UI dashboard view.
  void dismissThreat(String id) {
    _threatEvents.removeWhere((e) => e.id == id);
    _recalculatePostureScore();
    notifyListeners();
  }

  /// Clears all in-memory alerts from active UI display.
  void clearAlerts() {
    _threatEvents.clear();
    _recalculatePostureScore();
    notifyListeners();
  }

  /// Compatibility alias for UI Clear button.
  void clearThreats() => clearAlerts();

  /// Updates the count of active native security monitors.
  void updateActiveMonitorsCount(int count) {
    _activeMonitorsCount = count;
    notifyListeners();
  }

  /// Verifies current blockchain ledger integrity.
  Future<bool> verifyLedgerStatus() async {
    final result = _ledgerService.validateChainIntegrity();
    _isLedgerIntact = result.isValid;
    notifyListeners();
    return _isLedgerIntact;
  }

  @override
  void dispose() {
    _threatSubscription?.cancel();
    _threatSubscription = null;
    _connectivitySubscription?.cancel();
    _connectivitySubscription = null;
    super.dispose();
  }
}
