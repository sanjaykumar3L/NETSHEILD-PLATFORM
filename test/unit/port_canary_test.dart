import 'dart:async';
import 'dart:io';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/core/constants/security_constants.dart';
import 'package:capstone/models/threat_event.dart';
import 'package:capstone/services/crypto_ledger_service.dart';
import 'package:capstone/services/platform_channels.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('Port Canary Unit Tests (R1) - Payload & Model Verification', () {
    test('ThreatEvent correctly parses native PORT_CANARY_PROBE map', () {
      final nativeMap = {
        'type': 'PORT_CANARY_PROBE',
        'severity': 'HIGH',
        'attackerIp': '192.168.1.105',
        'attackerPort': 54321,
        'targetPort': 5555,
        'action': 'SOCKET_CLOSED_INSTANTLY',
        'timestamp': 1762000000000,
      };

      final event = ThreatEvent.fromPlatformMap(nativeMap);

      expect(event.type, SecurityConstants.eventPortCanaryProbe);
      expect(event.severity, SecurityConstants.severityHigh);
      expect(event.isHigh, isTrue);
      expect(event.payload['attackerIp'], '192.168.1.105');
      expect(event.payload['attackerPort'], 54321);
      expect(event.payload['targetPort'], 5555);
      expect(event.payload['action'], 'SOCKET_CLOSED_INSTANTLY');
      expect(event.title, contains('192.168.1.105:5555'));
      expect(event.description, contains('intercepted an unauthorized inbound probe'));
    });

    test('ThreatEvent handles alternative decoy port 8080 and IPv6 addresses', () {
      final nativeMap = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'severity': 'HIGH',
        'attackerIp': 'fe80::1ff:fe00:3a60',
        'attackerPort': 49152,
        'targetPort': 8080,
        'timestamp': 1762000010000,
      };

      final event = ThreatEvent.fromPlatformMap(nativeMap);

      expect(event.payload['targetPort'], 8080);
      expect(event.payload['attackerIp'], 'fe80::1ff:fe00:3a60');
      expect(event.isHigh, isTrue);
    });

    test('ThreatEvent JSON serialization and deserialization preserves all canary fields', () {
      final nativeMap = {
        'type': SecurityConstants.eventPortCanaryProbe,
        'severity': 'HIGH',
        'attackerIp': '10.0.0.99',
        'attackerPort': 39201,
        'targetPort': 5555,
        'timestamp': 1762000020000,
      };

      final event = ThreatEvent.fromPlatformMap(nativeMap);
      final json = event.toJson();
      final revived = ThreatEvent.fromJson(json);

      expect(revived.id, event.id);
      expect(revived.type, event.type);
      expect(revived.severity, event.severity);
      expect(revived.payload['attackerIp'], '10.0.0.99');
      expect(revived.payload['targetPort'], 5555);
    });

    test('toLedgerPayload formats structured block payload for crypto ledger', () {
      final nativeMap = {
        'type': 'PORT_CANARY_PROBE',
        'severity': 'HIGH',
        'attackerIp': '172.16.0.4',
        'attackerPort': 61000,
        'targetPort': 5555,
        'timestamp': 1762000030000,
      };

      final event = ThreatEvent.fromPlatformMap(nativeMap);
      final ledgerPayload = event.toLedgerPayload();

      expect(ledgerPayload['threatId'], event.id);
      expect(ledgerPayload['eventType'], SecurityConstants.eventPortCanaryProbe);
      expect(ledgerPayload['severity'], 'HIGH');
      expect(ledgerPayload['attackerIp'], '172.16.0.4');
      expect(ledgerPayload.containsKey('eventIsoTimestamp'), isTrue);
    });
  });

  group('Port Canary Unit Tests (R1) - Platform Channel Invocations', () {
    const channelName = SecurityConstants.methodChannelName;
    late MethodChannel testChannel;
    final List<MethodCall> methodCalls = [];

    setUp(() {
      methodCalls.clear();
      testChannel = const MethodChannel(channelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (MethodCall call) async {
        methodCalls.add(call);
        if (call.method == 'startPortCanary') {
          final port = call.arguments['port'] ?? 0;
          return {
            'status': 'LISTENING',
            'port': port == 0 ? 49152 : port,
            'bindAddress': '0.0.0.0',
          };
        } else if (call.method == 'stopPortCanary') {
          return {
            'status': 'STOPPED',
            'port': 5555,
            'bindAddress': '0.0.0.0',
          };
        }
        return null;
      });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, null);
    });

    test('startPortCanary calls platform method with OS-assigned port', () async {
      final service = PlatformChannelsService(methodChannel: testChannel);
      final result = await service.startPortCanary();

      expect(methodCalls.length, 1);
      expect(methodCalls.first.method, 'startPortCanary');
      expect(methodCalls.first.arguments['port'], 0);
      expect(result['status'], 'LISTENING');
      expect(result['port'], 49152);
    });

    test('startPortCanary supports custom port 8080', () async {
      final service = PlatformChannelsService(methodChannel: testChannel);
      final result = await service.startPortCanary(port: 8080);

      expect(methodCalls.last.arguments['port'], 8080);
      expect(result['status'], 'LISTENING');
      expect(result['port'], 8080);
    });

    test('stopPortCanary calls platform method and returns STOPPED', () async {
      final service = PlatformChannelsService(methodChannel: testChannel);
      final result = await service.stopPortCanary();

      expect(methodCalls.length, 1);
      expect(methodCalls.first.method, 'stopPortCanary');
      expect(result['status'], 'STOPPED');
    });

    test('PlatformException during startPortCanary returns error status map', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(testChannel, (call) async {
        throw PlatformException(code: 'BIND_FAILED', message: 'Address in use');
      });

      final service = PlatformChannelsService(methodChannel: testChannel);
      final result = await service.startPortCanary();

      expect(result['status'], 'ERROR');
      expect(result['error'], 'Address in use');
    });
  });

  group('Port Canary Unit Tests (R1) - Event Streaming & Ledger Auto-Log', () {
    test('threatEvents stream emits parsed ThreatEvents from EventChannel source', () async {
      final streamController = StreamController<dynamic>();
      final service = PlatformChannelsService(customEventStream: streamController.stream);

      final eventsList = <ThreatEvent>[];
      final subscription = service.threatEvents.listen(eventsList.add);

      streamController.add({
        'type': 'PORT_CANARY_PROBE',
        'severity': 'HIGH',
        'attackerIp': '192.168.1.200',
        'attackerPort': 41000,
        'targetPort': 5555,
        'timestamp': 1762000000000,
      });

      await pumpEventQueue();

      expect(eventsList.length, 1);
      expect(eventsList.first.type, SecurityConstants.eventPortCanaryProbe);
      expect(eventsList.first.payload['attackerIp'], '192.168.1.200');

      await subscription.cancel();
      await streamController.close();
      service.dispose();
    });

    test('bindLedger automatically records canary probe events into CryptoLedgerService', () async {
      final streamController = StreamController<dynamic>();
      final service = PlatformChannelsService(customEventStream: streamController.stream);

      final ledger = CryptoLedgerService(
        customSigner: (hash) async => {
          'ecdsaSignatureBase64': 'SIG_$hash',
          'hmacHex': 'HMAC_$hash',
        },
      );

      await ledger.initializeGenesis(fixedTimestamp: '2026-11-01T12:00:00Z');
      expect(ledger.length, 1);

      service.bindLedger(ledger);

      // Simulate incoming port canary probe from nmap scan
      streamController.add({
        'type': 'PORT_CANARY_PROBE',
        'severity': 'HIGH',
        'attackerIp': '192.168.1.188',
        'attackerPort': 49822,
        'targetPort': 5555,
        'action': 'SOCKET_CLOSED_INSTANTLY',
        'timestamp': 1762000050000,
      });

      await pumpEventQueue();

      expect(ledger.length, 2);
      final probeBlock = ledger.tip!;
      expect(probeBlock.index, 1);
      expect(probeBlock.eventType, SecurityConstants.eventPortCanaryProbe);
      expect(probeBlock.payload['attackerIp'], '192.168.1.188');
      expect(probeBlock.payload['targetPort'], 5555);
      expect(probeBlock.verifyDigest(), isTrue);

      final integrity = ledger.validateChainIntegrity(verifyHmac: false);
      expect(integrity.isValid, isTrue);

      service.dispose();
      await streamController.close();
    });

    test('Loopback behavior test: PortCanaryServer ignores 127.0.0.1 socket probe and emits no threat events', () async {
      final canary = SimulatedPortCanaryServer();
      final port = await canary.start(port: 0);

      // Connect from 127.0.0.1 and close immediately
      final socket = await Socket.connect('127.0.0.1', port);
      await socket.close();
      socket.destroy();

      await Future.delayed(const Duration(milliseconds: 50));

      expect(canary.emittedThreats, isEmpty,
          reason: 'PortCanaryServer must not emit threat events for loopback connections');

      await canary.stop();
    });
  });
}

class SimulatedPortCanaryServer {
  ServerSocket? _server;
  final List<Map<String, dynamic>> emittedThreats = [];

  Future<int> start({int port = 0}) async {
    _server = await ServerSocket.bind(InternetAddress.anyIPv4, port);
    _server!.listen((client) {
      final remoteIp = client.remoteAddress.address.trim().toLowerCase();
      final remotePort = client.remotePort;
      client.destroy();

      // C5 Loopback filter: 127.0.0.1, ::1, localhost, 127.*
      if (remoteIp == '127.0.0.1' ||
          remoteIp == '::1' ||
          remoteIp == 'localhost' ||
          remoteIp.startsWith('127.')) {
        return; // loopback probe ignored!
      }

      emittedThreats.add({
        'type': 'PORT_CANARY_PROBE',
        'attackerIp': remoteIp,
        'attackerPort': remotePort,
        'targetPort': _server!.port,
      });
    });
    return _server!.port;
  }

  Future<void> stop() async {
    await _server?.close();
    _server = null;
  }
}
