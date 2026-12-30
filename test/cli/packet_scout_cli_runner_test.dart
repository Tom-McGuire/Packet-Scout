import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:network_suite_shared/network_suite_shared_core.dart';
import 'package:packet_scout/cli/packet_scout_cli_runner.dart';
import 'package:packet_scout/data/services/ipc/inter_app_ipc_service.dart';
import 'package:packet_scout/data/services/parser/demo_pcap_generator.dart';
import 'package:path/path.dart' as p;

Future<({int exitCode, String stdout, String stderr, Map<String, dynamic>? json})>
_runCli(List<String> args, {Map<String, String>? env}) async {
  final outBuf = StringBuffer();
  final errBuf = StringBuffer();
  final runner = PacketScoutCliRunner(
    outSink: outBuf,
    errSink: errBuf,
    hasTerminal: false,
    environment: env,
  );
  final code = await runner.run(args);
  final outStr = outBuf.toString().trim();
  Map<String, dynamic>? decoded;
  if (outStr.isNotEmpty) {
    try {
      final raw = jsonDecode(outStr);
      if (raw is Map<String, dynamic>) {
        decoded = raw;
      }
    } catch (_) {}
  }
  return (exitCode: code, stdout: outStr, stderr: errBuf.toString().trim(), json: decoded);
}

void main() {
  late Directory tempDir;
  late File pcapA;
  late File pcapB;

  setUp(() {
    tempDir = Directory.systemTemp.createTempSync('packet_scout_cli_runner_test_');
    SuitePaths.setDataDirOverride(tempDir.path);
    pcapA = File(p.join(tempDir.path, 'capture_a.pcap'))
      ..writeAsBytesSync(DemoPcapGenerator.generateClassicPcap());
    pcapB = File(p.join(tempDir.path, 'capture_b.pcap'))
      ..writeAsBytesSync(DemoPcapGenerator.generateClassicPcap());
  });

  tearDown(() {
    SuitePaths.resetOverrides();
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  group('PacketScoutCliRunner', () {
    test('version and capabilities emit valid JSON envelopes', () async {
      final ver = await _runCli(['version', '--json']);
      expect(ver.exitCode, equals(0));
      expect(ver.json?['ok'], isTrue);
      expect(ver.json?['data']['version'], equals(packetScoutVersion));

      final cap = await _runCli(['capabilities', '--json']);
      expect(cap.exitCode, equals(0));
      expect(cap.json?['ok'], isTrue);
      expect(cap.json?['data']['appId'], equals('packet-scout'));
      expect(cap.json?['data']['defaultControlPort'], equals(SuiteControlPorts.packetScout));
    });

    test('inspect analyzes PCAP and supports --include-packets and --protocol', () async {
      final res = await _runCli([
        'inspect',
        '--file',
        pcapA.path,
        '--include-packets',
        '--limit',
        '5',
        '--json',
      ]);
      expect(res.exitCode, equals(0));
      expect(res.json?['ok'], isTrue);
      final data = res.json!['data'] as Map<String, dynamic>;
      expect(data['totalPackets'], greaterThan(0));
      expect(data['filteredPackets'], equals(data['totalPackets']));
      expect((data['protocols'] as Map).isNotEmpty, isTrue);
      expect((data['packets'] as List).length, lessThanOrEqualTo(5));
    });

    test('inspect returns non-zero on missing file', () async {
      final res = await _runCli([
        'inspect',
        '--file',
        p.join(tempDir.path, 'missing.pcap'),
        '--json',
      ]);
      expect(res.exitCode, isNot(equals(0)));
      expect(res.json?['ok'], isFalse);
      expect(res.json?['error']['code'], equals('FILE_NOT_FOUND'));
    });

    test('diff compares baseline and target captures', () async {
      final res = await _runCli([
        'diff',
        '--baseline',
        pcapA.path,
        '--target',
        pcapB.path,
        '--json',
      ]);
      expect(res.exitCode, equals(0));
      expect(res.json?['ok'], isTrue);
      final data = res.json!['data'] as Map<String, dynamic>;
      expect(data['matchedCount'], greaterThan(0));
      expect(data['onlyInBaseline'], equals(0));
      expect(data['onlyInTarget'], equals(0));
      expect(data.containsKey('estimatedClockSkewUs'), isTrue);
      expect(data.containsKey('latencyDeltaMs'), isTrue);
    });

    test('streams returns 5-tuple flow summaries', () async {
      final res = await _runCli([
        'streams',
        '--file',
        pcapA.path,
        '--limit',
        '10',
        '--json',
      ]);
      expect(res.exitCode, equals(0));
      expect(res.json?['ok'], isTrue);
      final data = res.json!['data'] as Map<String, dynamic>;
      expect(data['count'], greaterThan(0));
      expect((data['streams'] as List).first, contains('srcIp'));
    });

    test('export writes CSV and JSON files', () async {
      final csvOut = File(p.join(tempDir.path, 'out.csv'));
      final csvRes = await _runCli([
        'export',
        '--file',
        pcapA.path,
        '--format',
        'csv',
        '--out',
        csvOut.path,
        '--json',
      ]);
      expect(csvRes.exitCode, equals(0));
      expect(csvOut.existsSync(), isTrue);
      expect(csvOut.readAsStringSync(), contains('Packet No'));

      final jsonOut = File(p.join(tempDir.path, 'out.json'));
      final jsonRes = await _runCli([
        'export',
        '--file',
        pcapA.path,
        '--format',
        'json',
        '--out',
        jsonOut.path,
        '--json',
      ]);
      expect(jsonRes.exitCode, equals(0));
      expect(jsonOut.existsSync(), isTrue);
      final parsed = jsonDecode(jsonOut.readAsStringSync()) as Map<String, dynamic>;
      expect(parsed['exportedPackets'], greaterThan(0));
    });

    test('gui status/results/shutdown and legacy TCP/HTTP open_pcap share SuiteControlServer', () async {
      final legacyReceived = Completer<String>();
      bool shutdownCalled = false;

      final server = SuiteControlServer(
        appId: 'packet-scout',
        version: packetScoutVersion,
        port: 0,
        host: '127.0.0.1',
        mode: 'gui',
        onLegacyTcpJson: (payload) {
          final fp = InterAppIpcService.parseOpenPcapFilePath(payload);
          if (fp != null && !legacyReceived.isCompleted) {
            legacyReceived.complete(fp);
          }
        },
        onStatus: () => {'loadedFile': pcapA.path, 'totalPacketCount': 42},
        onResults: () => {'packets': <dynamic>[], 'totalPacketCount': 42},
        onAction: (name, params) async {
          if (name == 'open-pcap') {
            return {'status': 'queued', 'filePath': params['filePath']};
          }
          throw ArgumentError('Unknown action: $name');
        },
        onShutdown: () async {
          shutdownCalled = true;
        },
      );

      final port = await server.start();
      addTearDown(() => server.stop());

      // 1. Legacy raw TCP JSON handoff (TShark-Interface compatibility)
      final sent = await InterAppIpcService.sendOpenPcap(pcapA.path, port: port);
      expect(sent, isTrue);
      expect(
        await legacyReceived.future.timeout(const Duration(seconds: 3)),
        equals(pcapA.path),
      );

      // 2. Standard SuiteControlServer HTTP via CLI `gui status` / `results`
      final statusRes = await _runCli([
        '--control-port',
        '$port',
        'gui',
        'status',
        '--json',
      ]);
      expect(statusRes.exitCode, equals(0));
      expect(statusRes.json?['data']['totalPacketCount'], equals(42));

      final resultsRes = await _runCli([
        '--control-port',
        '$port',
        'gui',
        'results',
        '--json',
      ]);
      expect(resultsRes.exitCode, equals(0));
      expect(resultsRes.json?['ok'], isTrue);

      // 3. Shutdown
      final shutdownRes = await _runCli([
        '--control-port',
        '$port',
        'gui',
        'shutdown',
        '--json',
      ]);
      expect(shutdownRes.exitCode, equals(0));
      expect(shutdownCalled, isTrue);
    });
  });
}
