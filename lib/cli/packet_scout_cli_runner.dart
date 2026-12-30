import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:network_suite_shared/network_suite_shared_core.dart';

import '../data/repositories/packet_repository.dart';
import '../data/services/diff/multi_capture_diff_engine.dart';
import '../data/services/export/csv_export_service.dart';
import '../domain/models/packet_diff_record.dart';
import '../domain/models/packet_record.dart';

/// Canonical Packet Scout version constant shared across CLI and Control Server.
const String packetScoutVersion = '0.7.3+1';

/// Pure-Dart CLI runner for **Packet Scout** (`packet_scout_cli`), exposing
/// headless PCAP/PCAPNG inspection, multi-capture diffing, 5-tuple stream
/// summaries, CSV/JSON export, and `gui` control commands.
class PacketScoutCliRunner extends SuiteCliRunner {
  PacketScoutCliRunner({
    super.outSink,
    super.errSink,
    super.hasTerminal,
    super.environment,
  }) : super(
          appId: 'packet-scout',
          appName: 'Packet Scout',
          version: packetScoutVersion,
          executableName: 'packet_scout_cli',
          description:
              'Packet Scout pure-Dart CLI worker — headless PCAP/PCAPNG '
              'dissection, multi-capture diff, stream analysis, and export.',
          defaultControlPort: SuiteControlPorts.packetScout,
          supportedModes: const ['headless', 'connect'],
        ) {
    addCommand(_InspectCommand());
    addCommand(_DiffCommand());
    addCommand(_StreamsCommand());
    addCommand(_ExportCommand());
    addCommand(_GuiCommand());
  }
}

/// Converts a [PacketRecord] into a normalized JSON map for CLI output.
Map<String, dynamic> packetRecordToCliJson(PacketRecord p) {
  return {
    'packetNo': p.packetNo,
    'timestampUs': p.timestampUs,
    'timestampSeconds': p.timestampSeconds,
    'globalDeltaUs': p.globalDeltaUs,
    'streamDeltaUs': p.streamDeltaUs,
    'srcIp': p.srcIp,
    'dstIp': p.dstIp,
    if (p.srcPort != null) 'srcPort': p.srcPort,
    if (p.dstPort != null) 'dstPort': p.dstPort,
    'ipProto': p.ipProto,
    'protocol': p.detectedProtocol,
    'length': p.capturedLength,
    'originalLength': p.originalLength,
    'triageStatus': p.triageStatus.name,
    'isLanNoise': p.isLanNoise,
    'summary': p.summary,
    if (p.customFields.isNotEmpty) 'customFields': p.customFields,
  };
}

int _parsePositiveInt(String raw, String flagName, {int max = 1000000}) {
  final parsed = int.tryParse(raw.trim());
  if (parsed == null || parsed <= 0) {
    throw SuiteCliException(
      exitCode: SuiteExitCode.usageError,
      code: 'INVALID_ARGUMENT',
      message: '--$flagName must be a positive integer (got "$raw").',
    );
  }
  return parsed > max ? max : parsed;
}

double _parsePositiveDouble(String raw, String flagName) {
  final parsed = double.tryParse(raw.trim());
  if (parsed == null || parsed <= 0) {
    throw SuiteCliException(
      exitCode: SuiteExitCode.usageError,
      code: 'INVALID_ARGUMENT',
      message: '--$flagName must be a positive number (got "$raw").',
    );
  }
  return parsed;
}

File _requireExistingFile(String? rawPath, String flagName) {
  final trimmed = rawPath?.trim() ?? '';
  if (trimmed.isEmpty) {
    throw SuiteCliException(
      exitCode: SuiteExitCode.usageError,
      code: 'MISSING_ARGUMENT',
      message: 'Missing required --$flagName <path> argument.',
    );
  }
  final file = File(trimmed);
  if (!file.existsSync()) {
    throw SuiteCliException(
      exitCode: SuiteExitCode.usageError,
      code: 'FILE_NOT_FOUND',
      message: 'Capture file not found: $trimmed',
    );
  }
  return file;
}

bool _matchesFilterExpression(PacketRecord p, String? expr) {
  if (expr == null || expr.trim().isEmpty) return true;
  final q = expr.trim().toLowerCase();
  return p.srcIp.toLowerCase().contains(q) ||
      p.dstIp.toLowerCase().contains(q) ||
      p.detectedProtocol.toLowerCase().contains(q) ||
      p.summary.toLowerCase().contains(q) ||
      (p.srcPort?.toString() == q) ||
      (p.dstPort?.toString() == q);
}

// =============================================================================
// inspect
// =============================================================================

class _InspectCommand extends SuiteCliCommand {
  _InspectCommand() {
    argParser
      ..addOption(
        'file',
        help: 'Path to a .pcap or .pcapng capture file.',
      )
      ..addOption(
        'filter',
        help: 'Optional substring filter matching IP, port, protocol, or summary.',
      )
      ..addOption(
        'protocol',
        help: 'Optional protocol name filter (exact case-insensitive match).',
      )
      ..addOption(
        'limit',
        defaultsTo: '100',
        help: 'Maximum number of packets to return when --include-packets is set.',
      )
      ..addFlag(
        'include-packets',
        negatable: false,
        help: 'Include dissected packet records in the JSON output.',
      );
  }

  @override
  String get name => 'inspect';

  @override
  String get description =>
      'Dissect a PCAP/PCAPNG file and summarize protocols, triage counts, and flows.';

  @override
  Future<int> run() async {
    final res = argResults!;
    final file = _requireExistingFile(res.option('file'), 'file');
    final filterExpr = res.option('filter');
    final protocolFilter = res.option('protocol')?.trim();
    final limit = _parsePositiveInt(res.option('limit')!, 'limit');
    final includePackets = res.flag('include-packets');

    final repo = PacketRepository();
    try {
      await repo.loadFromFileStreaming(file);
      final totalPackets = repo.getPacketCount(silenceLanChatter: false);
      final allPackets = repo.queryPackets(
        offset: 0,
        limit: totalPackets > 0 ? totalPackets : 1,
        silenceLanChatter: false,
        protocolPills:
            protocolFilter != null && protocolFilter.isNotEmpty
                ? {protocolFilter}
                : const {},
      );

      final filtered = allPackets
          .where((p) => _matchesFilterExpression(p, filterExpr))
          .toList(growable: false);

      final protocolCounts = <String, int>{};
      final triageCounts = <String, int>{};
      for (final p in filtered) {
        protocolCounts[p.detectedProtocol] =
            (protocolCounts[p.detectedProtocol] ?? 0) + 1;
        triageCounts[p.triageStatus.name] =
            (triageCounts[p.triageStatus.name] ?? 0) + 1;
      }

      final topFlows = repo.getFlows(limit: 10).map((f) {
        return {
          'flowHash': f.flowHash,
          'srcIp': f.srcIp,
          'dstIp': f.dstIp,
          if (f.srcPort != null) 'srcPort': f.srcPort,
          if (f.dstPort != null) 'dstPort': f.dstPort,
          'protocol': f.protocol,
          'packetCount': f.packetCount,
          'totalBytes': f.totalBytes,
          'avgDeltaMs': double.parse((f.avgDeltaUs / 1000.0).toStringAsFixed(3)),
          'maxDeltaMs': double.parse((f.maxDeltaUs / 1000.0).toStringAsFixed(3)),
        };
      }).toList(growable: false);

      final data = <String, dynamic>{
        'file': file.path,
        'totalPackets': totalPackets,
        'filteredPackets': filtered.length,
        'protocols': protocolCounts,
        'triageCounts': triageCounts,
        'topFlows': topFlows,
        if (includePackets)
          'packets': filtered
              .take(limit)
              .map(packetRecordToCliJson)
              .toList(growable: false),
      };

      return emitSuccess(
        data,
        tableRenderer: (_) {
          final buf = StringBuffer();
          buf.writeln('File: ${file.path}');
          buf.writeln('Packets: ${filtered.length} / $totalPackets');
          buf.writeln('Protocols:');
          final sortedProtos = protocolCounts.entries.toList()
            ..sort((a, b) => b.value.compareTo(a.value));
          for (final e in sortedProtos) {
            buf.writeln('  ${e.key.padRight(20)} ${e.value}');
          }
          return buf.toString().trimRight();
        },
      );
    } on FormatException catch (e) {
      return emitFailure(
        exitCode: SuiteExitCode.runtimeError,
        code: 'INVALID_CAPTURE',
        message: e.message,
      );
    } finally {
      repo.dispose();
    }
  }
}

// =============================================================================
// diff
// =============================================================================

class _DiffCommand extends SuiteCliCommand {
  _DiffCommand() {
    argParser
      ..addOption(
        'baseline',
        help: 'Path to the baseline (Capture A) .pcap/.pcapng file.',
      )
      ..addOption(
        'target',
        help: 'Path to the target (Capture B) .pcap/.pcapng file.',
      )
      ..addOption(
        'latency-threshold-ms',
        defaultsTo: '5',
        help: 'Transit latency spike threshold in milliseconds.',
      );
  }

  @override
  String get name => 'diff';

  @override
  String get description =>
      'Compare a baseline capture against a target capture and compute clock skew and deltas.';

  @override
  Future<int> run() async {
    final res = argResults!;
    final baselineFile = _requireExistingFile(res.option('baseline'), 'baseline');
    final targetFile = _requireExistingFile(res.option('target'), 'target');
    final thresholdMs = _parsePositiveDouble(
      res.option('latency-threshold-ms')!,
      'latency-threshold-ms',
    );

    final repo = PacketRepository();
    final rules = repo.customRules;
    repo.dispose();

    final engine = MultiCaptureDiffEngine();
    try {
      await engine.ingestCaptures(
        [
          CaptureSourceInput(label: 'Baseline', filePath: baselineFile.path),
          CaptureSourceInput(label: 'Target', filePath: targetFile.path),
        ],
        customRules: rules,
        latencySpikeThresholdUs: (thresholdMs * 1000).round(),
      );

      final allRecords = engine.queryDiffRecords(
        filterMode: DiffFilterMode.fullDiff,
      );

      int onlyInBaseline = 0;
      int onlyInTarget = 0;
      int matchedCount = 0;
      int deltaCount = 0;
      double deltaSumUs = 0;
      int maxDeltaUs = 0;

      for (final r in allRecords) {
        if (r.statuses.contains(DiffStatus.injected)) {
          onlyInTarget++;
        } else if (r.hopMatches.containsKey(1)) {
          matchedCount++;
          final d = r.maxTransitDeltaUs;
          if (d != null) {
            deltaSumUs += d;
            deltaCount++;
            if (d.abs() > maxDeltaUs.abs()) {
              maxDeltaUs = d;
            }
          }
        } else {
          onlyInBaseline++;
        }
      }

      final estimatedClockSkewUs =
          engine.slots.length > 1 ? engine.slots[1].clockOffsetUs : 0;
      final avgLatencyDeltaMs = deltaCount > 0 ? (deltaSumUs / deltaCount) / 1000.0 : 0.0;
      final maxLatencyDeltaMs = maxDeltaUs / 1000.0;

      return emitSuccess({
        'baseline': baselineFile.path,
        'target': targetFile.path,
        'baselinePackets': engine.slots.isNotEmpty ? engine.slots[0].packetCount : 0,
        'targetPackets': engine.slots.length > 1 ? engine.slots[1].packetCount : 0,
        'matchedCount': matchedCount,
        'onlyInBaseline': onlyInBaseline,
        'onlyInTarget': onlyInTarget,
        'estimatedClockSkewUs': estimatedClockSkewUs,
        'latencyDeltaMs': {
          'avg': double.parse(avgLatencyDeltaMs.toStringAsFixed(3)),
          'max': double.parse(maxLatencyDeltaMs.toStringAsFixed(3)),
        },
        'flows': engine.flowSummaries.map((f) {
          return {
            'flowHash': f.flowHash,
            'srcIp': f.srcIp,
            'dstIp': f.dstIp,
            if (f.srcPort != null) 'srcPort': f.srcPort,
            if (f.dstPort != null) 'dstPort': f.dstPort,
            'protocol': f.protocolName,
            'totalSent': f.totalSent,
            'droppedCount': f.droppedCount,
            'outOfOrderCount': f.outOfOrderCount,
            'spikeCount': f.spikeCount,
            'avgTransitDeltaMs': double.parse((f.avgTransitDeltaUs / 1000.0).toStringAsFixed(3)),
            'maxTransitDeltaMs': double.parse((f.maxTransitDeltaUs / 1000.0).toStringAsFixed(3)),
          };
        }).toList(growable: false),
      });
    } on FormatException catch (e) {
      return emitFailure(
        exitCode: SuiteExitCode.runtimeError,
        code: 'INVALID_CAPTURE',
        message: e.message,
      );
    } finally {
      engine.dispose();
    }
  }
}

// =============================================================================
// streams
// =============================================================================

class _StreamsCommand extends SuiteCliCommand {
  _StreamsCommand() {
    argParser
      ..addOption(
        'file',
        help: 'Path to a .pcap or .pcapng capture file.',
      )
      ..addOption(
        'limit',
        defaultsTo: '50',
        help: 'Maximum number of 5-tuple streams to return.',
      );
  }

  @override
  String get name => 'streams';

  @override
  String get description => 'List top 5-tuple streams sorted by packet count.';

  @override
  Future<int> run() async {
    final res = argResults!;
    final file = _requireExistingFile(res.option('file'), 'file');
    final limit = _parsePositiveInt(res.option('limit')!, 'limit');

    final repo = PacketRepository();
    try {
      await repo.loadFromFileStreaming(file);
      final flows = repo.getFlows(limit: limit);
      final rows = flows.map((f) {
        return {
          'flowHash': f.flowHash,
          'srcIp': f.srcIp,
          'dstIp': f.dstIp,
          if (f.srcPort != null) 'srcPort': f.srcPort,
          if (f.dstPort != null) 'dstPort': f.dstPort,
          'ipProto': f.ipProto,
          'protocol': f.protocol,
          'packetCount': f.packetCount,
          'totalBytes': f.totalBytes,
          'minDeltaMs': double.parse((f.minDeltaUs / 1000.0).toStringAsFixed(3)),
          'maxDeltaMs': double.parse((f.maxDeltaUs / 1000.0).toStringAsFixed(3)),
          'avgDeltaMs': double.parse((f.avgDeltaUs / 1000.0).toStringAsFixed(3)),
          'firstSeenUs': f.firstSeenUs,
          'lastSeenUs': f.lastSeenUs,
        };
      }).toList(growable: false);

      return emitSuccess({
        'file': file.path,
        'count': rows.length,
        'streams': rows,
      });
    } on FormatException catch (e) {
      return emitFailure(
        exitCode: SuiteExitCode.runtimeError,
        code: 'INVALID_CAPTURE',
        message: e.message,
      );
    } finally {
      repo.dispose();
    }
  }
}

// =============================================================================
// export
// =============================================================================

class _ExportCommand extends SuiteCliCommand {
  _ExportCommand() {
    argParser
      ..addOption(
        'file',
        help: 'Path to a .pcap or .pcapng capture file.',
      )
      ..addOption(
        'filter',
        help: 'Optional substring filter matching IP, port, protocol, or summary.',
      )
      ..addOption(
        'protocol',
        help: 'Optional protocol name filter (exact case-insensitive match).',
      )
      ..addOption(
        'format',
        allowed: const ['csv', 'json'],
        defaultsTo: 'csv',
        help: 'Export format (csv or json).',
      )
      ..addOption(
        'out',
        help: 'Output file path.',
      );
  }

  @override
  String get name => 'export';

  @override
  String get description => 'Export dissected packets from a capture file to CSV or JSON.';

  @override
  Future<int> run() async {
    final res = argResults!;
    final file = _requireExistingFile(res.option('file'), 'file');
    final format = res.option('format')!;
    final outPath = res.option('out')?.trim() ?? '';
    if (outPath.isEmpty) {
      return emitFailure(
        exitCode: SuiteExitCode.usageError,
        code: 'MISSING_ARGUMENT',
        message: 'Missing required --out <file> argument.',
      );
    }

    final filterExpr = res.option('filter');
    final protocolFilter = res.option('protocol')?.trim();

    final repo = PacketRepository();
    try {
      await repo.loadFromFileStreaming(file);
      final totalPackets = repo.getPacketCount(silenceLanChatter: false);
      final allPackets = repo.queryPackets(
        offset: 0,
        limit: totalPackets > 0 ? totalPackets : 1,
        silenceLanChatter: false,
        protocolPills:
            protocolFilter != null && protocolFilter.isNotEmpty
                ? {protocolFilter}
                : const {},
      );
      final filtered = allPackets
          .where((p) => _matchesFilterExpression(p, filterExpr))
          .toList(growable: false);

      final outFile = File(outPath);
      if (!outFile.parent.existsSync()) {
        outFile.parent.createSync(recursive: true);
      }

      if (format == 'csv') {
        outFile.writeAsStringSync(CsvExportService.exportPacketsToCsv(filtered));
      } else {
        final payload = {
          'file': file.path,
          'exportedPackets': filtered.length,
          'packets': filtered.map(packetRecordToCliJson).toList(growable: false),
        };
        outFile.writeAsStringSync(const JsonEncoder.withIndent('  ').convert(payload));
      }

      return emitSuccess({
        'file': file.path,
        'format': format,
        'out': outFile.path,
        'exportedPackets': filtered.length,
      });
    } on FormatException catch (e) {
      return emitFailure(
        exitCode: SuiteExitCode.runtimeError,
        code: 'INVALID_CAPTURE',
        message: e.message,
      );
    } finally {
      repo.dispose();
    }
  }
}

// =============================================================================
// gui status | results | shutdown
// =============================================================================

class _GuiCommand extends SuiteCliCommand {
  _GuiCommand() {
    addSubcommand(_GuiActionSubcommand('status', 'Query GET /status on running instance.'));
    addSubcommand(_GuiActionSubcommand('results', 'Query GET /results on running instance.'));
    addSubcommand(_GuiActionSubcommand('shutdown', 'Send POST /shutdown to running instance.'));
  }

  @override
  String get name => 'gui';

  @override
  String get description =>
      'Inspect or shut down a running Packet Scout GUI instance.';
}

class _GuiActionSubcommand extends SuiteCliCommand {
  _GuiActionSubcommand(this.name, this.description);

  @override
  final String name;

  @override
  final String description;

  @override
  String get executionMode => 'connect';

  @override
  Future<int> run() async {
    final client = SuiteControlClient.resolve(
      appIdOrAlias: 'packet-scout',
      hostOverride: suiteRunner.controlHost,
      portOverride: suiteRunner.controlPortOption,
      tokenOverride: suiteRunner.controlToken,
      timeout: suiteRunner.timeoutDuration ?? const Duration(seconds: 5),
    );

    final SuiteCliEnvelope response;
    switch (name) {
      case 'status':
        response = await client.getStatus();
      case 'results':
        response = await client.getResults();
      case 'shutdown':
        response = await client.shutdown();
      default:
        return emitFailure(
          exitCode: SuiteExitCode.usageError,
          code: 'UNKNOWN_SUBCOMMAND',
          message: 'Unknown gui subcommand: $name',
        );
    }

    if (!response.ok) {
      return emitFailure(
        exitCode: SuiteExitCode.runtimeError,
        code: response.error?.code ?? 'CONTROL_ERROR',
        message: response.error?.message ?? 'Control server returned error.',
        data: response.data,
      );
    }

    return emitSuccess(response.data);
  }
}
