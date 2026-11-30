import 'dart:convert';
import 'package:csv/csv.dart';
import '../../../domain/models/syslog_overlay_entry.dart';

/// Parses Syslog Scout JSON/CSV exports and plain RFC 3164/5424 log files
/// into chronologically sorted [SyslogOverlayEntry] records.
class SyslogOverlayImportService {
  SyslogOverlayImportService._();

  static const List<String> _facilityNames = [
    'kern',
    'user',
    'mail',
    'daemon',
    'auth',
    'syslog',
    'lpr',
    'news',
    'uucp',
    'cron',
    'authpriv',
    'ftp',
    'ntp',
    'security',
    'console',
    'solaris-cron',
    'local0',
    'local1',
    'local2',
    'local3',
    'local4',
    'local5',
    'local6',
    'local7',
  ];

  static const Map<String, int> _monthMap = {
    'jan': 1,
    'feb': 2,
    'mar': 3,
    'apr': 4,
    'may': 5,
    'jun': 6,
    'jul': 7,
    'aug': 8,
    'sep': 9,
    'oct': 10,
    'nov': 11,
    'dec': 12,
  };

  /// Parses [content] as Syslog Scout JSON, Syslog Scout CSV, or plain
  /// RFC 3164/5424 log text, returning entries sorted ascending by `timestampUs`.
  static List<SyslogOverlayEntry> parseContent(String content) {
    final cleaned = _stripBom(content).trim();
    if (cleaned.isEmpty) return const [];

    List<SyslogOverlayEntry> entries = const [];

    // 1. Try JSON first if content looks like JSON array or object.
    if (cleaned.startsWith('[') || cleaned.startsWith('{')) {
      entries = _tryParseJson(cleaned);
    }

    // 2. Try CSV if JSON produced nothing and content looks like CSV with header.
    if (entries.isEmpty && _looksLikeCsv(cleaned)) {
      entries = _tryParseCsv(cleaned);
    }

    // 3. Fallback to plain RFC 5424 / RFC 3164 / ISO-prefixed log lines.
    if (entries.isEmpty) {
      entries = _parsePlainRfcLines(cleaned);
    }

    final sorted = List<SyslogOverlayEntry>.from(entries)
      ..sort((a, b) => a.timestampUs.compareTo(b.timestampUs));
    return sorted;
  }

  static String _stripBom(String input) {
    if (input.startsWith('\uFEFF')) {
      return input.substring(1);
    }
    return input;
  }

  // ---------------------------------------------------------------------------
  // JSON Parser (Syslog Scout ExportService.logsToJson)
  // ---------------------------------------------------------------------------

  static List<SyslogOverlayEntry> _tryParseJson(String content) {
    try {
      final decoded = jsonDecode(content);
      List<dynamic>? rawList;
      if (decoded is List) {
        rawList = decoded;
      } else if (decoded is Map<String, dynamic>) {
        if (decoded['logs'] is List) {
          rawList = decoded['logs'] as List<dynamic>;
        } else if (decoded['records'] is List) {
          rawList = decoded['records'] as List<dynamic>;
        } else if (decoded['entries'] is List) {
          rawList = decoded['entries'] as List<dynamic>;
        }
      }
      if (rawList == null) return const [];

      final result = <SyslogOverlayEntry>[];
      for (var i = 0; i < rawList.length; i++) {
        final item = rawList[i];
        if (item is! Map) continue;
        final map = item.map((k, v) => MapEntry(k.toString(), v));

        final tsRaw = map['receivedAt'] ??
            map['received_at'] ??
            map['timestampUs'] ??
            map['timestamp_us'] ??
            map['timestamp'];
        final tsUs = _parseTimestampUs(tsRaw);
        if (tsUs == null) continue;

        final id = _asString(map['id']).isNotEmpty
            ? _asString(map['id'])
            : 'syslog_json_${i + 1}';
        final remoteIp = _asString(
          map['remoteIp'] ?? map['remote_ip'] ?? map['sourceIp'] ?? map['source_ip'],
        );
        final hostname = _asString(map['hostname'] ?? map['host']);
        final deviceName = _asString(
          map['customDeviceName'] ??
              map['custom_device_name'] ??
              map['deviceName'] ??
              map['device_name'],
        );
        final severity = SyslogOverlayEntry.normalizeSeverity(
          _asString(map['severity']).isNotEmpty ? _asString(map['severity']) : 'INFO',
        );
        final facility = _asString(map['facility']);
        final appName = _asString(
          map['appName'] ?? map['app_name'] ?? map['app'] ?? map['tag'],
        );
        final procId = _asString(
          map['procId'] ?? map['proc_id'] ?? map['pid'],
        );
        final message = _asString(map['message'] ?? map['msg']);
        final rawPayload = _asString(
          map['rawPayload'] ?? map['raw_payload'] ?? map['raw'],
        );

        result.add(
          SyslogOverlayEntry(
            id: id,
            timestampUs: tsUs,
            remoteIp: remoteIp,
            hostname: hostname,
            deviceName: deviceName,
            severity: severity,
            facility: facility,
            appName: appName,
            procId: procId,
            message: message,
            rawPayload: rawPayload,
          ),
        );
      }
      return result;
    } catch (_) {
      return const [];
    }
  }

  // ---------------------------------------------------------------------------
  // CSV Parser (Syslog Scout ExportService.logsToCsv)
  // ---------------------------------------------------------------------------

  static bool _looksLikeCsv(String content) {
    final firstLineEnd = content.indexOf('\n');
    final firstLine =
        (firstLineEnd == -1 ? content : content.substring(0, firstLineEnd))
            .toLowerCase();
    if (!firstLine.contains(',')) return false;
    return firstLine.contains('received at') ||
        firstLine.contains('received_at') ||
        firstLine.contains('timestamp') ||
        (firstLine.contains('severity') && firstLine.contains('message'));
  }

  static List<SyslogOverlayEntry> _tryParseCsv(String content) {
    try {
      final rows = Csv(autoDetect: false, fieldDelimiter: ',').decode(content);
      if (rows.length < 2) return const [];

      final headerIndex = <String, int>{};
      final headers = rows.first;
      for (var i = 0; i < headers.length; i++) {
        final key = _stripOwaspQuote(headers[i].toString()).trim().toLowerCase();
        headerIndex[key] = i;
      }

      int? col(List<String> candidates) {
        for (final c in candidates) {
          if (headerIndex.containsKey(c)) return headerIndex[c];
        }
        return null;
      }

      final idIdx = col(['id']);
      final tsIdx = col(['received at', 'received_at', 'receivedat', 'timestamp', 'time']);
      final ipIdx = col(['remote ip', 'remote_ip', 'remoteip', 'source ip', 'source_ip']);
      final sevIdx = col(['severity', 'level']);
      final facIdx = col(['facility']);
      final hostIdx = col(['hostname', 'host']);
      final devIdx = col(['device name', 'device_name', 'devicename', 'custom device name', 'customdevicename']);
      final appIdx = col(['app / tag', 'app/tag', 'app name', 'app_name', 'appname', 'app', 'tag']);
      final pidIdx = col(['pid', 'proc id', 'proc_id', 'procid']);
      final msgIdx = col(['message', 'msg']);
      final rawIdx = col(['raw payload', 'raw_payload', 'rawpayload', 'raw']);

      if (tsIdx == null) return const [];

      String cell(List<dynamic> row, int? idx) {
        if (idx == null || idx < 0 || idx >= row.length) return '';
        return _stripOwaspQuote(row[idx]?.toString() ?? '').trim();
      }

      final result = <SyslogOverlayEntry>[];
      for (var i = 1; i < rows.length; i++) {
        final row = rows[i];
        if (row.isEmpty) continue;

        final tsRaw = cell(row, tsIdx);
        final tsUs = _parseTimestampUs(tsRaw);
        if (tsUs == null) continue;

        final rawId = cell(row, idIdx);
        final id = rawId.isNotEmpty ? rawId : 'syslog_csv_$i';
        final rawSeverity = cell(row, sevIdx);

        result.add(
          SyslogOverlayEntry(
            id: id,
            timestampUs: tsUs,
            remoteIp: cell(row, ipIdx),
            hostname: cell(row, hostIdx),
            deviceName: cell(row, devIdx),
            severity: SyslogOverlayEntry.normalizeSeverity(
              rawSeverity.isNotEmpty ? rawSeverity : 'INFO',
            ),
            facility: cell(row, facIdx),
            appName: cell(row, appIdx),
            procId: cell(row, pidIdx),
            message: cell(row, msgIdx),
            rawPayload: cell(row, rawIdx),
          ),
        );
      }
      return result;
    } catch (_) {
      return const [];
    }
  }

  /// Strips a leading single quote added by OWASP CSV formula-injection escaping
  /// (e.g., `'=SUM(...)`, `'+...`, `'-...`, `'@...`).
  static String _stripOwaspQuote(String value) {
    if (value.length >= 2 && value.startsWith("'")) {
      final next = value[1];
      if (next == '=' ||
          next == '+' ||
          next == '-' ||
          next == '@' ||
          next == '\t' ||
          next == '\r') {
        return value.substring(1);
      }
    }
    return value;
  }

  // ---------------------------------------------------------------------------
  // Plain RFC 5424 / RFC 3164 Fallback Parser
  // ---------------------------------------------------------------------------

  static final RegExp _rfc5424Regex = RegExp(
    r'^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$',
  );

  static final RegExp _rfc3164Regex = RegExp(
    r'^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$',
  );

  static final RegExp _isoLineRegex = RegExp(
    r'^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?:\[([A-Za-z]+)\]\s+)?(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$',
  );

  static List<SyslogOverlayEntry> _parsePlainRfcLines(String content) {
    final lines = const LineSplitter().convert(content);
    final result = <SyslogOverlayEntry>[];

    for (var i = 0; i < lines.length; i++) {
      final line = lines[i].trim();
      if (line.isEmpty) continue;

      final entry = _parseSingleRfcLine(line, i + 1);
      if (entry != null) {
        result.add(entry);
      }
    }
    return result;
  }

  static SyslogOverlayEntry? _parseSingleRfcLine(String line, int lineNum) {
    // 1. RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
    final m5424 = _rfc5424Regex.firstMatch(line);
    if (m5424 != null) {
      final pri = int.tryParse(m5424.group(1) ?? '');
      final tsUs = _parseTimestampUs(m5424.group(3));
      if (tsUs != null) {
        final (facility, severity) = _decodePri(pri);
        final hostname = _cleanNilValue(m5424.group(4) ?? '');
        final appName = _cleanNilValue(m5424.group(5) ?? '');
        final procId = _cleanNilValue(m5424.group(6) ?? '');
        var remainder = (m5424.group(8) ?? '').trim();
        // Strip leading structured data ("-" or "[...]") if present.
        if (remainder.startsWith('- ')) {
          remainder = remainder.substring(2).trim();
        } else if (remainder == '-') {
          remainder = '';
        } else if (remainder.startsWith('[')) {
          final sdEnd = remainder.lastIndexOf(']');
          if (sdEnd != -1 && sdEnd + 1 < remainder.length) {
            remainder = remainder.substring(sdEnd + 1).trim();
          }
        }
        return SyslogOverlayEntry(
          id: 'syslog_rfc_$lineNum',
          timestampUs: tsUs,
          hostname: hostname,
          severity: severity,
          facility: facility,
          appName: appName,
          procId: procId,
          message: remainder,
          rawPayload: line,
        );
      }
    }

    // 2. RFC 3164: [<PRI>]Mmm dd hh:mm:ss HOSTNAME TAG[PID]: MESSAGE
    final m3164 = _rfc3164Regex.firstMatch(line);
    if (m3164 != null) {
      final pri = int.tryParse(m3164.group(1) ?? '');
      final tsUs = _parseRfc3164TimestampUs(m3164.group(2) ?? '');
      if (tsUs != null) {
        final (facility, severity) = _decodePri(pri);
        return SyslogOverlayEntry(
          id: 'syslog_rfc_$lineNum',
          timestampUs: tsUs,
          hostname: m3164.group(3) ?? '',
          severity: severity,
          facility: facility,
          appName: m3164.group(4) ?? '',
          procId: m3164.group(5) ?? '',
          message: m3164.group(6) ?? '',
          rawPayload: line,
        );
      }
    }

    // 3. ISO-8601 prefixed plain log line
    final mIso = _isoLineRegex.firstMatch(line);
    if (mIso != null) {
      final tsUs = _parseTimestampUs(mIso.group(1));
      if (tsUs != null) {
        final sev = mIso.group(2);
        return SyslogOverlayEntry(
          id: 'syslog_rfc_$lineNum',
          timestampUs: tsUs,
          hostname: mIso.group(3) ?? '',
          severity: SyslogOverlayEntry.normalizeSeverity(sev ?? 'INFO'),
          appName: mIso.group(4) ?? '',
          procId: mIso.group(5) ?? '',
          message: mIso.group(6) ?? '',
          rawPayload: line,
        );
      }
    }

    return null;
  }

  static (String facility, String severity) _decodePri(int? pri) {
    if (pri == null || pri < 0) return ('', 'INFO');
    final facIdx = pri >> 3;
    final sevIdx = pri & 7;
    final facility =
        facIdx >= 0 && facIdx < _facilityNames.length
            ? _facilityNames[facIdx]
            : '$facIdx';
    final severity = SyslogOverlayEntry.normalizeSeverity('$sevIdx');
    return (facility, severity);
  }

  static String _cleanNilValue(String value) => value == '-' ? '' : value;

  static int? _parseRfc3164TimestampUs(String raw) {
    final parts = raw.trim().split(RegExp(r'\s+'));
    if (parts.length != 3) return null;
    final month = _monthMap[parts[0].toLowerCase()];
    final day = int.tryParse(parts[1]);
    final timeParts = parts[2].split(':');
    if (month == null || day == null || timeParts.length != 3) return null;
    final hour = int.tryParse(timeParts[0]);
    final minute = int.tryParse(timeParts[1]);
    final second = int.tryParse(timeParts[2]);
    if (hour == null || minute == null || second == null) return null;

    final year = DateTime.now().year;
    return DateTime(year, month, day, hour, minute, second).microsecondsSinceEpoch;
  }

  static int? _parseTimestampUs(dynamic raw) {
    if (raw == null) return null;
    if (raw is int) {
      return _normalizeEpochInt(raw);
    }
    if (raw is double) {
      return _normalizeEpochInt(raw.round());
    }
    final str = raw.toString().trim();
    if (str.isEmpty || str == '-') return null;

    final parsedDate = DateTime.tryParse(str);
    if (parsedDate != null) {
      return parsedDate.microsecondsSinceEpoch;
    }

    final asInt = int.tryParse(str);
    if (asInt != null) {
      return _normalizeEpochInt(asInt);
    }

    return _parseRfc3164TimestampUs(str);
  }

  static int _normalizeEpochInt(int value) {
    if (value.abs() >= 100000000000000) {
      // Microseconds
      return value;
    } else if (value.abs() >= 100000000000) {
      // Milliseconds
      return value * 1000;
    } else {
      // Seconds
      return value * 1000000;
    }
  }

  static String _asString(dynamic value) {
    if (value == null) return '';
    return value.toString().trim();
  }
}
