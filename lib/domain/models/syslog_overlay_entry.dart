/// Represents a single syslog record imported for chronological overlay
/// alongside captured network packets.
class SyslogOverlayEntry {
  const SyslogOverlayEntry({
    required this.id,
    required this.timestampUs,
    this.remoteIp = '',
    this.hostname = '',
    this.deviceName = '',
    this.severity = 'INFO',
    this.facility = '',
    this.appName = '',
    this.procId = '',
    this.message = '',
    this.rawPayload = '',
  });

  final String id;
  final int timestampUs;
  final String remoteIp;
  final String hostname;
  final String deviceName;
  final String severity;
  final String facility;
  final String appName;
  final String procId;
  final String message;
  final String rawPayload;

  /// Preferred human-readable source identifier.
  String get displaySource =>
      deviceName.isNotEmpty
          ? deviceName
          : (hostname.isNotEmpty ? hostname : remoteIp);

  /// Normalized uppercase syslog severity level:
  /// `EMERG`, `ALERT`, `CRIT`, `ERR`, `WARN`, `NOTICE`, `INFO`, or `DEBUG`.
  String get severityLevel => normalizeSeverity(severity);

  /// Returns `true` for error-class severities (`EMERG`, `ALERT`, `CRIT`, `ERR`).
  bool get isErrorLevel {
    switch (severityLevel) {
      case 'EMERG':
      case 'ALERT':
      case 'CRIT':
      case 'ERR':
        return true;
      default:
        return false;
    }
  }

  /// Returns `true` for warning severity (`WARN`).
  bool get isWarningLevel => severityLevel == 'WARN';

  /// Timestamp shifted by the active clock offset in microseconds.
  int adjustedTimestampUs(int offsetUs) => timestampUs + offsetUs;

  /// Formats the timestamp with [offsetUs] applied as `YYYY-MM-DD HH:mm:ss.SSS`.
  String formattedTimeWithOffset(int offsetUs) {
    final dt = DateTime.fromMicrosecondsSinceEpoch(timestampUs + offsetUs);
    final y = dt.year.toString().padLeft(4, '0');
    final m = dt.month.toString().padLeft(2, '0');
    final d = dt.day.toString().padLeft(2, '0');
    final h = dt.hour.toString().padLeft(2, '0');
    final min = dt.minute.toString().padLeft(2, '0');
    final s = dt.second.toString().padLeft(2, '0');
    final ms = dt.millisecond.toString().padLeft(3, '0');
    return '$y-$m-$d $h:$min:$s.$ms';
  }

  /// Formats the original unshifted timestamp.
  String get formattedDateTime => formattedTimeWithOffset(0);

  /// Normalizes a raw severity string or RFC 5424 numeric code (0-7)
  /// to one of `EMERG`, `ALERT`, `CRIT`, `ERR`, `WARN`, `NOTICE`, `INFO`, `DEBUG`.
  static String normalizeSeverity(String raw) {
    final cleaned = raw.trim().toUpperCase();
    switch (cleaned) {
      case '0':
      case 'EMERG':
      case 'EMERGENCY':
      case 'PANIC':
        return 'EMERG';
      case '1':
      case 'ALERT':
        return 'ALERT';
      case '2':
      case 'CRIT':
      case 'CRITICAL':
        return 'CRIT';
      case '3':
      case 'ERR':
      case 'ERROR':
        return 'ERR';
      case '4':
      case 'WARN':
      case 'WARNING':
        return 'WARN';
      case '5':
      case 'NOTICE':
        return 'NOTICE';
      case '6':
      case 'INFO':
      case 'INFORMATIONAL':
        return 'INFO';
      case '7':
      case 'DEBUG':
        return 'DEBUG';
      default:
        if (cleaned.startsWith('EMERG')) return 'EMERG';
        if (cleaned.startsWith('ALERT')) return 'ALERT';
        if (cleaned.startsWith('CRIT')) return 'CRIT';
        if (cleaned.startsWith('ERR')) return 'ERR';
        if (cleaned.startsWith('WARN')) return 'WARN';
        if (cleaned.startsWith('NOTIC')) return 'NOTICE';
        if (cleaned.startsWith('DEBUG')) return 'DEBUG';
        return 'INFO';
    }
  }

  SyslogOverlayEntry copyWith({
    String? id,
    int? timestampUs,
    String? remoteIp,
    String? hostname,
    String? deviceName,
    String? severity,
    String? facility,
    String? appName,
    String? procId,
    String? message,
    String? rawPayload,
  }) {
    return SyslogOverlayEntry(
      id: id ?? this.id,
      timestampUs: timestampUs ?? this.timestampUs,
      remoteIp: remoteIp ?? this.remoteIp,
      hostname: hostname ?? this.hostname,
      deviceName: deviceName ?? this.deviceName,
      severity: severity ?? this.severity,
      facility: facility ?? this.facility,
      appName: appName ?? this.appName,
      procId: procId ?? this.procId,
      message: message ?? this.message,
      rawPayload: rawPayload ?? this.rawPayload,
    );
  }
}
