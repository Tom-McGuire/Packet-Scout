/// Parsed command-line launch arguments for Packet Scout.
class AppLaunchArguments {
  const AppLaunchArguments({this.openPcapPath});

  /// Path to a PCAP/PCAPNG/CAP file requested via CLI arguments, if any.
  final String? openPcapPath;

  /// Whether a capture file path was provided on launch.
  bool get hasOpenPcap => openPcapPath != null && openPcapPath!.isNotEmpty;

  static const String _openPcapFlag = '--open-pcap';
  static const String _openPcapPrefix = '--open-pcap=';

  /// Parses raw CLI [args] into an [AppLaunchArguments] instance.
  ///
  /// Supported forms:
  /// - `--open-pcap <filepath>`
  /// - `--open-pcap=<filepath>`
  /// - A bare positional path ending in `.pcap`, `.pcapng`, or `.cap`
  ///   (case-insensitive).
  ///
  /// Explicit `--open-pcap` flags take precedence over bare positional paths.
  static AppLaunchArguments parse(List<String> args) {
    String? explicitPath;
    String? positionalPath;

    for (var i = 0; i < args.length; i++) {
      final arg = args[i];

      if (arg == _openPcapFlag) {
        if (i + 1 < args.length) {
          final next = args[i + 1].trim();
          if (next.isNotEmpty && !next.startsWith('-')) {
            explicitPath = next;
            i++;
          }
        }
        continue;
      }

      if (arg.startsWith(_openPcapPrefix)) {
        final value = arg.substring(_openPcapPrefix.length).trim();
        if (value.isNotEmpty) {
          explicitPath = value;
        }
        continue;
      }

      if (positionalPath == null && !arg.startsWith('-')) {
        final trimmed = arg.trim();
        if (_hasCaptureExtension(trimmed)) {
          positionalPath = trimmed;
        }
      }
    }

    return AppLaunchArguments(openPcapPath: explicitPath ?? positionalPath);
  }

  static bool _hasCaptureExtension(String path) {
    final lower = path.toLowerCase();
    return lower.endsWith('.pcap') ||
        lower.endsWith('.pcapng') ||
        lower.endsWith('.cap');
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is AppLaunchArguments &&
          runtimeType == other.runtimeType &&
          openPcapPath == other.openPcapPath;

  @override
  int get hashCode => openPcapPath.hashCode;

  @override
  String toString() => 'AppLaunchArguments(openPcapPath: $openPcapPath)';
}
