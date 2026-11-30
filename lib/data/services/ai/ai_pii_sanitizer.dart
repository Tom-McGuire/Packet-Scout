/// Configuration controlling which network and local identifiers are masked
/// before outbound prompts are sent to external or local LLM backends.
class AiPrivacyConfig {
  const AiPrivacyConfig({
    this.enabled = true,
    this.maskMacAddresses = true,
    this.preserveMacOui = false,
    this.maskIpAddresses = true,
    this.maskFilePaths = true,
  });

  final bool enabled;
  final bool maskMacAddresses;
  final bool preserveMacOui;
  final bool maskIpAddresses;
  final bool maskFilePaths;

  AiPrivacyConfig copyWith({
    bool? enabled,
    bool? maskMacAddresses,
    bool? preserveMacOui,
    bool? maskIpAddresses,
    bool? maskFilePaths,
  }) {
    return AiPrivacyConfig(
      enabled: enabled ?? this.enabled,
      maskMacAddresses: maskMacAddresses ?? this.maskMacAddresses,
      preserveMacOui: preserveMacOui ?? this.preserveMacOui,
      maskIpAddresses: maskIpAddresses ?? this.maskIpAddresses,
      maskFilePaths: maskFilePaths ?? this.maskFilePaths,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AiPrivacyConfig &&
        other.enabled == enabled &&
        other.maskMacAddresses == maskMacAddresses &&
        other.preserveMacOui == preserveMacOui &&
        other.maskIpAddresses == maskIpAddresses &&
        other.maskFilePaths == maskFilePaths;
  }

  @override
  int get hashCode => Object.hash(
        enabled,
        maskMacAddresses,
        preserveMacOui,
        maskIpAddresses,
        maskFilePaths,
      );
}

/// Session-scoped reversible PII sanitizer for AI assistant queries.
///
/// Masks MAC addresses, IPv4/IPv6 addresses, and local filesystem paths into
/// deterministic tokens before sending prompts to an LLM, then restores the
/// original values in the LLM response locally.
class AiPiiSanitizer {
  AiPiiSanitizer({this.config = const AiPrivacyConfig()});

  AiPrivacyConfig config;

  final Map<String, String> _realToToken = {};
  final Map<String, String> _tokenToReal = {};

  int _macCounter = 0;
  int _ipv4Counter = 0;
  int _ipv6Counter = 0;
  int _pathCounter = 0;

  // Matches Unix local paths (/home/..., /Users/..., /tmp/..., /var/...)
  // and Windows user paths (C:\Users\... or C:/Users/...).
  static final RegExp _filePathRegex = RegExp(
    r'''(?<![A-Za-z0-9_.\-/\\])((?:/(?:home|Users|tmp|var)/[^\s"'<>|)\]},;]+)|(?:[A-Za-z]:[\\/][Uu]sers[\\/][^\s"'<>|)\]},;]+))''',
  );

  // Matches 6-octet MAC addresses with consistent colon or hyphen separators.
  // Negative lookbehind/lookahead avoids partial matches inside IPv6 or longer hex strings.
  static final RegExp _macRegex = RegExp(
    r'(?<![0-9A-Fa-f:\-])([0-9A-Fa-f]{2})([:\-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})(?![0-9A-Fa-f:\-])',
  );

  // Matches dotted-quad IPv4 addresses.
  static final RegExp _ipv4Regex = RegExp(
    r'(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])',
  );

  // Matches full 8-group IPv6 addresses or compressed IPv6 addresses containing `::`.
  // Does not match 3-group timestamps (12:34:56) or 6-group MAC addresses.
  static final RegExp _ipv6Regex = RegExp(
    r'(?<![0-9A-Za-z:])('
    r'(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,7}:'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}'
    r'|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}'
    r'|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}'
    r'|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)'
    r')(?![0-9A-Za-z:])',
  );

  /// Read-only view of the current session's token -> real value mappings.
  Map<String, String> get tokenToRealMap => Map.unmodifiable(_tokenToReal);

  /// Clears all session mappings and resets token counters.
  void resetSession() {
    _realToToken.clear();
    _tokenToReal.clear();
    _macCounter = 0;
    _ipv4Counter = 0;
    _ipv6Counter = 0;
    _pathCounter = 0;
  }

  /// Replaces sensitive network identifiers and local paths with reversible
  /// session-scoped tokens according to [config].
  String sanitize(String input) {
    if (!config.enabled || input.isEmpty) return input;

    var result = input;

    if (config.maskFilePaths) {
      result = _maskFilePaths(result);
    }

    if (config.maskMacAddresses) {
      result = _maskMacAddresses(result);
    }

    if (config.maskIpAddresses) {
      result = _maskIpv4Addresses(result);
      result = _maskIpv6Addresses(result);
    }

    return result;
  }

  /// Restores previously generated tokens back to their original values.
  ///
  /// Tokens are replaced in descending length order so longer tokens
  /// (e.g. `IP_0100`) never collide with shorter prefixes (e.g. `IP_010`).
  String restore(String output) {
    if (_tokenToReal.isEmpty || output.isEmpty) return output;

    final sortedTokens = _tokenToReal.keys.toList()
      ..sort((a, b) => b.length.compareTo(a.length));

    var result = output;
    for (final token in sortedTokens) {
      result = result.replaceAll(token, _tokenToReal[token]!);
    }
    return result;
  }

  String _maskFilePaths(String input) {
    return input.replaceAllMapped(_filePathRegex, (match) {
      final raw = match.group(0)!;
      // Preserve trailing sentence punctuation (e.g., `/tmp/a.pcap.`).
      final trimmed = raw.replaceFirst(RegExp(r'[.,;:]+$'), '');
      final trailing = raw.substring(trimmed.length);
      if (trimmed.isEmpty) return raw;

      final key = 'path:$trimmed';
      final existing = _realToToken[key];
      if (existing != null) {
        return '$existing$trailing';
      }

      _pathCounter++;
      final token = '<local_path_${_pathCounter.toString().padLeft(2, '0')}>';
      _realToToken[key] = token;
      _tokenToReal[token] = trimmed;
      return '$token$trailing';
    });
  }

  String _maskMacAddresses(String input) {
    return input.replaceAllMapped(_macRegex, (match) {
      final raw = match.group(0)!;
      final normalized = [
        match.group(1)!,
        match.group(3)!,
        match.group(4)!,
        match.group(5)!,
        match.group(6)!,
        match.group(7)!,
      ].join(':').toLowerCase();

      if (_isSkippedMac(normalized)) {
        return raw;
      }

      final key = 'mac:$normalized';
      final existing = _realToToken[key];
      if (existing != null) {
        return existing;
      }

      _macCounter++;
      final String token;
      if (config.preserveMacOui) {
        final oui = normalized.substring(0, 8);
        final b4 = ((_macCounter >> 16) & 0xFF).toRadixString(16).padLeft(2, '0');
        final b5 = ((_macCounter >> 8) & 0xFF).toRadixString(16).padLeft(2, '0');
        final b6 = (_macCounter & 0xFF).toRadixString(16).padLeft(2, '0');
        token = '$oui:$b4:$b5:$b6';
      } else {
        token = 'MAC_${_macCounter.toString().padLeft(3, '0')}';
      }

      _realToToken[key] = token;
      _tokenToReal[token] = raw;
      return token;
    });
  }

  String _maskIpv4Addresses(String input) {
    return input.replaceAllMapped(_ipv4Regex, (match) {
      final raw = match.group(0)!;
      final o1 = int.tryParse(match.group(1)!);
      final o2 = int.tryParse(match.group(2)!);
      final o3 = int.tryParse(match.group(3)!);
      final o4 = int.tryParse(match.group(4)!);

      if (o1 == null ||
          o2 == null ||
          o3 == null ||
          o4 == null ||
          o1 > 255 ||
          o2 > 255 ||
          o3 > 255 ||
          o4 > 255) {
        return raw;
      }

      if (_isSkippedIpv4(o1, o2, o3, o4)) {
        return raw;
      }

      final key = 'ipv4:$o1.$o2.$o3.$o4';
      final existing = _realToToken[key];
      if (existing != null) {
        return existing;
      }

      _ipv4Counter++;
      final token = 'IP_${_ipv4Counter.toString().padLeft(3, '0')}';
      _realToToken[key] = token;
      _tokenToReal[token] = raw;
      return token;
    });
  }

  String _maskIpv6Addresses(String input) {
    return input.replaceAllMapped(_ipv6Regex, (match) {
      final raw = match.group(0)!;
      final groups = _expandIpv6(raw);
      if (groups == null) return raw;

      if (_isSkippedIpv6(groups)) {
        return raw;
      }

      final canonical = groups
          .map((g) => g.toRadixString(16).padLeft(4, '0'))
          .join(':');
      final key = 'ipv6:$canonical';
      final existing = _realToToken[key];
      if (existing != null) {
        return existing;
      }

      _ipv6Counter++;
      final token = 'IPV6_${_ipv6Counter.toString().padLeft(3, '0')}';
      _realToToken[key] = token;
      _tokenToReal[token] = raw;
      return token;
    });
  }

  static bool _isSkippedMac(String normalizedColonMac) {
    if (normalizedColonMac == 'ff:ff:ff:ff:ff:ff') return true;
    if (normalizedColonMac.startsWith('01:00:5e:')) return true;
    if (normalizedColonMac.startsWith('33:33:')) return true;
    return false;
  }

  static bool _isSkippedIpv4(int o1, int o2, int o3, int o4) {
    // Unspecified (0.0.0.0)
    if (o1 == 0 && o2 == 0 && o3 == 0 && o4 == 0) return true;
    // Broadcast (255.255.255.255)
    if (o1 == 255 && o2 == 255 && o3 == 255 && o4 == 255) return true;
    // Loopback (127.0.0.0/8)
    if (o1 == 127) return true;
    // Multicast (224.0.0.0/4)
    if (o1 >= 224 && o1 <= 239) return true;
    return false;
  }

  static List<int>? _expandIpv6(String raw) {
    final doubleColonParts = raw.split('::');
    if (doubleColonParts.length > 2) return null;

    if (doubleColonParts.length == 1) {
      final parts = raw.split(':');
      if (parts.length != 8) return null;
      final groups = <int>[];
      for (final p in parts) {
        final v = int.tryParse(p, radix: 16);
        if (v == null || v < 0 || v > 0xFFFF) return null;
        groups.add(v);
      }
      return groups;
    }

    final left = doubleColonParts[0].isEmpty
        ? const <String>[]
        : doubleColonParts[0].split(':');
    final right = doubleColonParts[1].isEmpty
        ? const <String>[]
        : doubleColonParts[1].split(':');

    final missing = 8 - (left.length + right.length);
    if (missing < 1) return null;

    final groups = <int>[];
    for (final p in left) {
      final v = int.tryParse(p, radix: 16);
      if (v == null || v < 0 || v > 0xFFFF) return null;
      groups.add(v);
    }
    for (var i = 0; i < missing; i++) {
      groups.add(0);
    }
    for (final p in right) {
      final v = int.tryParse(p, radix: 16);
      if (v == null || v < 0 || v > 0xFFFF) return null;
      groups.add(v);
    }
    return groups;
  }

  static bool _isSkippedIpv6(List<int> groups) {
    // Multicast (ff00::/8)
    if ((groups[0] & 0xFF00) == 0xFF00) return true;

    final firstSevenZero = groups.take(7).every((g) => g == 0);
    // Unspecified (::)
    if (firstSevenZero && groups[7] == 0) return true;
    // Loopback (::1)
    if (firstSevenZero && groups[7] == 1) return true;

    return false;
  }
}
