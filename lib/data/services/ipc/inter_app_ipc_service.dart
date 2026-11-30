import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';

/// Loopback IPC service for inter-application communication across the
/// Network Suite (e.g., receiving `open_pcap` commands from TShark Interface
/// or other companion tools into an already-running Packet Scout instance).
///
/// Supports both:
/// - Newline-delimited JSON payloads over raw TCP on `127.0.0.1`
/// - HTTP `POST /command` requests with a JSON body on `127.0.0.1`
class InterAppIpcService {
  /// Well-known loopback IPC port for Packet Scout.
  static const int packetScoutIpcPort = 44106;

  /// IPC command name for opening a PCAP/PCAPNG capture file.
  static const String openPcapCommand = 'open_pcap';

  static ServerSocket? _serverSocket;

  /// Currently bound port, or `null` if the listener is not running.
  static int? get boundPort => _serverSocket?.port;

  /// Extracts a non-empty `filePath` from an `open_pcap` IPC [payload],
  /// or returns `null` if the payload is not a valid `open_pcap` command.
  static String? parseOpenPcapFilePath(Map<String, dynamic> payload) {
    if (payload['command'] != openPcapCommand) return null;
    final filePath = payload['filePath'];
    if (filePath is! String) return null;
    final trimmed = filePath.trim();
    return trimmed.isEmpty ? null : trimmed;
  }

  /// Starts listening for incoming commands on loopback IPv4 interface [port].
  ///
  /// When a JSON object command is received, [onCommand] is invoked with the
  /// decoded JSON map. If [port] is already in use or cannot be bound, returns
  /// `null` without throwing.
  static Future<ServerSocket?> startListener({
    int port = packetScoutIpcPort,
    required void Function(Map<String, dynamic> payload) onCommand,
  }) async {
    if (_serverSocket != null) {
      return _serverSocket;
    }

    try {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
      _serverSocket = server;

      server.listen(
        (client) => _handleClient(client, onCommand),
        onError: (Object err) {
          debugPrint('InterAppIpcService server error: $err');
        },
      );

      return server;
    } catch (e) {
      debugPrint(
        'InterAppIpcService: could not bind listener on port $port: $e',
      );
      return null;
    }
  }

  /// Stops and closes the IPC listener socket if active.
  static Future<void> stopListener() async {
    final server = _serverSocket;
    _serverSocket = null;
    if (server != null) {
      try {
        await server.close();
      } catch (_) {}
    }
  }

  /// Sends a raw newline-delimited JSON command [payload] to a running
  /// loopback IPC listener on [port].
  ///
  /// Returns `true` if the payload was delivered, or `false` on error.
  static Future<bool> sendCommand(
    Map<String, dynamic> payload, {
    int port = packetScoutIpcPort,
    Duration timeout = const Duration(seconds: 2),
  }) async {
    Socket? socket;
    try {
      socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        port,
        timeout: timeout,
      );
      socket.write('${jsonEncode(payload)}\n');
      await socket.flush();
      await socket.close();
      return true;
    } catch (e) {
      debugPrint(
        'InterAppIpcService: failed to send command to port $port: $e',
      );
      socket?.destroy();
      return false;
    }
  }

  /// Convenience helper to send an `open_pcap` command for [filePath] to a
  /// running Packet Scout instance on [port].
  static Future<bool> sendOpenPcap(
    String filePath, {
    int port = packetScoutIpcPort,
    Duration timeout = const Duration(seconds: 2),
  }) {
    return sendCommand(
      <String, dynamic>{
        'command': openPcapCommand,
        'filePath': filePath,
      },
      port: port,
      timeout: timeout,
    );
  }

  static void _handleClient(
    Socket client,
    void Function(Map<String, dynamic> payload) onCommand,
  ) {
    final buffer = BytesBuilder(copy: false);
    bool? isHttpMode;
    bool httpResponded = false;
    String lineCarry = '';

    void dispatchJson(String raw) {
      final trimmed = raw.trim();
      if (trimmed.isEmpty) return;
      try {
        final decoded = jsonDecode(trimmed);
        if (decoded is Map<String, dynamic>) {
          onCommand(decoded);
        }
      } catch (e) {
        debugPrint('InterAppIpcService: failed to decode JSON payload: $e');
      }
    }

    void processRawLines(String text, {bool flushRemainder = false}) {
      final combined = '$lineCarry$text';
      final parts = combined.split('\n');
      if (flushRemainder) {
        lineCarry = '';
        for (final part in parts) {
          dispatchJson(part);
        }
      } else {
        for (var i = 0; i < parts.length - 1; i++) {
          dispatchJson(parts[i]);
        }
        lineCarry = parts.last;
      }
    }

    Future<void> writeHttpResponse(int statusCode, String reason, String body) async {
      if (httpResponded) return;
      httpResponded = true;
      try {
        final bodyBytes = utf8.encode(body);
        client.write(
          'HTTP/1.1 $statusCode $reason\r\n'
          'Content-Type: application/json\r\n'
          'Content-Length: ${bodyBytes.length}\r\n'
          'Connection: close\r\n'
          '\r\n',
        );
        client.add(bodyBytes);
        await client.flush();
      } catch (_) {}
      client.destroy();
    }

    void tryHandleHttp({bool eof = false}) {
      if (httpResponded) return;
      final bytes = buffer.toBytes();
      final separatorIndex = _indexOfHeaderEnd(bytes);
      if (separatorIndex == -1) {
        if (eof) {
          writeHttpResponse(400, 'Bad Request', '{"error":"incomplete request"}');
        }
        return;
      }

      final headerText = utf8.decode(
        bytes.sublist(0, separatorIndex),
        allowMalformed: true,
      );
      final headerLines = headerText.split('\r\n');
      if (headerLines.isEmpty) {
        writeHttpResponse(400, 'Bad Request', '{"error":"empty request"}');
        return;
      }

      final requestParts = headerLines.first.split(' ');
      final method = requestParts.isNotEmpty ? requestParts[0].toUpperCase() : '';
      final path = requestParts.length > 1 ? requestParts[1] : '';

      int? contentLength;
      for (var i = 1; i < headerLines.length; i++) {
        final colonIdx = headerLines[i].indexOf(':');
        if (colonIdx == -1) continue;
        final name = headerLines[i].substring(0, colonIdx).trim().toLowerCase();
        if (name == 'content-length') {
          contentLength = int.tryParse(
            headerLines[i].substring(colonIdx + 1).trim(),
          );
        }
      }

      final bodyStart = separatorIndex + 4;
      final bodyBytes = bytes.sublist(bodyStart);
      if (contentLength != null && bodyBytes.length < contentLength && !eof) {
        return;
      }

      final effectiveBody = contentLength != null && bodyBytes.length > contentLength
          ? bodyBytes.sublist(0, contentLength)
          : bodyBytes;

      if (method != 'POST' || (path != '/command' && path != '/')) {
        writeHttpResponse(404, 'Not Found', '{"error":"not found"}');
        return;
      }

      final bodyText = utf8.decode(effectiveBody, allowMalformed: true).trim();
      try {
        final decoded = jsonDecode(bodyText);
        if (decoded is Map<String, dynamic>) {
          onCommand(decoded);
          writeHttpResponse(200, 'OK', '{"status":"ok"}');
          return;
        }
        writeHttpResponse(400, 'Bad Request', '{"error":"expected JSON object"}');
      } catch (_) {
        writeHttpResponse(400, 'Bad Request', '{"error":"invalid JSON"}');
      }
    }

    client.listen(
      (Uint8List chunk) {
        if (chunk.isEmpty) return;

        if (isHttpMode == null) {
          buffer.add(chunk);
          final preview = utf8.decode(buffer.toBytes(), allowMalformed: true);
          final trimmedStart = preview.trimLeft();
          if (trimmedStart.isEmpty) return;

          if (_looksLikeHttpRequest(trimmedStart)) {
            isHttpMode = true;
            tryHandleHttp();
          } else {
            isHttpMode = false;
            final initialBytes = buffer.takeBytes();
            processRawLines(utf8.decode(initialBytes, allowMalformed: true));
          }
          return;
        }

        if (isHttpMode!) {
          buffer.add(chunk);
          tryHandleHttp();
        } else {
          processRawLines(utf8.decode(chunk, allowMalformed: true));
        }
      },
      onError: (Object err) {
        debugPrint('InterAppIpcService client error: $err');
        client.destroy();
      },
      onDone: () {
        if (isHttpMode == true) {
          tryHandleHttp(eof: true);
        } else if (isHttpMode == false) {
          processRawLines('', flushRemainder: true);
          client.destroy();
        } else if (buffer.isNotEmpty) {
          final remaining = utf8.decode(buffer.takeBytes(), allowMalformed: true);
          processRawLines(remaining, flushRemainder: true);
          client.destroy();
        } else {
          client.destroy();
        }
      },
      cancelOnError: false,
    );
  }

  static bool _looksLikeHttpRequest(String text) {
    return text.startsWith('POST ') ||
        text.startsWith('GET ') ||
        text.startsWith('PUT ') ||
        text.startsWith('DELETE ') ||
        text.startsWith('HEAD ') ||
        text.startsWith('OPTIONS ');
  }

  static int _indexOfHeaderEnd(Uint8List bytes) {
    for (var i = 0; i <= bytes.length - 4; i++) {
      if (bytes[i] == 13 &&
          bytes[i + 1] == 10 &&
          bytes[i + 2] == 13 &&
          bytes[i + 3] == 10) {
        return i;
      }
    }
    return -1;
  }
}
