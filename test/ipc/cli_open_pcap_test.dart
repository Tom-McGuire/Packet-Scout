import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:packet_scout/core/theme/app_theme.dart';
import 'package:packet_scout/data/repositories/packet_repository.dart';
import 'package:packet_scout/data/services/ipc/app_launch_arguments.dart';
import 'package:packet_scout/data/services/ipc/inter_app_ipc_service.dart';
import 'package:packet_scout/data/services/parser/demo_pcap_generator.dart';
import 'package:packet_scout/ui/features/compare/view_models/capture_compare_view_model.dart';
import 'package:packet_scout/ui/features/inspector/view_models/inspector_view_model.dart';
import 'package:packet_scout/ui/features/inspector/views/inspector_screen.dart';
import 'package:provider/provider.dart';

Widget _wrapInspectorScreen(Widget child) {
  return MultiProvider(
    providers: [
      ChangeNotifierProvider(
        create: (_) => InspectorViewModel(repository: PacketRepository()),
      ),
      ChangeNotifierProvider(
        create: (_) => CaptureCompareViewModel(),
      ),
    ],
    child: MaterialApp(
      theme: AppTheme.darkTheme(),
      home: child,
    ),
  );
}

void main() {
  group('AppLaunchArguments.parse', () {
    test('parses --open-pcap followed by filepath', () {
      final parsed = AppLaunchArguments.parse([
        '--open-pcap',
        '/path/file.pcapng',
      ]);
      expect(parsed.openPcapPath, '/path/file.pcapng');
      expect(parsed.hasOpenPcap, isTrue);
    });

    test('parses --open-pcap=<filepath>', () {
      final parsed = AppLaunchArguments.parse([
        '--open-pcap=/path/file.pcap',
      ]);
      expect(parsed.openPcapPath, '/path/file.pcap');
      expect(parsed.hasOpenPcap, isTrue);
    });

    test('parses bare positional .pcap, .pcapng, and .cap paths', () {
      expect(
        AppLaunchArguments.parse(['/tmp/capture.pcap']).openPcapPath,
        '/tmp/capture.pcap',
      );
      expect(
        AppLaunchArguments.parse(['/tmp/capture.PCAPNG']).openPcapPath,
        '/tmp/capture.PCAPNG',
      );
      expect(
        AppLaunchArguments.parse(['/tmp/capture.cap']).openPcapPath,
        '/tmp/capture.cap',
      );
    });

    test('returns null when --open-pcap value is missing or empty', () {
      expect(AppLaunchArguments.parse(['--open-pcap']).openPcapPath, isNull);
      expect(AppLaunchArguments.parse(['--open-pcap=']).openPcapPath, isNull);
      expect(
        AppLaunchArguments.parse(['--open-pcap', '--other-flag']).openPcapPath,
        isNull,
      );
    });

    test('returns null for empty args or non-capture positional args', () {
      expect(AppLaunchArguments.parse([]).openPcapPath, isNull);
      expect(AppLaunchArguments.parse([]).hasOpenPcap, isFalse);
      expect(AppLaunchArguments.parse(['/tmp/readme.txt']).openPcapPath, isNull);
    });

    test('prefers explicit --open-pcap over bare positional path', () {
      final parsed = AppLaunchArguments.parse([
        '/tmp/first.pcap',
        '--open-pcap=/tmp/explicit.pcapng',
      ]);
      expect(parsed.openPcapPath, '/tmp/explicit.pcapng');
    });
  });

  group('InterAppIpcService', () {
    tearDown(() async {
      await InterAppIpcService.stopListener();
    });

    test('sends and receives open_pcap over raw loopback JSON line on ephemeral port', () async {
      final received = Completer<Map<String, dynamic>>();
      final server = await InterAppIpcService.startListener(
        port: 0,
        onCommand: (payload) {
          if (!received.isCompleted) {
            received.complete(payload);
          }
        },
      );

      expect(server, isNotNull);
      final port = server!.port;
      expect(port, greaterThan(0));

      final sent = await InterAppIpcService.sendOpenPcap(
        '/tmp/tshark_capture.pcapng',
        port: port,
      );
      expect(sent, isTrue);

      final payload = await received.future.timeout(const Duration(seconds: 3));
      expect(payload['command'], InterAppIpcService.openPcapCommand);
      expect(
        InterAppIpcService.parseOpenPcapFilePath(payload),
        '/tmp/tshark_capture.pcapng',
      );
    });

    test('receives open_pcap over HTTP POST /command on ephemeral port', () async {
      final received = Completer<Map<String, dynamic>>();
      final server = await InterAppIpcService.startListener(
        port: 0,
        onCommand: (payload) {
          if (!received.isCompleted) {
            received.complete(payload);
          }
        },
      );

      expect(server, isNotNull);
      final port = server!.port;

      final body = jsonEncode(<String, dynamic>{
        'command': InterAppIpcService.openPcapCommand,
        'filePath': '/tmp/http_capture.pcap',
      });
      final bodyBytes = utf8.encode(body);

      final socket = await Socket.connect(InternetAddress.loopbackIPv4, port);
      try {
        socket.write(
          'POST /command HTTP/1.1\r\n'
          'Host: 127.0.0.1:$port\r\n'
          'Content-Type: application/json\r\n'
          'Content-Length: ${bodyBytes.length}\r\n'
          'Connection: close\r\n'
          '\r\n',
        );
        socket.add(bodyBytes);
        await socket.flush();

        final responseText = await utf8.decoder.bind(socket).join();
        expect(responseText, startsWith('HTTP/1.1 200 OK'));
        expect(responseText, contains('"status":"ok"'));
      } finally {
        socket.destroy();
      }

      final payload = await received.future.timeout(const Duration(seconds: 3));
      expect(
        InterAppIpcService.parseOpenPcapFilePath(payload),
        '/tmp/http_capture.pcap',
      );
    });

    test('handles port-already-in-use gracefully without throwing', () async {
      final blocker = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => blocker.close());

      final server = await InterAppIpcService.startListener(
        port: blocker.port,
        onCommand: (_) {},
      );
      expect(server, isNull);
    });
  });

  group('InspectorScreen CLI & IPC file open', () {
    testWidgets('loads valid initialPcapPath directly into capture view', (tester) async {
      tester.view.physicalSize = const Size(1400, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);

      final tempDir = Directory.systemTemp.createTempSync('packet_scout_cli_test_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final tempPcap = File('${tempDir.path}/cli_sample.pcap');
      tempPcap.writeAsBytesSync(DemoPcapGenerator.generateClassicPcap());

      await tester.pumpWidget(
        _wrapInspectorScreen(
          InspectorScreen(initialPcapPath: tempPcap.path),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('cli_open_error_banner')), findsNothing);
      expect(find.text('No Capture File Loaded'), findsNothing);
      expect(find.textContaining('cli_sample.pcap'), findsOneWidget);
      expect(find.textContaining('DNS Standard query'), findsWidgets);
    });

    testWidgets('shows dismissible error banner for missing initialPcapPath', (tester) async {
      tester.view.physicalSize = const Size(1400, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);

      const missingPath = '/non/existent/missing.pcapng';

      await tester.pumpWidget(
        _wrapInspectorScreen(
          const InspectorScreen(initialPcapPath: missingPath),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('cli_open_error_banner')), findsOneWidget);
      expect(find.byIcon(Icons.error_outline), findsOneWidget);
      expect(find.textContaining(missingPath), findsOneWidget);
      expect(find.text('No Capture File Loaded'), findsOneWidget);

      await tester.tap(find.byKey(const Key('cli_open_error_dismiss')));
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('cli_open_error_banner')), findsNothing);
    });

    testWidgets('opens capture and clears error banner when incomingPcapStream emits valid path', (tester) async {
      tester.view.physicalSize = const Size(1400, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);

      final tempDir = Directory.systemTemp.createTempSync('packet_scout_ipc_test_');
      addTearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      final tempPcap = File('${tempDir.path}/ipc_loaded.pcap');
      tempPcap.writeAsBytesSync(DemoPcapGenerator.generateClassicPcap());

      final controller = StreamController<String>.broadcast();
      addTearDown(controller.close);

      await tester.pumpWidget(
        _wrapInspectorScreen(
          InspectorScreen(
            initialPcapPath: '/non/existent/initial.pcap',
            incomingPcapStream: controller.stream,
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('cli_open_error_banner')), findsOneWidget);

      controller.add(tempPcap.path);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('cli_open_error_banner')), findsNothing);
      expect(find.textContaining('ipc_loaded.pcap'), findsOneWidget);
      expect(find.textContaining('DNS Standard query'), findsWidgets);
    });
  });
}
