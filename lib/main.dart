import 'dart:async';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:material_ui/material_ui.dart';
import 'package:network_suite_shared/network_suite_shared_core.dart'
    hide SharedDeviceDatabase;
import 'package:provider/provider.dart';

import 'cli/packet_scout_cli_runner.dart';
import 'core/config/feature_flags.dart';
import 'core/theme/app_theme.dart';
import 'data/repositories/packet_repository.dart';
import 'data/services/ipc/app_launch_arguments.dart';
import 'data/services/ipc/inter_app_ipc_service.dart';
import 'data/services/storage/shared_device_database.dart';
import 'ui/features/ai_assistant/views/ai_assistant_panel.dart';
import 'ui/features/compare/view_models/capture_compare_view_model.dart';
import 'ui/features/inspector/view_models/inspector_view_model.dart';
import 'ui/features/inspector/views/inspector_screen.dart';

String? _readArgValue(List<String> args, String flag) {
  for (var i = 0; i < args.length; i++) {
    final arg = args[i];
    if (arg == flag && i + 1 < args.length) {
      return args[i + 1].trim();
    }
    if (arg.startsWith('$flag=')) {
      return arg.substring(flag.length + 1).trim();
    }
  }
  return null;
}

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();

  final dataDir = _readArgValue(args, '--data-dir');
  if (dataDir != null && dataDir.isNotEmpty) {
    SuitePaths.setDataDirOverride(dataDir);
  }

  final launchArgs = AppLaunchArguments.parse(args);
  final controlPortStr = _readArgValue(args, '--control-port');
  final controlPort =
      controlPortStr != null ? int.tryParse(controlPortStr) : null;
  final controlHost = _readArgValue(args, '--control-host') ?? '127.0.0.1';
  final controlToken =
      _readArgValue(args, '--control-token') ??
      Platform.environment['SCOUT_CONTROL_TOKEN'];
  final disableControlServer = args.contains('--no-control-server');

  final initialMode = await SharedDeviceDatabase.instance.getThemeMode();
  AppTheme.isDark = (initialMode == 'dark');

  runApp(
    PacketScoutApp(
      initialPcapPath: launchArgs.openPcapPath,
      controlPort: controlPort,
      controlHost: controlHost,
      controlToken: controlToken,
      enableControlServer: !disableControlServer,
    ),
  );
}

class PacketScoutApp extends StatefulWidget {
  const PacketScoutApp({
    super.key,
    this.database,
    this.initialPcapPath,
    this.incomingPcapStream,
    this.controlPort,
    this.controlHost = '127.0.0.1',
    this.controlToken,
    this.enableControlServer = true,
  });

  final SharedDeviceDatabase? database;
  final String? initialPcapPath;
  final Stream<String>? incomingPcapStream;
  final int? controlPort;
  final String controlHost;
  final String? controlToken;
  final bool enableControlServer;

  @override
  State<PacketScoutApp> createState() => _PacketScoutAppState();
}

class _PacketScoutAppState extends State<PacketScoutApp>
    with WidgetsBindingObserver {
  StreamSubscription<void>? _dbSub;
  String _themeMode = AppTheme.isDark ? 'dark' : 'light';
  late final InspectorViewModel _inspectorViewModel;
  late final CaptureCompareViewModel _compareViewModel;
  StreamController<String>? _ipcController;
  SuiteControlServer? _controlServer;

  SharedDeviceDatabase get _db =>
      widget.database ?? SharedDeviceDatabase.instance;

  Stream<String>? get _effectiveIncomingStream =>
      widget.incomingPcapStream ?? _ipcController?.stream;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _inspectorViewModel = InspectorViewModel(repository: PacketRepository());
    _compareViewModel = CaptureCompareViewModel();
    _syncTheme();
    _dbSub = _db.onDatabaseChanged.listen((_) {
      _syncTheme();
    });

    if (widget.incomingPcapStream == null) {
      _ipcController = StreamController<String>.broadcast();
    }

    if (widget.enableControlServer &&
        !Platform.environment.containsKey('FLUTTER_TEST')) {
      unawaited(_startControlServer());
    }
  }

  Future<void> _startControlServer() async {
    final server = SuiteControlServer(
      appId: 'packet-scout',
      version: packetScoutVersion,
      port: widget.controlPort ?? SuiteControlPorts.packetScout,
      host: widget.controlHost,
      mode: 'gui',
      authToken: widget.controlToken,
      runtimeRegistry: SuiteRuntimeRegistry(),
      onLegacyTcpJson: (payload) {
        final filePath = InterAppIpcService.parseOpenPcapFilePath(payload);
        final ctrl = _ipcController;
        if (filePath != null && ctrl != null && !ctrl.isClosed) {
          ctrl.add(filePath);
        }
      },
      onStatus: () => {
        'loadedFile': _inspectorViewModel.loadedFileName,
        'totalPacketCount': _inspectorViewModel.totalPacketCount,
        'visiblePacketCount': _inspectorViewModel.packets.length,
        'customRuleCount': _inspectorViewModel.customRules.length,
      },
      onCapabilities: () => {
        'appId': 'packet-scout',
        'appName': 'Packet Scout',
        'version': packetScoutVersion,
        'mode': 'gui',
        'defaultControlPort': SuiteControlPorts.packetScout,
        'actions': const ['open-pcap', 'clear'],
      },
      onResults: () => {
        'loadedFile': _inspectorViewModel.loadedFileName,
        'totalPacketCount': _inspectorViewModel.totalPacketCount,
        'packets': _inspectorViewModel.packets
            .take(200)
            .map(packetRecordToCliJson)
            .toList(growable: false),
      },
      onAction: (actionName, params) async {
        switch (actionName) {
          case 'open-pcap':
            final filePath = (params['filePath'] ?? params['path'])?.toString().trim();
            if (filePath == null || filePath.isEmpty) {
              throw ArgumentError('open-pcap requires a non-empty filePath');
            }
            final ctrl = _ipcController;
            if (ctrl != null && !ctrl.isClosed) {
              ctrl.add(filePath);
            }
            return {'status': 'queued', 'filePath': filePath};
          case 'clear':
            final prev = _inspectorViewModel.totalPacketCount;
            _inspectorViewModel.clearCapture();
            return {'clearedPackets': prev};
          default:
            throw ArgumentError('Unknown action: $actionName');
        }
      },
      onShutdown: () async {
        await _teardownRuntime();
        exit(0);
      },
    );

    try {
      await server.start();
      _controlServer = server;
    } catch (e) {
      debugPrint('SuiteControlServer startup warning: $e');
    }
  }

  Future<void> _teardownRuntime() async {
    try {
      await _controlServer?.stop();
      _controlServer = null;
    } catch (_) {}
    final ctrl = _ipcController;
    _ipcController = null;
    if (ctrl != null && !ctrl.isClosed) {
      await ctrl.close();
    }
  }

  @override
  Future<AppExitResponse> didRequestAppExit() async {
    await _teardownRuntime();
    return AppExitResponse.exit;
  }

  Future<void> _syncTheme() async {
    final mode = await _db.getThemeMode();
    if (!mounted) return;
    if (mode != _themeMode || (mode == 'dark') != AppTheme.isDark) {
      setState(() {
        _themeMode = mode;
        AppTheme.isDark = (mode == 'dark');
      });
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _dbSub?.cancel();
    unawaited(_teardownRuntime());
    _inspectorViewModel.dispose();
    _compareViewModel.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MultiProvider(
      providers: [
        ChangeNotifierProvider.value(value: _inspectorViewModel),
        ChangeNotifierProvider.value(value: _compareViewModel),
      ],
      child: MaterialApp(
        title: 'Packet Scout',
        debugShowCheckedModeBanner: false,
        themeMode: AppTheme.isDark ? ThemeMode.dark : ThemeMode.light,
        theme: AppTheme.lightTheme(),
        darkTheme: AppTheme.darkTheme(),
        home: KeyedSubtree(
          key: ValueKey(_themeMode),
          child: InspectorScreen(
            aiPanelSlot:
                FeatureFlags.enableAiAssistant ? const AiAssistantPanel() : null,
            initialPcapPath: widget.initialPcapPath,
            incomingPcapStream: _effectiveIncomingStream,
          ),
        ),
      ),
    );
  }
}
