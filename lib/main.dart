import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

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

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  final launchArgs = AppLaunchArguments.parse(args);
  final initialMode = await SharedDeviceDatabase.instance.getThemeMode();
  AppTheme.isDark = (initialMode == 'dark');

  final incomingPcapController = StreamController<String>.broadcast();
  await InterAppIpcService.startListener(
    onCommand: (payload) {
      final filePath = InterAppIpcService.parseOpenPcapFilePath(payload);
      if (filePath != null && !incomingPcapController.isClosed) {
        incomingPcapController.add(filePath);
      }
    },
  );

  runApp(
    PacketScoutApp(
      initialPcapPath: launchArgs.openPcapPath,
      incomingPcapStream: incomingPcapController.stream,
    ),
  );
}

class PacketScoutApp extends StatefulWidget {
  const PacketScoutApp({
    super.key,
    this.database,
    this.initialPcapPath,
    this.incomingPcapStream,
  });

  final SharedDeviceDatabase? database;
  final String? initialPcapPath;
  final Stream<String>? incomingPcapStream;

  @override
  State<PacketScoutApp> createState() => _PacketScoutAppState();
}

class _PacketScoutAppState extends State<PacketScoutApp> {
  StreamSubscription<void>? _dbSub;
  String _themeMode = AppTheme.isDark ? 'dark' : 'light';

  SharedDeviceDatabase get _db =>
      widget.database ?? SharedDeviceDatabase.instance;

  @override
  void initState() {
    super.initState();
    _syncTheme();
    _dbSub = _db.onDatabaseChanged.listen((_) {
      _syncTheme();
    });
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
    _dbSub?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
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
            incomingPcapStream: widget.incomingPcapStream,
          ),
        ),
      ),
    );
  }
}
