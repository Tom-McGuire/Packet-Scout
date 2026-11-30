import 'dart:async';
import 'dart:io';
import 'dart:convert';
import 'dart:typed_data';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';
import 'package:file_picker/file_picker.dart';
import '../../compare/view_models/capture_compare_view_model.dart';
import '../../compare/views/compare_summary_bar.dart';
import '../../compare/views/diff_packet_table.dart';
import '../../compare/views/diff_timeline_scrubber.dart';
import '../../compare/views/hex_diff_inspector.dart';
import '../view_models/inspector_view_model.dart';
import 'dual_mode_filter_bar.dart';
import 'timeline_spike_scrubber.dart';
import 'packet_table_view.dart';
import 'hex_byte_inspector.dart';
import 'flagged_packets_panel.dart';
import 'inspector_top_control_bar.dart';
import '../../../../core/config/feature_flags.dart';
import '../../../../core/theme/app_theme.dart';
import '../../../widgets/guided_tour_overlay.dart';

class InspectorScreen extends StatefulWidget {
  const InspectorScreen({
    super.key,
    this.aiPanelSlot,
    bool? showAiAssistant,
    this.initialPcapPath,
    this.incomingPcapStream,
  }) : showAiAssistant = showAiAssistant ?? (aiPanelSlot != null && FeatureFlags.enableAiAssistant);

  final Widget? aiPanelSlot;
  final bool showAiAssistant;
  final String? initialPcapPath;
  final Stream<String>? incomingPcapStream;

  @override
  State<InspectorScreen> createState() => _InspectorScreenState();
}

class _InspectorScreenState extends State<InspectorScreen> {
  double _bottomPanelHeight = 280.0;
  StreamSubscription<String>? _incomingPcapSub;
  String? _cliOpenError;

  final GlobalKey _zone2And3Key = GlobalKey();
  final GlobalKey _timelineKey = GlobalKey();
  final GlobalKey _filterBarKey = GlobalKey();
  final GlobalKey _packetTableKey = GlobalKey();
  final GlobalKey _hexInspectorKey = GlobalKey();

  @override
  void initState() {
    super.initState();
    _incomingPcapSub = widget.incomingPcapStream?.listen(_openPcapFromPath);
    final initialPath = widget.initialPcapPath;
    if (initialPath != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        _openPcapFromPath(initialPath);
      });
    }
  }

  @override
  void didUpdateWidget(covariant InspectorScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.incomingPcapStream != oldWidget.incomingPcapStream) {
      _incomingPcapSub?.cancel();
      _incomingPcapSub = widget.incomingPcapStream?.listen(_openPcapFromPath);
    }
  }

  @override
  void dispose() {
    _incomingPcapSub?.cancel();
    super.dispose();
  }

  void _openPcapFromPath(String rawPath) {
    if (!mounted) return;

    final trimmed = rawPath.trim();
    if (trimmed.isEmpty) {
      setState(() {
        _cliOpenError = 'Cannot open capture: file path is empty.';
      });
      return;
    }

    final file = File(trimmed);
    if (!file.existsSync()) {
      setState(() {
        _cliOpenError = 'Cannot open "$trimmed": file does not exist.';
      });
      return;
    }

    final vm = context.read<InspectorViewModel>();
    final compareVm = Provider.of<CaptureCompareViewModel?>(context, listen: false);

    try {
      if (compareVm != null && compareVm.isCompareMode) {
        compareVm.exitCompareMode();
      }
      vm.loadFile(file);
      if (mounted && _cliOpenError != null) {
        setState(() {
          _cliOpenError = null;
        });
      }
    } catch (e) {
      final reason = switch (e) {
        FormatException fe => fe.message,
        FileSystemException fse => fse.osError?.message ?? fse.message,
        _ => e.toString(),
      };
      if (mounted) {
        setState(() {
          _cliOpenError = 'Failed to open "$trimmed": $reason';
        });
      }
    }
  }

  void _ensureFirstPacketSelected(InspectorViewModel vm) {
    if (vm.selectedPacket == null && vm.packets.isNotEmpty) {
      vm.selectPacket(vm.packets.first);
    }
  }

  List<GuidedTourStep> _buildTourSteps(InspectorViewModel vm) {
    return [
      GuidedTourStep(
        targetKey: _zone2And3Key,
        title: '1. Open PCAP & Protocol Library',
        description:
            'Open .pcap or .pcapng files, launch Multi-Capture Diff comparison, or define custom UDP/TCP protocol dissectors in the Custom Library.',
      ),
      GuidedTourStep(
        targetKey: _timelineKey,
        title: '2. Timeline Spike Scrubber',
        description:
            'Spot traffic bursts, latency stalls, and bandwidth spikes over time. Click any bar to zoom into that time window.',
      ),
      GuidedTourStep(
        targetKey: _filterBarKey,
        title: '3. Dual-Mode Filter Bar',
        description:
            'Filter packets dynamically by Source/Destination IP, triage status, protocol pills, or AND/NOT logic.',
      ),
      GuidedTourStep(
        targetKey: _packetTableKey,
        title: '4. High-Density Packet Table',
        description:
            'Navigate packets with Up/Down arrow keys, inspect timestamp deltas and decoded summaries, or flag packets of interest.',
        onStepEnter: () => _ensureFirstPacketSelected(vm),
      ),
      GuidedTourStep(
        targetKey: _hexInspectorKey,
        title: '5. Protocol Tree & Hex Byte Inspector',
        description:
            'Drill into frame headers, decoded custom fields, and synchronized hexadecimal/ASCII payload bytes alongside flagged packets.',
        onStepEnter: () => _ensureFirstPacketSelected(vm),
      ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final vm = context.watch<InspectorViewModel>();
    final compareVm = Provider.of<CaptureCompareViewModel?>(context);
    final isCompareMode = compareVm?.isCompareMode ?? false;

    return GuidedTourOverlay(
      isActive: vm.isDemoMode && !isCompareMode,
      steps: _buildTourSteps(vm),
      onFinish: vm.endDemoWalkthrough,
      child: Scaffold(
        appBar: InspectorTopControlBar(
          showAiAssistant: widget.showAiAssistant && widget.aiPanelSlot != null,
          zone2And3TourKey: _zone2And3Key,
          onOpenFile: () => _handleOpenFile(context, vm),
          onExportSelected: (val) {
            if (val == 'packets') {
              final csv = vm.exportFilteredPacketsCsv();
              _showCsvPreviewDialog(context, 'Filtered Packets CSV', csv);
            } else if (val == 'flows') {
              final csv = vm.exportFlowsCsv();
              _showCsvPreviewDialog(context, '5-Tuple Conversation Flows CSV', csv);
            }
          },
        ),
        body: Column(
          children: [
            if (_cliOpenError != null)
              _buildCliErrorBanner(context, _cliOpenError!),
            Expanded(
              child: Row(
                children: [
                  // Main Workspace
                  Expanded(
                    flex: 3,
                    child: isCompareMode
                        ? Column(
                            children: [
                              const CompareSummaryBar(),
                              const DiffTimelineScrubber(),
                              Expanded(
                                child: Column(
                                  children: [
                                    const Expanded(child: DiffPacketTable()),
                                    _buildResizeDivider(context),
                                    SizedBox(
                                      height: _bottomPanelHeight,
                                      child: const HexDiffInspector(),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          )
                        : Column(
                            children: [
                              // Top Dual-Mode Filter Bar
                              KeyedSubtree(
                                key: _filterBarKey,
                                child: const DualModeFilterBar(),
                              ),

                              // Synchronized Delta-Time Spike Scrubber
                              KeyedSubtree(
                                key: _timelineKey,
                                child: const TimelineSpikeScrubber(),
                              ),

                              // When capture loaded: Split between Packet Table & Resizable Bottom Panel.
                              // When empty: Full workspace for Packet Table empty state.
                              Expanded(
                                child: vm.loadedFileName != null
                                    ? Column(
                                        children: [
                                          Expanded(
                                            child: KeyedSubtree(
                                              key: _packetTableKey,
                                              child: const PacketTableView(),
                                            ),
                                          ),
                                          _buildResizeDivider(context),
                                          // Adjustable bottom section: Left half Hex Inspector, Right half Flagged Packets
                                          SizedBox(
                                            height: _bottomPanelHeight,
                                            child: Row(
                                              crossAxisAlignment: CrossAxisAlignment.stretch,
                                              children: [
                                                Expanded(
                                                  child: KeyedSubtree(
                                                    key: _hexInspectorKey,
                                                    child: const HexByteInspector(),
                                                  ),
                                                ),
                                                const VerticalDivider(width: 1),
                                                const Expanded(
                                                  child: FlaggedPacketsPanel(),
                                                ),
                                              ],
                                            ),
                                          ),
                                        ],
                                      )
                                    : KeyedSubtree(
                                        key: _packetTableKey,
                                        child: const PacketTableView(),
                                      ),
                              ),
                            ],
                          ),
                  ),

                  // AI Assistant Panel
                  if (widget.showAiAssistant && vm.isAiPanelOpen && widget.aiPanelSlot != null) ...[
                    const VerticalDivider(width: 1),
                    SizedBox(
                      width: 380,
                      child: widget.aiPanelSlot!,
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildCliErrorBanner(BuildContext context, String message) {
    return Container(
      key: const Key('cli_open_error_banner'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
      decoration: BoxDecoration(
        color: AppTheme.error.withValues(alpha: 0.14),
        border: Border(
          bottom: BorderSide(color: AppTheme.error.withValues(alpha: 0.45)),
        ),
      ),
      child: Row(
        children: [
          Icon(Icons.error_outline, size: 18, color: AppTheme.error),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              message,
              style: TextStyle(
                fontSize: 12,
                color: AppTheme.textPrimary,
                fontWeight: FontWeight.w500,
              ),
            ),
          ),
          IconButton(
            key: const Key('cli_open_error_dismiss'),
            icon: const Icon(Icons.close, size: 16),
            color: AppTheme.textSecondary,
            tooltip: 'Dismiss',
            visualDensity: VisualDensity.compact,
            padding: EdgeInsets.zero,
            constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
            onPressed: () {
              setState(() {
                _cliOpenError = null;
              });
            },
          ),
        ],
      ),
    );
  }

  Widget _buildResizeDivider(BuildContext context) {
    return MouseRegion(
      cursor: SystemMouseCursors.resizeRow,
      child: GestureDetector(
        behavior: HitTestBehavior.translucent,
        onVerticalDragUpdate: (details) {
          setState(() {
            _bottomPanelHeight =
                (_bottomPanelHeight - details.delta.dy).clamp(120.0, 600.0);
          });
        },
        child: Container(
          height: 8,
          color: Theme.of(context).dividerColor.withValues(alpha: 0.15),
          child: Center(
            child: Container(
              width: 48,
              height: 3,
              decoration: BoxDecoration(
                color: Theme.of(context).dividerColor,
                borderRadius: BorderRadius.circular(2),
              ),
            ),
          ),
        ),
      ),
    );
  }

  void _handleOpenFile(BuildContext context, InspectorViewModel vm) async {
    try {
      final files = await FilePicker.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['pcap', 'pcapng', 'cap'],
      );

      if (files.isNotEmpty) {
        final path = files.first.path;
        final name = files.first.name;

        if (path != null) {
          vm.loadFile(File(path));
        } else {
          final bytes = await files.first.readAsBytes();
          vm.loadBytes(bytes, name);
        }
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to open file: $e'), backgroundColor: Colors.red),
        );
      }
    }
  }

  void _showCsvPreviewDialog(BuildContext context, String title, String csvContent) {
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: 600,
          height: 350,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                'Generated ${csvContent.split('\n').length} rows (${csvContent.length} bytes)',
                style: const TextStyle(fontSize: 12, color: Colors.grey),
              ),
              const SizedBox(height: 8),
              Expanded(
                child: Container(
                  padding: const EdgeInsets.all(8),
                  decoration: BoxDecoration(
                    color: AppTheme.surfaceHigh,
                    borderRadius: BorderRadius.circular(4),
                    border: Border.all(color: AppTheme.border),
                  ),
                  child: SingleChildScrollView(
                    child: Text(
                      csvContent,
                      style: TextStyle(
                        fontFamily: 'monospace',
                        color: AppTheme.isDark
                            ? Colors.lightGreenAccent
                            : const Color(0xFF047857),
                        fontSize: 11,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Close'),
          ),
          FilledButton.icon(
            icon: const Icon(Icons.save_alt, size: 16),
            label: const Text('Save CSV to File'),
            onPressed: () async {
              try {
                final defaultFileName = '${title.toLowerCase().replaceAll(' ', '_')}.csv';
                final uri = await FilePicker.saveFile(
                  dialogTitle: 'Save CSV File',
                  fileName: defaultFileName,
                  bytes: Uint8List.fromList(utf8.encode(csvContent)),
                );

                if (uri != null && context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    const SnackBar(content: Text('Saved CSV successfully!')),
                  );
                  Navigator.of(ctx).pop();
                }
              } catch (e) {
                if (context.mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text('Failed to save file: $e'), backgroundColor: Colors.red),
                  );
                }
              }
            },
          ),
        ],
      ),
    );
  }
}
