import 'dart:io';
import 'dart:math';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:provider/provider.dart';
import 'package:file_picker/file_picker.dart';
import '../../../../domain/models/packet_record.dart';
import '../../../../domain/models/custom_protocol_rule.dart';
import '../../../../domain/models/endpoint_rule.dart';
import '../../../../domain/models/syslog_overlay_entry.dart';
import '../view_models/inspector_view_model.dart';
import '../../protocol_library/views/add_protocol_dialog.dart';
import '../../protocol_library/views/add_endpoint_dialog.dart';

enum PacketTableColumn {
  no('No.', 'packet_no', 65.0, 45.0),
  time('Date & Time', 'timestamp_us', 180.0, 110.0),
  globalDelta('Global Δt', 'global_delta_us', 105.0, 65.0),
  streamDelta('Stream Δt', 'stream_delta_us', 105.0, 65.0),
  source('Source', 'src_ip', 150.0, 80.0),
  destination('Destination', 'dst_ip', 150.0, 80.0),
  protocol('Protocol', 'detected_protocol', 100.0, 60.0),
  length('Len', 'captured_length', 65.0, 45.0),
  triage('Triage', 'triage_status', 130.0, 90.0),
  summary('Summary', 'summary', 300.0, 100.0);

  const PacketTableColumn(this.label, this.sortKey, this.defaultWidth, this.minWidth);
  final String label;
  final String sortKey;
  final double defaultWidth;
  final double minWidth;
}

sealed class _TableRowItem {
  const _TableRowItem();
  int get sortTimestampUs;
}

class _PacketRowItem extends _TableRowItem {
  const _PacketRowItem(this.packet);
  final PacketRecord packet;

  @override
  int get sortTimestampUs => packet.timestampUs;
}

class _SyslogRowItem extends _TableRowItem {
  const _SyslogRowItem(this.entry, this.adjustedTimestampUs);
  final SyslogOverlayEntry entry;
  final int adjustedTimestampUs;

  @override
  int get sortTimestampUs => adjustedTimestampUs;
}

class PacketTableView extends StatefulWidget {
  const PacketTableView({super.key});

  @override
  State<PacketTableView> createState() => _PacketTableViewState();
}

class _PacketTableViewState extends State<PacketTableView> {
  final ScrollController _horizontalScrollController = ScrollController();
  final ScrollController _verticalScrollController = ScrollController();
  final FocusNode _focusNode = FocusNode();
  late Map<PacketTableColumn, double> _columnWidths;

  @override
  void initState() {
    super.initState();
    _columnWidths = {
      for (final col in PacketTableColumn.values) col: col.defaultWidth,
    };
    _verticalScrollController.addListener(_onVerticalScroll);
  }

  void _onVerticalScroll() {
    if (!_verticalScrollController.hasClients) return;
    final maxScroll = _verticalScrollController.position.maxScrollExtent;
    final currentScroll = _verticalScrollController.position.pixels;
    if (maxScroll - currentScroll <= 400) {
      final vm = context.read<InspectorViewModel>();
      if (vm.hasMorePackets && !vm.isLoadingMore) {
        vm.loadMorePackets();
      }
    }
  }

  List<_TableRowItem> _buildTableRows(InspectorViewModel vm) {
    final packets = vm.packets;
    if (!vm.hasSyslogOverlay || !vm.showSyslogOverlay) {
      return [for (final p in packets) _PacketRowItem(p)];
    }

    final offsetUs = vm.syslogOffsetUs;
    final startUs = vm.timeWindowStartUs;
    final endUs = vm.timeWindowEndUs;

    final filteredSyslogs = <_SyslogRowItem>[];
    for (final entry in vm.syslogEntries) {
      final adjusted = entry.adjustedTimestampUs(offsetUs);
      if (startUs != null && adjusted < startUs) continue;
      if (endUs != null && adjusted > endUs) continue;
      filteredSyslogs.add(_SyslogRowItem(entry, adjusted));
    }

    if (filteredSyslogs.isEmpty) {
      return [for (final p in packets) _PacketRowItem(p)];
    }

    final isTimeOrdered =
        vm.sortColumn == 'packet_no' || vm.sortColumn == 'timestamp_us';
    if (!isTimeOrdered) {
      return [
        for (final p in packets) _PacketRowItem(p),
        ...filteredSyslogs,
      ];
    }

    final ascending = vm.sortAscending;
    if (!ascending) {
      filteredSyslogs.sort(
        (a, b) => b.adjustedTimestampUs.compareTo(a.adjustedTimestampUs),
      );
    }

    final merged = <_TableRowItem>[];
    var pIdx = 0;
    var sIdx = 0;
    while (pIdx < packets.length && sIdx < filteredSyslogs.length) {
      final pTs = packets[pIdx].timestampUs;
      final sTs = filteredSyslogs[sIdx].adjustedTimestampUs;
      final takePacket = ascending ? (pTs <= sTs) : (pTs >= sTs);
      if (takePacket) {
        merged.add(_PacketRowItem(packets[pIdx++]));
      } else {
        merged.add(filteredSyslogs[sIdx++]);
      }
    }
    while (pIdx < packets.length) {
      merged.add(_PacketRowItem(packets[pIdx++]));
    }
    while (sIdx < filteredSyslogs.length) {
      merged.add(filteredSyslogs[sIdx++]);
    }
    return merged;
  }

  void _ensureSelectedPacketVisible(
    InspectorViewModel vm,
    List<_TableRowItem> rows,
  ) {
    final selected = vm.selectedPacket;
    if (selected == null || !_verticalScrollController.hasClients) return;
    final index = rows.indexWhere(
      (r) => r is _PacketRowItem && r.packet.packetNo == selected.packetNo,
    );
    if (index == -1) return;

    const double rowHeight = 35.0;
    final rowTop = index * rowHeight;
    final rowBottom = rowTop + rowHeight;
    final currentScroll = _verticalScrollController.position.pixels;
    final viewportHeight = _verticalScrollController.position.viewportDimension;

    if (rowTop < currentScroll) {
      _verticalScrollController.jumpTo(max(0.0, rowTop));
    } else if (rowBottom > currentScroll + viewportHeight) {
      _verticalScrollController.jumpTo(min(
        _verticalScrollController.position.maxScrollExtent,
        rowBottom - viewportHeight,
      ));
    }
  }

  @override
  void dispose() {
    _verticalScrollController.removeListener(_onVerticalScroll);
    _verticalScrollController.dispose();
    _horizontalScrollController.dispose();
    _focusNode.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final vm = context.watch<InspectorViewModel>();
    final packets = vm.packets;

    if (packets.isEmpty) {
      final hasCapture = vm.loadedFileName != null;
      return Container(
        color: Theme.of(context).colorScheme.surface,
        alignment: Alignment.center,
        padding: const EdgeInsets.symmetric(horizontal: 24),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(
                hasCapture ? Icons.filter_alt_off_outlined : Icons.radar,
                size: 48,
                color: Theme.of(context).colorScheme.primary.withValues(alpha: 0.7),
              ),
              const SizedBox(height: 12),
              Text(
                hasCapture ? 'No Packets Match Filter' : 'No Capture File Loaded',
                style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
              ),
              const SizedBox(height: 6),
              Text(
                hasCapture
                    ? 'Try broadening your triage criteria or clearing protocol/IP filters.'
                    : 'Open a .pcap or .pcapng network traffic file, or load the built-in demo capture.',
                style: const TextStyle(color: Colors.grey, fontSize: 12),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 16),
              if (hasCapture)
                FilledButton.tonalIcon(
                  icon: const Icon(Icons.clear_all, size: 16),
                  label: const Text('Reset Filters'),
                  onPressed: () => vm.resetFilters(),
                )
              else
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    FilledButton.icon(
                      icon: const Icon(Icons.folder_open, size: 16),
                      label: const Text('Open PCAP File'),
                      onPressed: () async {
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
                        } catch (_) {}
                      },
                    ),
                    const SizedBox(width: 12),
                    OutlinedButton.icon(
                      icon: const Icon(Icons.play_circle_outline, size: 16),
                      label: const Text('Load Demo Capture'),
                      onPressed: () => vm.startDemoWalkthrough(),
                    ),
                  ],
                ),
            ],
          ),
        ),
      );
    }

    final rows = _buildTableRows(vm);
    final visibleSyslogCount = rows.length - packets.length;

    // Handle jump-to-packet request (e.g., from Flagged Packets panel or Syslog Overlay)
    final requestedNo = vm.requestScrollToPacketNo;
    if (requestedNo != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        final currentRows = _buildTableRows(vm);
        final index = currentRows.indexWhere(
          (r) => r is _PacketRowItem && r.packet.packetNo == requestedNo,
        );
        if (index != -1 && _verticalScrollController.hasClients) {
          const double rowHeight = 35.0;
          final target = (index * rowHeight).clamp(
            0.0,
            _verticalScrollController.position.maxScrollExtent,
          );
          _verticalScrollController.animateTo(
            target,
            duration: const Duration(milliseconds: 250),
            curve: Curves.easeOut,
          );
        }
        _focusNode.requestFocus();
        vm.consumeScrollToPacketRequest();
      });
    }

    return Focus(
      focusNode: _focusNode,
      autofocus: true,
      onKeyEvent: (node, event) {
        if (event is KeyDownEvent || event is KeyRepeatEvent) {
          if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
            vm.selectNextPacket();
            _ensureSelectedPacketVisible(vm, rows);
            return KeyEventResult.handled;
          } else if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
            vm.selectPreviousPacket();
            _ensureSelectedPacketVisible(vm, rows);
            return KeyEventResult.handled;
          }
        }
        return KeyEventResult.ignored;
      },
      child: GestureDetector(
        behavior: HitTestBehavior.translucent,
        onTapDown: (_) => _focusNode.requestFocus(),
        child: Container(
          color: Theme.of(context).colorScheme.surface,
          child: LayoutBuilder(
            builder: (context, constraints) {
              final availableWidth = constraints.maxWidth;
              final sumExceptSummary = _columnWidths.entries
                  .where((e) => e.key != PacketTableColumn.summary)
                  .fold(0.0, (acc, e) => acc + e.value);
              // 32px accounts for row padding (16 left + 16 right)
              final baseSummaryWidth = _columnWidths[PacketTableColumn.summary]!;
              final effectiveSummaryWidth = max(baseSummaryWidth, availableWidth - sumExceptSummary - 32.0);

              final effectiveWidths = Map<PacketTableColumn, double>.from(_columnWidths);
              effectiveWidths[PacketTableColumn.summary] = effectiveSummaryWidth;

              final totalContentWidth = effectiveWidths.values.fold(0.0, (acc, w) => acc + w) + 32.0;
              final totalTableWidth = max(availableWidth, totalContentWidth);

              return Scrollbar(
                controller: _horizontalScrollController,
                thumbVisibility: true,
                child: SingleChildScrollView(
                  controller: _horizontalScrollController,
                  scrollDirection: Axis.horizontal,
                  child: SizedBox(
                    width: totalTableWidth,
                    child: Column(
                      children: [
                        // Table Header
                        _buildHeaderRow(context, vm, effectiveWidths),
                        const Divider(height: 1),

                        // Virtualized rows list with infinite scroll pagination
                        Expanded(
                          child: ListView.separated(
                            controller: _verticalScrollController,
                            itemCount: rows.length + (vm.hasMorePackets ? 1 : 0),
                            separatorBuilder: (_, index) {
                              if (index >= rows.length) return const SizedBox.shrink();
                              return const Divider(height: 1, indent: 8, endIndent: 8);
                            },
                            itemBuilder: (context, index) {
                              if (index == rows.length) {
                                return Container(
                                  padding: const EdgeInsets.symmetric(vertical: 14),
                                  alignment: Alignment.center,
                                  child: Row(
                                    mainAxisAlignment: MainAxisAlignment.center,
                                    children: [
                                      const SizedBox(
                                        width: 14,
                                        height: 14,
                                        child: CircularProgressIndicator(strokeWidth: 2),
                                      ),
                                      const SizedBox(width: 8),
                                      Text(
                                        'Loading more packets... (${packets.length} of ${vm.totalPacketCount} loaded)',
                                        style: const TextStyle(fontSize: 12, color: Colors.grey),
                                      ),
                                    ],
                                  ),
                                );
                              }
                              final row = rows[index];
                              return switch (row) {
                                _PacketRowItem(:final packet) =>
                                  _buildRow(context, vm, packet, effectiveWidths),
                                _SyslogRowItem(:final entry) =>
                                  _buildSyslogRow(context, vm, entry),
                              };
                            },
                          ),
                        ),
                        const Divider(height: 1),
                        _buildStatusBar(
                          context,
                          vm,
                          packets.length,
                          visibleSyslogCount: visibleSyslogCount,
                        ),
                      ],
                    ),
                  ),
                ),
              );
            },
          ),
        ),
      ),
    );
  }

  Widget _buildStatusBar(
    BuildContext context,
    InspectorViewModel vm,
    int loadedCount, {
    int visibleSyslogCount = 0,
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 5),
      color: Theme.of(context).colorScheme.surfaceContainerHighest.withValues(alpha: 0.5),
      child: Row(
        children: [
          Icon(Icons.format_list_numbered, size: 14, color: Theme.of(context).colorScheme.primary),
          const SizedBox(width: 6),
          Text(
            vm.totalPacketCount < vm.rawCapturePacketCount
                ? 'Showing $loadedCount of ${vm.totalPacketCount} matching packets (${vm.rawCapturePacketCount} total in capture)'
                : 'Showing $loadedCount of ${vm.totalPacketCount} packets',
            style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w600),
          ),
          if (visibleSyslogCount > 0) ...[
            const SizedBox(width: 8),
            Text(
              '• +$visibleSyslogCount syslog entries',
              style: TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w600,
                color: Theme.of(context).colorScheme.primary,
              ),
            ),
          ],
          if (vm.hasMorePackets) ...[
            const SizedBox(width: 8),
            const Text(
              '• Scroll down to load next batch of 1,000',
              style: TextStyle(fontSize: 11, color: Colors.grey),
            ),
          ] else if (loadedCount > 0) ...[
            const SizedBox(width: 8),
            const Text(
              '• All matching packets loaded',
              style: TextStyle(fontSize: 11, color: Colors.green, fontWeight: FontWeight.w500),
            ),
          ],
          const Spacer(),
          if (vm.isLoadingMore) ...[
            const SizedBox(
              width: 12,
              height: 12,
              child: CircularProgressIndicator(strokeWidth: 1.5),
            ),
            const SizedBox(width: 6),
            const Text(
              'Loading next 1,000...',
              style: TextStyle(fontSize: 11, color: Colors.grey),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildHeaderRow(
    BuildContext context,
    InspectorViewModel vm,
    Map<PacketTableColumn, double> widths,
  ) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
      color: Theme.of(context).colorScheme.surfaceContainerHighest.withValues(alpha: 0.8),
      child: Row(
        children: PacketTableColumn.values.map((col) {
          return _buildHeaderCell(context, vm, col, widths[col]!);
        }).toList(),
      ),
    );
  }

  Widget _buildHeaderCell(
    BuildContext context,
    InspectorViewModel vm,
    PacketTableColumn col,
    double width,
  ) {
    final isSorted = vm.sortColumn == col.sortKey;
    final isAsc = vm.sortAscending;

    return SizedBox(
      width: width,
      child: Row(
        children: [
          Expanded(
            child: InkWell(
              onTap: () => vm.sortBy(col.sortKey),
              borderRadius: BorderRadius.circular(4),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 4, horizontal: 2),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Flexible(
                      child: Text(
                        col.label,
                        style: TextStyle(
                          fontWeight: FontWeight.bold,
                          fontSize: 12,
                          color: isSorted
                              ? Theme.of(context).colorScheme.primary
                              : Theme.of(context).colorScheme.onSurface,
                        ),
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    if (isSorted) ...[
                      const SizedBox(width: 4),
                      Icon(
                        isAsc ? Icons.arrow_drop_up : Icons.arrow_drop_down,
                        size: 18,
                        color: Theme.of(context).colorScheme.primary,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
          // Drag handle to resize column
          MouseRegion(
            cursor: SystemMouseCursors.resizeColumn,
            child: GestureDetector(
              behavior: HitTestBehavior.opaque,
              onHorizontalDragUpdate: (details) {
                setState(() {
                  final newWidth = max(
                    col.minWidth,
                    (_columnWidths[col] ?? col.defaultWidth) + details.delta.dx,
                  );
                  _columnWidths[col] = newWidth;
                });
              },
              child: Container(
                width: 12,
                height: 24,
                alignment: Alignment.center,
                child: Container(
                  width: 1.5,
                  height: 14,
                  color: Theme.of(context).dividerColor.withValues(alpha: 0.6),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Color _syslogSeverityColor(SyslogOverlayEntry entry) {
    if (entry.isErrorLevel) return Colors.redAccent;
    if (entry.isWarningLevel) return Colors.amber;
    return Colors.cyan;
  }

  Widget _buildSyslogRow(
    BuildContext context,
    InspectorViewModel vm,
    SyslogOverlayEntry entry,
  ) {
    final color = _syslogSeverityColor(entry);
    final isSelected = vm.selectedSyslogEntry?.id == entry.id;
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final fg = entry.isErrorLevel
        ? (isDark ? Colors.red.shade200 : Colors.red.shade900)
        : (entry.isWarningLevel
            ? (isDark ? Colors.amber.shade200 : Colors.amber.shade900)
            : (isDark ? Colors.cyan.shade200 : Colors.cyan.shade900));

    final formattedTime = entry.formattedTimeWithOffset(vm.syslogOffsetUs);
    final source = entry.displaySource.isNotEmpty ? entry.displaySource : 'unknown';
    final appPart = entry.appName.isNotEmpty ? ' • ${entry.appName}' : '';
    final lineText =
        '[SYSLOG] $formattedTime • ${entry.severityLevel} • $source$appPart: ${entry.message}';

    return InkWell(
      key: Key('syslog_table_row_${entry.id}'),
      onTap: () {
        vm.selectSyslogEntry(entry);
        _showSyslogDetailDialog(context, vm, entry);
      },
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
        decoration: BoxDecoration(
          color: color.withValues(alpha: isSelected ? 0.24 : 0.11),
          border: Border(
            left: BorderSide(color: color, width: 3.5),
          ),
        ),
        child: Row(
          children: [
            Icon(Icons.article_outlined, size: 14, color: color),
            const SizedBox(width: 6),
            Expanded(
              child: Text(
                lineText,
                style: TextStyle(
                  fontSize: 11,
                  fontFamily: 'monospace',
                  fontWeight: FontWeight.w600,
                  color: fg,
                ),
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
      ),
    );
  }

  void _showSyslogDetailDialog(
    BuildContext context,
    InspectorViewModel vm,
    SyslogOverlayEntry entry,
  ) {
    final color = _syslogSeverityColor(entry);
    final hasSelectedPacket = vm.selectedPacket != null;

    showDialog<void>(
      context: context,
      builder: (ctx) {
        return AlertDialog(
          title: Row(
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.2),
                  borderRadius: BorderRadius.circular(4),
                  border: Border.all(color: color),
                ),
                child: Text(
                  entry.severityLevel,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.bold,
                    color: color,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Syslog Event • ${entry.displaySource.isNotEmpty ? entry.displaySource : entry.id}',
                  style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
          content: SizedBox(
            width: 560,
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  _buildDetailMetaRow('Original Time', entry.formattedTimeWithOffset(0)),
                  _buildDetailMetaRow(
                    'Adjusted Time',
                    '${entry.formattedTimeWithOffset(vm.syslogOffsetUs)} (offset: ${vm.formattedSyslogOffset})',
                  ),
                  if (entry.facility.isNotEmpty)
                    _buildDetailMetaRow('Facility', entry.facility),
                  if (entry.remoteIp.isNotEmpty)
                    _buildDetailMetaRow('Remote IP', entry.remoteIp),
                  if (entry.deviceName.isNotEmpty)
                    _buildDetailMetaRow('Device Name', entry.deviceName),
                  if (entry.hostname.isNotEmpty)
                    _buildDetailMetaRow('Hostname', entry.hostname),
                  if (entry.appName.isNotEmpty || entry.procId.isNotEmpty)
                    _buildDetailMetaRow(
                      'App / PID',
                      '${entry.appName}${entry.procId.isNotEmpty ? ' [${entry.procId}]' : ''}',
                    ),
                  const SizedBox(height: 12),
                  const Text(
                    'Message',
                    style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 4),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: Theme.of(ctx).colorScheme.surfaceContainerHighest.withValues(alpha: 0.4),
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: Theme.of(ctx).dividerColor),
                    ),
                    child: SelectableText(
                      entry.message.isNotEmpty ? entry.message : '(empty)',
                      style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
                    ),
                  ),
                  if (entry.rawPayload.isNotEmpty) ...[
                    const SizedBox(height: 12),
                    const Text(
                      'Raw Payload',
                      style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                    ),
                    const SizedBox(height: 4),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: Theme.of(ctx).colorScheme.surfaceContainerHighest.withValues(alpha: 0.25),
                        borderRadius: BorderRadius.circular(6),
                        border: Border.all(color: Theme.of(ctx).dividerColor),
                      ),
                      child: SelectableText(
                        entry.rawPayload,
                        style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            OutlinedButton.icon(
              icon: const Icon(Icons.my_location, size: 15),
              label: const Text('Jump to Nearest Packet'),
              onPressed: vm.packets.isEmpty
                  ? null
                  : () {
                      Navigator.of(ctx).pop();
                      vm.jumpToNearestPacketForSyslog(entry);
                    },
            ),
            FilledButton.tonalIcon(
              icon: const Icon(Icons.sync, size: 15),
              label: const Text('Align Clock to Selected Packet'),
              onPressed: hasSelectedPacket
                  ? () {
                      vm.alignSyslogToSelectedPacket(entry);
                      Navigator.of(ctx).pop();
                    }
                  : null,
            ),
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Close'),
            ),
          ],
        );
      },
    );
  }

  Widget _buildDetailMetaRow(String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 110,
            child: Text(
              '$label:',
              style: const TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.bold,
                color: Colors.grey,
              ),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildRow(
    BuildContext context,
    InspectorViewModel vm,
    PacketRecord packet,
    Map<PacketTableColumn, double> widths,
  ) {
    final isSelected = vm.selectedPacket?.packetNo == packet.packetNo;

    return InkWell(
      onTap: () => vm.selectPacket(packet),
      onSecondaryTapUp: (details) => _showContextMenu(context, vm, packet, details.globalPosition),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
        color: isSelected
            ? Theme.of(context).colorScheme.primaryContainer.withValues(alpha: 0.4)
            : (packet.triageStatus == TriageStatus.unexpected
                ? Colors.red.withValues(alpha: 0.05)
                : Colors.transparent),
        child: Row(
          children: [
            SizedBox(
              width: widths[PacketTableColumn.no],
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  InkWell(
                    borderRadius: BorderRadius.circular(4),
                    onTap: () => vm.togglePacketFlag(packet),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 2),
                      child: Icon(
                        vm.isPacketFlagged(packet.packetNo) ? Icons.flag : Icons.flag_outlined,
                        size: 13,
                        color: vm.isPacketFlagged(packet.packetNo)
                            ? Colors.amber
                            : Theme.of(context).disabledColor.withValues(alpha: 0.35),
                      ),
                    ),
                  ),
                  const SizedBox(width: 4),
                  Expanded(
                    child: Text(
                      '${packet.packetNo}',
                      style: TextStyle(
                        fontSize: 12,
                        fontFamily: 'monospace',
                        fontWeight: vm.isPacketFlagged(packet.packetNo) ? FontWeight.bold : FontWeight.normal,
                        color: vm.isPacketFlagged(packet.packetNo) ? Colors.amber : null,
                      ),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
            ),
            SizedBox(
              width: widths[PacketTableColumn.time],
              child: Tooltip(
                message: '${packet.timestampSeconds.toStringAsFixed(6)}s relative/raw\nEpoch: ${packet.timestampUs} µs',
                child: Text(
                  packet.formattedDateTime,
                  style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
            SizedBox(
              width: widths[PacketTableColumn.globalDelta],
              child: _buildDeltaBadge(
                context,
                packet.globalDeltaUs,
              ),
            ),
            SizedBox(
              width: widths[PacketTableColumn.streamDelta],
              child: _buildDeltaBadge(
                context,
                packet.streamDeltaUs,
              ),
            ),
            SizedBox(
              width: widths[PacketTableColumn.source],
              child: Text(
                packet.srcPort != null ? '${packet.srcIp}:${packet.srcPort}' : packet.srcIp,
                style: const TextStyle(fontSize: 12),
                overflow: TextOverflow.ellipsis,
              ),
            ),
            SizedBox(
              width: widths[PacketTableColumn.destination],
              child: Text(
                packet.dstPort != null ? '${packet.dstIp}:${packet.dstPort}' : packet.dstIp,
                style: const TextStyle(fontSize: 12),
                overflow: TextOverflow.ellipsis,
              ),
            ),
            SizedBox(
              width: widths[PacketTableColumn.protocol],
              child: _buildProtocolPill(context, packet.detectedProtocol),
            ),
            SizedBox(
              width: widths[PacketTableColumn.length],
              child: Text('${packet.capturedLength}', style: const TextStyle(fontSize: 12)),
            ),
            SizedBox(
              width: widths[PacketTableColumn.triage],
              child: _buildTriageBadge(context, vm, packet),
            ),
            SizedBox(
              width: widths[PacketTableColumn.summary],
              child: Text(
                packet.summary,
                style: const TextStyle(fontSize: 12),
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDeltaBadge(BuildContext context, int deltaUs) {
    final seconds = deltaUs / 1000000.0;
    final formatted = '${seconds.toStringAsFixed(6)}s';
    final isDark = Theme.of(context).brightness == Brightness.dark;

    if (deltaUs > 0 && deltaUs < 50) {
      // Micro-burst highlight (amber)
      final fg = isDark ? Colors.amber.shade300 : Colors.amber.shade900;
      return Align(
        alignment: Alignment.centerLeft,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
          decoration: BoxDecoration(
            color: Colors.amber.withValues(alpha: 0.18),
            borderRadius: BorderRadius.circular(4),
            border: Border.all(color: Colors.amber.withValues(alpha: 0.55)),
          ),
          child: Text(
            formatted,
            style: TextStyle(
              fontSize: 11,
              fontFamily: 'monospace',
              fontWeight: FontWeight.bold,
              color: fg,
            ),
            overflow: TextOverflow.ellipsis,
          ),
        ),
      );
    }

    if (deltaUs > 100000) {
      // Stall highlight (red)
      final fg = isDark ? Colors.red.shade300 : Colors.red.shade800;
      return Align(
        alignment: Alignment.centerLeft,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
          decoration: BoxDecoration(
            color: Colors.red.withValues(alpha: 0.16),
            borderRadius: BorderRadius.circular(4),
            border: Border.all(color: Colors.red.withValues(alpha: 0.55)),
          ),
          child: Text(
            formatted,
            style: TextStyle(
              fontSize: 11,
              fontFamily: 'monospace',
              fontWeight: FontWeight.bold,
              color: fg,
            ),
            overflow: TextOverflow.ellipsis,
          ),
        ),
      );
    }

    return Text(
      formatted,
      style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
      overflow: TextOverflow.ellipsis,
    );
  }

  Widget _buildProtocolPill(BuildContext context, String protocol) {
    Color bg = Theme.of(context).colorScheme.secondaryContainer;
    Color fg = Theme.of(context).colorScheme.onSecondaryContainer;

    if (protocol == 'DNS') {
      bg = Colors.blue.withValues(alpha: 0.2);
      fg = Colors.blue.shade800;
    } else if (protocol == 'HTTP') {
      bg = Colors.green.withValues(alpha: 0.2);
      fg = Colors.green.shade800;
    } else if (protocol == 'ARP') {
      bg = Colors.grey.withValues(alpha: 0.3);
      fg = Colors.black87;
    } else if (protocol.contains('ACME') || protocol.startsWith('Custom')) {
      bg = Colors.purple.withValues(alpha: 0.2);
      fg = Colors.purple.shade800;
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        protocol,
        style: TextStyle(fontSize: 11, fontWeight: FontWeight.bold, color: fg),
        textAlign: TextAlign.center,
        overflow: TextOverflow.ellipsis,
      ),
    );
  }

  Widget _buildTriageBadge(BuildContext context, InspectorViewModel vm, PacketRecord packet) {
    final status = packet.triageStatus;
    final Color color;
    final String label;

    switch (status) {
      case TriageStatus.expected:
        color = Colors.green;
        label = 'Expected';
        break;
      case TriageStatus.unclassified:
        color = Colors.orange;
        label = 'Unclassified';
        break;
      case TriageStatus.unexpected:
        color = Colors.red;
        label = 'Unexpected';
        break;
    }

    return InkWell(
      onTapDown: (details) {
        final position = details.globalPosition;
        showMenu<TriageStatus>(
          context: context,
          position: RelativeRect.fromLTRB(position.dx, position.dy, position.dx, position.dy),
          items: const [
            PopupMenuItem(
              value: TriageStatus.expected,
              child: Row(
                children: [
                  CircleAvatar(backgroundColor: Colors.green, radius: 4),
                  SizedBox(width: 8),
                  Text('Mark Packet as Expected'),
                ],
              ),
            ),
            PopupMenuItem(
              value: TriageStatus.unclassified,
              child: Row(
                children: [
                  CircleAvatar(backgroundColor: Colors.orange, radius: 4),
                  SizedBox(width: 8),
                  Text('Reset Packet to Unclassified'),
                ],
              ),
            ),
            PopupMenuItem(
              value: TriageStatus.unexpected,
              child: Row(
                children: [
                  CircleAvatar(backgroundColor: Colors.red, radius: 4),
                  SizedBox(width: 8),
                  Text('Flag Packet as Unexpected'),
                ],
              ),
            ),
          ],
        ).then((newStatus) {
          if (newStatus != null) {
            vm.setPacketTriage(packet.packetNo, newStatus);
          }
        });
      },
      borderRadius: BorderRadius.circular(4),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 2, horizontal: 2),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            CircleAvatar(backgroundColor: color, radius: 4),
            const SizedBox(width: 4),
            Flexible(
              child: Text(
                label,
                style: TextStyle(
                  fontSize: 11,
                  color: color,
                  fontWeight: status == TriageStatus.unexpected ? FontWeight.bold : FontWeight.normal,
                ),
                overflow: TextOverflow.ellipsis,
              ),
            ),
            const SizedBox(width: 2),
            Icon(Icons.arrow_drop_down, size: 14, color: color.withValues(alpha: 0.6)),
          ],
        ),
      ),
    );
  }

  void _showContextMenu(
    BuildContext context,
    InspectorViewModel vm,
    PacketRecord packet,
    Offset position,
  ) {
    final overlay = Overlay.of(context).context.findRenderObject() as RenderBox;

    showMenu<void>(
      context: context,
      position: RelativeRect.fromRect(
        Rect.fromLTWH(position.dx, position.dy, 0, 0),
        Offset.zero & overlay.size,
      ),
      items: <PopupMenuEntry<void>>[
        PopupMenuItem(
          onTap: () => vm.togglePacketFlag(packet),
          child: Row(
            children: [
              Icon(
                vm.isPacketFlagged(packet.packetNo) ? Icons.flag_outlined : Icons.flag,
                size: 16,
                color: Colors.amber,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  vm.isPacketFlagged(packet.packetNo)
                      ? 'Unflag Packet #${packet.packetNo}'
                      : 'Flag Packet #${packet.packetNo}',
                ),
              ),
            ],
          ),
        ),
        const PopupMenuDivider(),
        PopupMenuItem(
          onTap: () async {
            // Schedule dialog after menu closes
            WidgetsBinding.instance.addPostFrameCallback((_) async {
              final rule = await showDialog<CustomProtocolRule>(
                context: context,
                builder: (ctx) => AddProtocolDialog(prefillPacket: packet),
              );
              if (rule != null) {
                vm.addCustomProtocol(rule);
              }
            });
          },
          child: const Row(
            children: [
              Icon(Icons.library_add, size: 16),
              SizedBox(width: 8),
              Expanded(child: Text('Add to Protocol Library...')),
            ],
          ),
        ),
        PopupMenuItem(
          onTap: () async {
            WidgetsBinding.instance.addPostFrameCallback((_) async {
              final rule = await showDialog<EndpointRule>(
                context: context,
                builder: (ctx) => AddEndpointDialog(
                  type: EndpointType.sender,
                  prefillIp: packet.srcIp,
                  prefillPort: packet.srcPort,
                ),
              );
              if (rule != null) {
                vm.addSender(rule);
              }
            });
          },
          child: Row(
            children: [
              const Icon(Icons.arrow_upward, size: 16, color: Colors.blueAccent),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Save Source (${packet.srcPort != null ? '${packet.srcIp}:${packet.srcPort}' : packet.srcIp}) to Source Library...',
                ),
              ),
            ],
          ),
        ),
        if (packet.dstIp.isNotEmpty)
          PopupMenuItem(
            onTap: () async {
              WidgetsBinding.instance.addPostFrameCallback((_) async {
                final rule = await showDialog<EndpointRule>(
                  context: context,
                  builder: (ctx) => AddEndpointDialog(
                    type: EndpointType.receiver,
                    prefillIp: packet.dstIp,
                    prefillPort: packet.dstPort,
                  ),
                );
                if (rule != null) {
                  vm.addReceiver(rule);
                }
              });
            },
            child: Row(
              children: [
                const Icon(Icons.arrow_downward, size: 16, color: Colors.greenAccent),
                const SizedBox(width: 8),
                Expanded(
                child: Text(
                  'Save Destination (${packet.dstPort != null ? '${packet.dstIp}:${packet.dstPort}' : packet.dstIp}) to Destination Library...',
                ),
              ),
              ],
            ),
          ),
        const PopupMenuDivider(),
        // Source IP actions
        PopupMenuItem(
          onTap: () => vm.markIpExpected(packet.srcIp),
          child: Row(
            children: [
              const Icon(Icons.check_circle_outline, size: 16, color: Colors.green),
              const SizedBox(width: 8),
              Expanded(child: Text('Mark Source IP (${packet.srcIp}) as Expected')),
            ],
          ),
        ),
        PopupMenuItem(
          onTap: () => vm.markIpUnexpected(packet.srcIp),
          child: Row(
            children: [
              const Icon(Icons.warning_amber_rounded, size: 16, color: Colors.red),
              const SizedBox(width: 8),
              Expanded(child: Text('Flag Source IP (${packet.srcIp}) as Unexpected')),
            ],
          ),
        ),
        PopupMenuItem(
          onTap: () => vm.resetIpTriage(packet.srcIp),
          child: const Row(
            children: [
              Icon(Icons.refresh, size: 16, color: Colors.amber),
              SizedBox(width: 8),
              Expanded(child: Text('Reset Source IP to Unclassified')),
            ],
          ),
        ),
        // Destination IP actions (if different from source IP)
        if (packet.dstIp.isNotEmpty && packet.dstIp != packet.srcIp) ...[
          const PopupMenuDivider(),
          PopupMenuItem(
            onTap: () => vm.markIpExpected(packet.dstIp),
            child: Row(
              children: [
                const Icon(Icons.check_circle_outline, size: 16, color: Colors.green),
                const SizedBox(width: 8),
                Expanded(child: Text('Mark Dest IP (${packet.dstIp}) as Expected')),
              ],
            ),
          ),
          PopupMenuItem(
            onTap: () => vm.markIpUnexpected(packet.dstIp),
            child: Row(
              children: [
                const Icon(Icons.warning_amber_rounded, size: 16, color: Colors.red),
                const SizedBox(width: 8),
                Expanded(child: Text('Flag Dest IP (${packet.dstIp}) as Unexpected')),
              ],
            ),
          ),
          PopupMenuItem(
            onTap: () => vm.resetIpTriage(packet.dstIp),
            child: const Row(
              children: [
                Icon(Icons.refresh, size: 16, color: Colors.amber),
                SizedBox(width: 8),
                Expanded(child: Text('Reset Dest IP to Unclassified')),
              ],
            ),
          ),
        ],
        const PopupMenuDivider(),
        // Individual packet actions
        PopupMenuItem(
          onTap: () => vm.setPacketTriage(packet.packetNo, TriageStatus.expected),
          child: Row(
            children: [
              const Icon(Icons.bookmark_added_outlined, size: 16, color: Colors.green),
              const SizedBox(width: 8),
              Expanded(child: Text('Set Packet #${packet.packetNo} as Expected')),
            ],
          ),
        ),
        PopupMenuItem(
          onTap: () => vm.setPacketTriage(packet.packetNo, TriageStatus.unexpected),
          child: Row(
            children: [
              const Icon(Icons.report_outlined, size: 16, color: Colors.red),
              const SizedBox(width: 8),
              Expanded(child: Text('Set Packet #${packet.packetNo} as Unexpected')),
            ],
          ),
        ),
        PopupMenuItem(
          onTap: () => vm.setPacketTriage(packet.packetNo, TriageStatus.unclassified),
          child: const Row(
            children: [
              Icon(Icons.help_outline, size: 16, color: Colors.amber),
              SizedBox(width: 8),
              Expanded(child: Text('Set Packet as Unclassified')),
            ],
          ),
        ),
        const PopupMenuDivider(),
        PopupMenuItem(
          onTap: () {
            vm.setTriageMode(false);
            vm.setProtocolFilter({packet.detectedProtocol});
            vm.setIpFilter({packet.srcIp, packet.dstIp});
          },
          child: const Row(
            children: [
              Icon(Icons.filter_list, size: 16),
              SizedBox(width: 8),
              Expanded(child: Text('Filter by this 5-Tuple Flow')),
            ],
          ),
        ),
      ],
    );
  }
}
