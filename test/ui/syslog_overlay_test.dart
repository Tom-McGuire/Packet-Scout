import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:packet_scout/data/repositories/packet_repository.dart';
import 'package:packet_scout/data/services/import/syslog_overlay_import_service.dart';
import 'package:packet_scout/data/services/storage/protocol_library_service.dart';
import 'package:packet_scout/domain/models/syslog_overlay_entry.dart';
import 'package:packet_scout/ui/features/inspector/view_models/inspector_view_model.dart';
import 'package:packet_scout/ui/features/inspector/views/inspector_top_control_bar.dart';
import 'package:packet_scout/ui/features/inspector/views/packet_table_view.dart';
import 'package:packet_scout/ui/features/inspector/views/timeline_spike_scrubber.dart';
import 'package:provider/provider.dart';

void main() {
  group('SyslogOverlayEntry model', () {
    test('displaySource falls back from deviceName -> hostname -> remoteIp', () {
      const withDevice = SyslogOverlayEntry(
        id: '1',
        timestampUs: 1000,
        remoteIp: '10.0.0.1',
        hostname: 'sw-core-01',
        deviceName: 'Core Switch',
      );
      expect(withDevice.displaySource, equals('Core Switch'));

      const withHost = SyslogOverlayEntry(
        id: '2',
        timestampUs: 1000,
        remoteIp: '10.0.0.1',
        hostname: 'sw-core-01',
      );
      expect(withHost.displaySource, equals('sw-core-01'));

      const withIp = SyslogOverlayEntry(
        id: '3',
        timestampUs: 1000,
        remoteIp: '10.0.0.1',
      );
      expect(withIp.displaySource, equals('10.0.0.1'));
    });

    test('severityLevel normalizes strings and numeric codes', () {
      expect(SyslogOverlayEntry.normalizeSeverity('error'), equals('ERR'));
      expect(SyslogOverlayEntry.normalizeSeverity('Warning'), equals('WARN'));
      expect(SyslogOverlayEntry.normalizeSeverity('critical'), equals('CRIT'));
      expect(SyslogOverlayEntry.normalizeSeverity('0'), equals('EMERG'));
      expect(SyslogOverlayEntry.normalizeSeverity('7'), equals('DEBUG'));
      expect(SyslogOverlayEntry.normalizeSeverity('informational'), equals('INFO'));
    });

    test('formattedTimeWithOffset shifts timestamp accurately', () {
      final base = DateTime(2026, 4, 10, 12, 0, 0, 100).microsecondsSinceEpoch;
      final entry = SyslogOverlayEntry(id: '1', timestampUs: base);
      expect(entry.formattedTimeWithOffset(0), equals('2026-04-10 12:00:00.100'));
      expect(
        entry.formattedTimeWithOffset(250000),
        equals('2026-04-10 12:00:00.350'),
      );
      expect(
        entry.formattedTimeWithOffset(-100000),
        equals('2026-04-10 12:00:00.000'),
      );
    });
  });

  group('SyslogOverlayImportService', () {
    test('parses Syslog Scout CSV, strips OWASP escape quotes, and sorts ascending', () {
      const csvContent = '\uFEFF'
          'ID,Received At,Remote IP,Remote Port,Transport,Severity,Facility,Hostname,Device Name,MAC Address,App / Tag,PID,Message,Raw Payload\n'
          'log-2,2026-04-10T12:00:05.500Z,192.168.1.20,514,UDP,ERROR,daemon,edge-gw,Edge Gateway,AA:BB:CC:DD:EE:FF,linkd,412,"\'=Link flap on eth0","<27>edge-gw linkd: Link flap"\n'
          'log-1,2026-04-10T12:00:01.250Z,192.168.1.10,514,UDP,Warning,local0,core-sw,\'-Core Switch,11:22:33:44:55:66,stp,99,"Port 4 blocking","<132>core-sw stp: Port 4 blocking"\n';

      final entries = SyslogOverlayImportService.parseContent(csvContent);
      expect(entries.length, equals(2));

      // Sorted ascending by timestampUs
      expect(entries[0].id, equals('log-1'));
      expect(entries[0].severityLevel, equals('WARN'));
      expect(entries[0].deviceName, equals('-Core Switch'));
      expect(entries[0].appName, equals('stp'));
      expect(entries[0].procId, equals('99'));
      expect(entries[0].message, equals('Port 4 blocking'));
      expect(
        entries[0].timestampUs,
        equals(DateTime.parse('2026-04-10T12:00:01.250Z').microsecondsSinceEpoch),
      );

      expect(entries[1].id, equals('log-2'));
      expect(entries[1].severityLevel, equals('ERR'));
      expect(entries[1].message, equals('=Link flap on eth0'));
      expect(entries[1].rawPayload, equals('<27>edge-gw linkd: Link flap'));
    });

    test('parses Syslog Scout JSON array and wrapper objects', () {
      final jsonArray = jsonEncode([
        {
          'id': 'j2',
          'receivedAt': '2026-04-10T12:00:04.000Z',
          'remoteIp': '10.0.0.5',
          'severity': 'CRIT',
          'facility': 'kern',
          'hostname': 'fw-01',
          'customDeviceName': 'Main Firewall',
          'appName': 'kernel',
          'procId': '0',
          'message': 'SYN flood detected',
          'rawPayload': '<2>SYN flood detected',
        },
        {
          'id': 'j1',
          'received_at': '2026-04-10T12:00:02.000Z',
          'remote_ip': '10.0.0.6',
          'severity': 'INFO',
          'facility': 'user',
          'hostname': 'ap-02',
          'app_name': 'hostapd',
          'proc_id': '211',
          'message': 'Client associated',
          'raw_payload': '<14>Client associated',
        },
      ]);

      final fromArray = SyslogOverlayImportService.parseContent(jsonArray);
      expect(fromArray.length, equals(2));
      expect(fromArray[0].id, equals('j1'));
      expect(fromArray[0].displaySource, equals('ap-02'));
      expect(fromArray[1].id, equals('j2'));
      expect(fromArray[1].displaySource, equals('Main Firewall'));
      expect(fromArray[1].severityLevel, equals('CRIT'));

      final wrapped = jsonEncode({'logs': jsonDecode(jsonArray)});
      final fromWrapped = SyslogOverlayImportService.parseContent(wrapped);
      expect(fromWrapped.length, equals(2));
      expect(fromWrapped[0].id, equals('j1'));
    });

    test('parses plain RFC 5424 and RFC 3164 lines as fallback', () {
      const rfcLog = '<131>1 2026-04-10T12:00:03.123Z router-a bgpd 551 ID42 - BGP peer down\n'
          '<36>Oct 11 22:14:15 switch-b sshd[777]: Failed login attempt\n';

      final entries = SyslogOverlayImportService.parseContent(rfcLog);
      expect(entries.length, equals(2));

      final rfc5424 = entries.firstWhere((e) => e.hostname == 'router-a');
      expect(rfc5424.severityLevel, equals('ERR')); // 131 & 7 == 3 (ERR)
      expect(rfc5424.facility, equals('local0')); // 131 >> 3 == 16 (local0)
      expect(rfc5424.appName, equals('bgpd'));
      expect(rfc5424.procId, equals('551'));
      expect(rfc5424.message, equals('BGP peer down'));

      final rfc3164 = entries.firstWhere((e) => e.hostname == 'switch-b');
      expect(rfc3164.severityLevel, equals('WARN')); // 36 & 7 == 4 (WARN)
      expect(rfc3164.appName, equals('sshd'));
      expect(rfc3164.procId, equals('777'));
      expect(rfc3164.message, equals('Failed login attempt'));
    });
  });

  group('InspectorViewModel syslog state & clock alignment', () {
    late Directory tempDir;
    late InspectorViewModel vm;

    setUp(() {
      tempDir = Directory.systemTemp.createTempSync('test_syslog_vm_');
      final repo = PacketRepository(
        storageService: ProtocolLibraryService(storageDirectory: tempDir),
      );
      repo.loadDemoCapture();
      vm = InspectorViewModel(repository: repo);
    });

    tearDown(() {
      vm.dispose();
      if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
    });

    test('clock offset nudging, alignSyslogToSelectedPacket, and jumpToNearestPacketForSyslog', () {
      expect(vm.packets.length, greaterThanOrEqualTo(3));
      final targetPacket = vm.packets[2];

      final entry = SyslogOverlayEntry(
        id: 'sys-align',
        timestampUs: targetPacket.timestampUs - 500000, // 500ms behind
        severity: 'ERR',
        hostname: 'gw-1',
        message: 'Timeout on upstream',
      );
      vm.importSyslogEntries([entry], fileName: 'sample.csv');

      expect(vm.hasSyslogOverlay, isTrue);
      expect(vm.syslogFileName, equals('sample.csv'));
      expect(vm.syslogOffsetUs, equals(0));

      vm.nudgeSyslogOffsetMs(250);
      expect(vm.syslogOffsetUs, equals(250000));
      expect(vm.formattedSyslogOffset, equals('+250 ms'));

      vm.nudgeSyslogOffsetMs(-1250);
      expect(vm.syslogOffsetUs, equals(-1000000));
      expect(vm.formattedSyslogOffset, equals('-1.00 s'));

      // Align clock to selected packet
      vm.selectPacket(targetPacket);
      vm.alignSyslogToSelectedPacket(entry);
      expect(vm.syslogOffsetUs, equals(500000));
      expect(entry.adjustedTimestampUs(vm.syslogOffsetUs), equals(targetPacket.timestampUs));

      // Jump to nearest packet
      vm.selectPacket(vm.packets.first);
      vm.jumpToNearestPacketForSyslog(entry);
      expect(vm.selectedPacket?.packetNo, equals(targetPacket.packetNo));

      // Clear capture resets syslog overlay
      vm.clearCapture();
      expect(vm.hasSyslogOverlay, isFalse);
      expect(vm.syslogEntries, isEmpty);
      expect(vm.syslogOffsetUs, equals(0));
    });
  });

  group('Syslog Overlay UI Widgets', () {
    testWidgets(
      'PacketTableView interleaves syslog rows chronologically and opens detail dialog with Jump & Align actions',
      (tester) async {
        tester.view.physicalSize = const Size(1400, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);

        final tempDir = Directory.systemTemp.createTempSync('test_syslog_table_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        final repo = PacketRepository(
          storageService: ProtocolLibraryService(storageDirectory: tempDir),
        );
        repo.loadDemoCapture();
        final vm = InspectorViewModel(repository: repo);
        addTearDown(vm.dispose);

        expect(vm.packets.length, greaterThanOrEqualTo(3));
        final p0 = vm.packets[0];
        final p1 = vm.packets[1];
        final midTs = ((p0.timestampUs + p1.timestampUs) / 2).round();

        final syslogEntry = SyslogOverlayEntry(
          id: 'evt-1',
          timestampUs: midTs,
          remoteIp: '192.168.1.254',
          deviceName: 'Core Router',
          severity: 'ERR',
          facility: 'daemon',
          appName: 'bgpd',
          procId: '321',
          message: 'Peer 10.0.0.1 reset connection',
          rawPayload: '<27>Core Router bgpd[321]: Peer 10.0.0.1 reset connection',
        );
        vm.importSyslogEntries([syslogEntry], fileName: 'router.json');

        // Select p1 so "Align Clock to Selected Packet" is enabled
        vm.selectPacket(p1);

        await tester.pumpWidget(
          ChangeNotifierProvider<InspectorViewModel>.value(
            value: vm,
            child: const MaterialApp(
              home: Scaffold(
                body: PacketTableView(),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Syslog row is rendered inline with [SYSLOG] prefix and message
        final syslogRowFinder = find.byKey(const Key('syslog_table_row_evt-1'));
        expect(syslogRowFinder, findsOneWidget);
        expect(find.textContaining('[SYSLOG]'), findsOneWidget);
        expect(
          find.textContaining('Peer 10.0.0.1 reset connection'),
          findsOneWidget,
        );

        // Tap syslog row to open detail AlertDialog
        await tester.tap(syslogRowFinder);
        await tester.pumpAndSettle();

        expect(find.byType(AlertDialog), findsOneWidget);
        expect(find.text('ERR'), findsOneWidget);
        expect(find.textContaining('Core Router'), findsWidgets);
        expect(find.text('Jump to Nearest Packet'), findsOneWidget);
        expect(find.text('Align Clock to Selected Packet'), findsOneWidget);
        expect(
          find.text('<27>Core Router bgpd[321]: Peer 10.0.0.1 reset connection'),
          findsOneWidget,
        );

        // Tap Align Clock to Selected Packet
        await tester.tap(find.text('Align Clock to Selected Packet'));
        await tester.pumpAndSettle();

        expect(find.byType(AlertDialog), findsNothing);
        expect(vm.syslogOffsetUs, equals(p1.timestampUs - midTs));

        // Re-open dialog and test Jump to Nearest Packet
        await tester.tap(syslogRowFinder);
        await tester.pumpAndSettle();
        await tester.tap(find.text('Jump to Nearest Packet'));
        await tester.pumpAndSettle();

        expect(vm.selectedPacket?.packetNo, equals(p1.packetNo));
      },
    );

    testWidgets(
      'TimelineSpikeScrubber renders syslog markers and offset controls, and TopControlBar shows Import Syslog',
      (tester) async {
        tester.view.physicalSize = const Size(1400, 900);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.resetPhysicalSize);

        final tempDir = Directory.systemTemp.createTempSync('test_syslog_timeline_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        final repo = PacketRepository(
          storageService: ProtocolLibraryService(storageDirectory: tempDir),
        );
        repo.loadDemoCapture();
        final vm = InspectorViewModel(repository: repo);
        addTearDown(vm.dispose);

        final buckets = vm.timelineBuckets;
        expect(buckets, isNotEmpty);
        final midCaptureUs =
            ((buckets.first.bucketStartUs + buckets.last.bucketEndUs) / 2).round();

        vm.importSyslogEntries(
          [
            SyslogOverlayEntry(
              id: 'm-err',
              timestampUs: midCaptureUs,
              severity: 'ERR',
              hostname: 'fw-edge',
              message: 'Drop burst detected',
            ),
            SyslogOverlayEntry(
              id: 'm-warn',
              timestampUs: buckets.first.bucketStartUs,
              severity: 'WARN',
              hostname: 'sw-1',
              message: 'High CPU',
            ),
          ],
          fileName: 'syslog.csv',
        );

        await tester.pumpWidget(
          ChangeNotifierProvider<InspectorViewModel>.value(
            value: vm,
            child: MaterialApp(
              home: Scaffold(
                appBar: InspectorTopControlBar(
                  onOpenFile: () {},
                  onExportSelected: (_) {},
                  showAiAssistant: false,
                ),
                body: const Column(
                  children: [
                    TimelineSpikeScrubber(),
                  ],
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // TopControlBar has Import Syslog button with entry count
        expect(find.text('Import Syslog (2)'), findsOneWidget);

        // TimelineSpikeScrubber shows offset controls and severity markers
        expect(find.byKey(const Key('syslog_offset_controls')), findsOneWidget);
        expect(find.byKey(const Key('syslog_timeline_marker_m-err')), findsOneWidget);
        expect(find.byKey(const Key('syslog_timeline_marker_m-warn')), findsOneWidget);
        expect(find.text('0 ms'), findsOneWidget);

        // Nudge +100ms
        final nudgeBtn = find.text('+100ms');
        await tester.ensureVisible(nudgeBtn);
        await tester.pumpAndSettle();
        await tester.tap(nudgeBtn);
        await tester.pumpAndSettle();
        expect(vm.syslogOffsetUs, equals(100000));
        expect(find.text('+100 ms'), findsOneWidget);

        // Reset offset
        final resetBtn = find.text('Reset');
        await tester.ensureVisible(resetBtn);
        await tester.pumpAndSettle();
        await tester.tap(resetBtn);
        await tester.pumpAndSettle();
        expect(vm.syslogOffsetUs, equals(0));
        expect(find.text('0 ms'), findsOneWidget);

        // Clear syslog overlay
        final clearBtn = find.descendant(
          of: find.byKey(const Key('syslog_offset_controls')),
          matching: find.text('Clear'),
        );
        await tester.ensureVisible(clearBtn);
        await tester.pumpAndSettle();
        await tester.tap(clearBtn);
        await tester.pumpAndSettle();
        expect(vm.hasSyslogOverlay, isFalse);
        expect(find.byKey(const Key('syslog_offset_controls')), findsNothing);
        expect(find.text('Import Syslog'), findsOneWidget);
      },
    );
  });
}
