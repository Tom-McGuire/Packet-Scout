import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:network_suite_shared/network_suite_shared_core.dart';
import 'package:packet_scout/data/repositories/packet_repository.dart';
import 'package:packet_scout/data/services/parser/packet_dissector.dart';
import 'package:packet_scout/data/services/storage/protocol_library_service.dart';
import 'package:packet_scout/domain/models/builtin_protocol_rules.dart';
import 'package:packet_scout/ui/features/inspector/view_models/inspector_view_model.dart';
import 'package:packet_scout/ui/features/protocol_library/views/custom_library_dialog.dart';

RawCapturedPacket _buildUdpFrame({
  required int packetNo,
  required String srcIp,
  required String dstIp,
  required int srcPort,
  required int dstPort,
  required List<int> payload,
}) {
  final ipTotalLen = 20 + 8 + payload.length;
  final udpLen = 8 + payload.length;
  final frame = BytesBuilder(copy: false);

  // Ethernet II (14 bytes)
  frame.add([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst MAC
  frame.add([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]); // src MAC
  frame.add([0x08, 0x00]); // IPv4

  // IPv4 header (20 bytes)
  frame.add([
    0x45, 0x00,
    (ipTotalLen >> 8) & 0xFF, ipTotalLen & 0xFF,
    0x00, 0x01, 0x00, 0x00,
    0x40, 17, // TTL=64, UDP=17
    0x00, 0x00, // checksum
  ]);
  frame.add(srcIp.split('.').map(int.parse).toList());
  frame.add(dstIp.split('.').map(int.parse).toList());

  // UDP header (8 bytes)
  frame.add([
    (srcPort >> 8) & 0xFF, srcPort & 0xFF,
    (dstPort >> 8) & 0xFF, dstPort & 0xFF,
    (udpLen >> 8) & 0xFF, udpLen & 0xFF,
    0x00, 0x00,
  ]);
  frame.add(payload);

  final bytes = frame.toBytes();
  return RawCapturedPacket(
    packetNo: packetNo,
    timestampUs: 1700000000000000 + packetNo * 1000,
    capturedLength: bytes.length,
    originalLength: bytes.length,
    fileByteOffset: 0,
    data: bytes,
    linkType: 1,
  );
}

List<int> _buildArtNetDmxPayload({
  int sequence = 7,
  int physical = 2,
  int universe = 3,
}) {
  return [
    0x41, 0x72, 0x74, 0x2D, 0x4E, 0x65, 0x74, 0x00, // "Art-Net\0"
    0x00, 0x50, // OpDmx = 0x5000 (uint16Le)
    0x00, 0x0E, // ProtVer = 14 (uint16Be)
    sequence,
    physical,
    universe & 0xFF, (universe >> 8) & 0xFF, // uint16Le
    0x00, 0x04, // length
    0xFF, 0x80, 0x40, 0x00,
  ];
}

List<int> _buildSacnPayload({
  int priority = 120,
  int sequence = 42,
  int universe = 5,
}) {
  final p = List<int>.filled(126, 0);
  // Preamble + Post-amble + "ASC-E1.17\0\0\0" at offset 4
  p[0] = 0x00;
  p[1] = 0x10;
  const id = [0x41, 0x53, 0x43, 0x2D, 0x45, 0x31, 0x2E, 0x31, 0x37, 0x00, 0x00, 0x00];
  for (var i = 0; i < id.length; i++) {
    p[4 + i] = id[i];
  }
  // RootVector = 0x00000004 (uint32Be) at offset 18
  p[18] = 0x00;
  p[19] = 0x00;
  p[20] = 0x00;
  p[21] = 0x04;
  p[108] = priority;
  p[111] = sequence;
  p[113] = (universe >> 8) & 0xFF;
  p[114] = universe & 0xFF;
  return p;
}

List<int> _buildPtpv2Payload({int messageType = 0x00, int domainNumber = 24}) {
  final p = List<int>.filled(44, 0);
  p[0] = messageType;
  p[1] = 0x02; // versionPTP
  p[4] = domainNumber;
  return p;
}

void main() {
  group('BuiltinProtocolRules', () {
    test('defines Art-Net, sACN, and PTPv2 as read-only built-in rules', () {
      expect(BuiltinProtocolRules.all.length, equals(3));
      expect(
        BuiltinProtocolRules.all.every((r) => r.isBuiltIn && r.isEnabled),
        isTrue,
      );
      expect(BuiltinProtocolRules.ptpv2.effectivePorts, equals([319, 320]));
    });

    test('dissects Art-Net and extracts all field slices', () {
      final raw = _buildUdpFrame(
        packetNo: 1,
        srcIp: '10.0.0.10',
        dstIp: '10.0.0.255',
        srcPort: 6454,
        dstPort: 6454,
        payload: _buildArtNetDmxPayload(sequence: 9, physical: 1, universe: 2),
      );
      final info = PacketDissector.dissect(
        rawPacket: raw,
        customRules: BuiltinProtocolRules.all,
      );

      expect(info.detectedProtocol, equals('Art-Net'));
      expect(info.customProtocolId, equals(BuiltinProtocolRules.artNetId));
      expect(info.customFields['OpCode'], equals(0x5000));
      expect(info.customFields['ProtocolVersion'], equals(14));
      expect(info.customFields['Sequence'], equals(9));
      expect(info.customFields['Physical'], equals(1));
      expect(info.customFields['Universe'], equals(2));
    });

    test('dissects sACN (E1.31) and extracts all field slices', () {
      final raw = _buildUdpFrame(
        packetNo: 2,
        srcIp: '10.0.0.20',
        dstIp: '239.255.0.5',
        srcPort: 5568,
        dstPort: 5568,
        payload: _buildSacnPayload(priority: 120, sequence: 42, universe: 5),
      );
      final info = PacketDissector.dissect(
        rawPacket: raw,
        customRules: BuiltinProtocolRules.all,
      );

      expect(info.detectedProtocol, equals('sACN (E1.31)'));
      expect(info.customProtocolId, equals(BuiltinProtocolRules.sacnId));
      expect(info.customFields['RootVector'], equals(4));
      expect(info.customFields['Priority'], equals(120));
      expect(info.customFields['Sequence'], equals(42));
      expect(info.customFields['Universe'], equals(5));
    });

    test('dissects PTPv2 on both UDP 319 and UDP 320', () {
      for (final port in [319, 320]) {
        final raw = _buildUdpFrame(
          packetNo: port,
          srcIp: '10.0.0.30',
          dstIp: '224.0.1.129',
          srcPort: port,
          dstPort: port,
          payload: _buildPtpv2Payload(messageType: 0x0B, domainNumber: 24),
        );
        final info = PacketDissector.dissect(
          rawPacket: raw,
          customRules: BuiltinProtocolRules.all,
        );

        expect(info.detectedProtocol, equals('PTPv2 / Dante'));
        expect(info.customProtocolId, equals(BuiltinProtocolRules.ptpv2Id));
        expect(info.customFields['MessageType'], equals(0x0B));
        expect(info.customFields['DomainNumber'], equals(24));
      }
    });

    test('disabling a built-in rule skips matching and can be persisted', () {
      final tempDir = Directory.systemTemp.createTempSync('builtin_proto_test_');
      addTearDown(() {
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      final storage = ProtocolLibraryService(storageDirectory: tempDir);
      final repo = PacketRepository(storageService: storage);
      expect(repo.customRules.where((r) => r.isBuiltIn).length, equals(3));

      // Built-in rules cannot be deleted
      repo.deleteCustomProtocol(BuiltinProtocolRules.artNetId);
      expect(
        repo.customRules.any((r) => r.id == BuiltinProtocolRules.artNetId),
        isTrue,
      );

      // Export excludes built-in rules
      final bundle = repo.exportLibraryBundle();
      expect(bundle, isNot(contains(BuiltinProtocolRules.artNetId)));

      // Toggle off Art-Net and verify persistence across reload
      final disabledRules = repo.customRules
          .map((r) => r.id == BuiltinProtocolRules.artNetId ? r.copyWith(isEnabled: false) : r)
          .toList();
      repo.updateCustomProtocols(disabledRules);

      final reloaded = storage.loadCustomProtocols();
      final reloadedArtNet = reloaded.firstWhere((r) => r.id == BuiltinProtocolRules.artNetId);
      expect(reloadedArtNet.isBuiltIn, isTrue);
      expect(reloadedArtNet.isEnabled, isFalse);

      final raw = _buildUdpFrame(
        packetNo: 1,
        srcIp: '10.0.0.10',
        dstIp: '10.0.0.255',
        srcPort: 6454,
        dstPort: 6454,
        payload: _buildArtNetDmxPayload(),
      );
      final info = PacketDissector.dissect(rawPacket: raw, customRules: reloaded);
      expect(info.detectedProtocol, isNot(equals('Art-Net')));
      repo.dispose();
    });

    testWidgets('CustomLibraryDialog displays Built-in badges and read-only toggle switches', (tester) async {
      tester.view.physicalSize = const Size(1200, 900);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);

      final tempDir = Directory.systemTemp.createTempSync('builtin_dialog_test_');
      final repo = PacketRepository(
        storageService: ProtocolLibraryService(storageDirectory: tempDir),
      );
      repo.loadDemoCapture();
      final vm = InspectorViewModel(repository: repo);
      addTearDown(() {
        vm.dispose();
        if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
      });

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: CustomLibraryDialog(viewModel: vm, initialTab: 0),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Art-Net'), findsOneWidget);
      expect(find.text('sACN (E1.31)'), findsOneWidget);
      expect(find.text('PTPv2 / Dante'), findsOneWidget);
      expect(find.text('Built-in'), findsNWidgets(3));
      expect(find.textContaining('UDP port 319, 320'), findsOneWidget);
      expect(find.byType(Switch), findsNWidgets(3));
      expect(find.byIcon(Icons.edit), findsNothing);
      expect(find.byIcon(Icons.delete_outline), findsNothing);

      // Toggle the first built-in switch (Art-Net) off
      await tester.tap(find.byType(Switch).first);
      await tester.pumpAndSettle();
      expect(
        vm.customRules.firstWhere((r) => r.id == BuiltinProtocolRules.artNetId).isEnabled,
        isFalse,
      );
      expect(find.text('Disabled'), findsOneWidget);
    });
  });
}
