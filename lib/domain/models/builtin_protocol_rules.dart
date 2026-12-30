import 'custom_protocol_rule.dart';
import 'packet_record.dart';

/// Read-only, built-in entertainment lighting and ProAV protocol signatures
/// bundled with Packet Scout.
///
/// Users can toggle these definitions on/off and control their quick-filter
/// visibility, but cannot edit or delete them.
class BuiltinProtocolRules {
  BuiltinProtocolRules._();

  static const String artNetId = 'builtin_artnet';
  static const String sacnId = 'builtin_sacn';
  static const String ptpv2Id = 'builtin_ptpv2';

  static const CustomProtocolRule artNet = CustomProtocolRule(
    id: artNetId,
    name: 'Art-Net',
    colorHex: 0xFFFF9800,
    defaultTriageStatus: TriageStatus.expected,
    ipProtocol: 17,
    port: 6454,
    portDirection: PortMatchDirection.either,
    magicBytesOffset: 0,
    // ASCII "Art-Net\0"
    magicBytesHex: [0x41, 0x72, 0x74, 0x2D, 0x4E, 0x65, 0x74, 0x00],
    fieldSlices: [
      ProtocolFieldSlice(
        name: 'OpCode',
        byteOffset: 8,
        byteLength: 2,
        dataType: FieldDataType.uint16Le,
      ),
      ProtocolFieldSlice(
        name: 'ProtocolVersion',
        byteOffset: 10,
        byteLength: 2,
        dataType: FieldDataType.uint16Be,
      ),
      ProtocolFieldSlice(
        name: 'Sequence',
        byteOffset: 12,
        byteLength: 1,
        dataType: FieldDataType.uint8,
      ),
      ProtocolFieldSlice(
        name: 'Physical',
        byteOffset: 13,
        byteLength: 1,
        dataType: FieldDataType.uint8,
      ),
      ProtocolFieldSlice(
        name: 'Universe',
        byteOffset: 14,
        byteLength: 2,
        dataType: FieldDataType.uint16Le,
      ),
    ],
    isBuiltIn: true,
    isEnabled: true,
  );

  static const CustomProtocolRule sacn = CustomProtocolRule(
    id: sacnId,
    name: 'sACN (E1.31)',
    colorHex: 0xFF9C27B0,
    defaultTriageStatus: TriageStatus.expected,
    ipProtocol: 17,
    port: 5568,
    portDirection: PortMatchDirection.either,
    magicBytesOffset: 4,
    // ASCII "ASC-E1.17\0\0\0"
    magicBytesHex: [
      0x41,
      0x53,
      0x43,
      0x2D,
      0x45,
      0x31,
      0x2E,
      0x31,
      0x37,
      0x00,
      0x00,
      0x00,
    ],
    fieldSlices: [
      ProtocolFieldSlice(
        name: 'RootVector',
        byteOffset: 18,
        byteLength: 4,
        dataType: FieldDataType.uint32Be,
      ),
      ProtocolFieldSlice(
        name: 'Priority',
        byteOffset: 108,
        byteLength: 1,
        dataType: FieldDataType.uint8,
      ),
      ProtocolFieldSlice(
        name: 'Sequence',
        byteOffset: 111,
        byteLength: 1,
        dataType: FieldDataType.uint8,
      ),
      ProtocolFieldSlice(
        name: 'Universe',
        byteOffset: 113,
        byteLength: 2,
        dataType: FieldDataType.uint16Be,
      ),
    ],
    isBuiltIn: true,
    isEnabled: true,
  );

  static const CustomProtocolRule ptpv2 = CustomProtocolRule(
    id: ptpv2Id,
    name: 'PTPv2 / Dante',
    colorHex: 0xFF00BCD4,
    defaultTriageStatus: TriageStatus.expected,
    ipProtocol: 17,
    port: 319,
    ports: [319, 320],
    portDirection: PortMatchDirection.either,
    fieldSlices: [
      ProtocolFieldSlice(
        name: 'MessageType',
        byteOffset: 0,
        byteLength: 1,
        dataType: FieldDataType.uint8,
      ),
      ProtocolFieldSlice(
        name: 'DomainNumber',
        byteOffset: 4,
        byteLength: 1,
        dataType: FieldDataType.uint8,
      ),
    ],
    isBuiltIn: true,
    isEnabled: true,
  );

  static const List<CustomProtocolRule> all = [artNet, sacn, ptpv2];

  static final Set<String> allIds = {for (final r in all) r.id};
}
