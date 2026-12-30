import 'dart:io';
import 'dart:typed_data';
import '../../../domain/models/packet_record.dart';
import '../../../domain/models/custom_protocol_rule.dart';
import '../../../domain/models/baseline_profile.dart';
import '../../../domain/models/timeline_bucket.dart';
import '../../../domain/models/endpoint_rule.dart';
import '../services/database/packet_database_service.dart';
import 'package:network_suite_shared/network_suite_shared_core.dart';
import '../services/parser/packet_dissector.dart';
import '../services/parser/demo_pcap_generator.dart';
import '../services/storage/protocol_library_service.dart';

class PacketRepository {
  PacketRepository({
    PacketDatabaseService? dbService,
    ProtocolLibraryService? storageService,
  })  : _dbService = dbService ?? PacketDatabaseService(),
        _storageService = storageService ?? ProtocolLibraryService() {
    _customRules = _storageService.loadCustomProtocols();
    _baselineProfile = _storageService.loadBaselineProfile();
    _senders = _storageService.loadSenders();
    _receivers = _storageService.loadReceivers();
  }

  PacketDatabaseService _dbService;
  final ProtocolLibraryService _storageService;

  List<CustomProtocolRule> _customRules = [];
  List<EndpointRule> _senders = [];
  List<EndpointRule> _receivers = [];
  BaselineProfile _baselineProfile = const BaselineProfile(
    id: 'default',
    name: 'Default Baseline Profile',
    silenceLanChatter: true,
  );

  String? _loadedFilePath;
  Uint8List? _inMemoryBuffer;

  List<CustomProtocolRule> get customRules => List.unmodifiable(_customRules);
  List<EndpointRule> get senders => List.unmodifiable(_senders);
  List<EndpointRule> get receivers => List.unmodifiable(_receivers);
  List<EndpointRule> get sources => senders;
  List<EndpointRule> get destinations => receivers;
  BaselineProfile get baselineProfile => _baselineProfile;
  ProtocolLibraryService get storageService => _storageService;
  String? get loadedFilePath => _loadedFilePath;

  void addSender(EndpointRule sender) {
    _senders = [..._senders.where((s) => s.id != sender.id), sender];
    _storageService.saveSenders(_senders);
  }

  void addSource(EndpointRule source) => addSender(source);
  void updateSource(EndpointRule source) => updateSender(source);
  void deleteSource(String id) => deleteSender(id);

  void updateSender(EndpointRule sender) {
    _senders = _senders.map((s) => s.id == sender.id ? sender : s).toList();
    if (!_senders.any((s) => s.id == sender.id)) {
      _senders.add(sender);
    }
    _storageService.saveSenders(_senders);
  }

  void updateSenders(List<EndpointRule> senders) {
    _senders = List.from(senders);
    _storageService.saveSenders(_senders);
  }

  void deleteSender(String id) {
    _senders = _senders.where((s) => s.id != id).toList();
    _storageService.saveSenders(_senders);
  }

  void addReceiver(EndpointRule receiver) {
    _receivers = [..._receivers.where((r) => r.id != receiver.id), receiver];
    _storageService.saveReceivers(_receivers);
  }

  void addDestination(EndpointRule destination) => addReceiver(destination);
  void updateDestination(EndpointRule destination) => updateReceiver(destination);
  void deleteDestination(String id) => deleteReceiver(id);

  String exportLibraryBundle() {
    return _storageService.exportLibraryBundleJson(
      protocols: _customRules.where((r) => !r.isBuiltIn).toList(),
      sources: _senders,
      destinations: _receivers,
    );
  }

  Map<String, int> importLibraryBundle(String jsonStr) {
    final parsed = _storageService.importLibraryBundleJson(jsonStr);
    final newProtos = parsed['protocols'] as List<CustomProtocolRule>;
    final newSources = parsed['sources'] as List<EndpointRule>;
    final newDests = parsed['destinations'] as List<EndpointRule>;

    int importedProtos = 0;
    if (newProtos.isNotEmpty) {
      final existingIds = _customRules.map((r) => r.id).toSet();
      final updatedList = List<CustomProtocolRule>.from(_customRules);
      for (final p in newProtos) {
        if (!existingIds.contains(p.id)) {
          updatedList.add(p);
        } else {
          final idx = updatedList.indexWhere((r) => r.id == p.id);
          if (idx != -1) updatedList[idx] = p;
        }
        importedProtos++;
      }
      _customRules = updatedList;
      _storageService.saveCustomProtocols(_customRules);
      _dbService.relabelAllCustomProtocols(
        _customRules,
        baselineProfile: _baselineProfile,
      );
    }

    int importedSources = 0;
    if (newSources.isNotEmpty) {
      final existingIds = _senders.map((s) => s.id).toSet();
      final updatedList = List<EndpointRule>.from(_senders);
      for (final s in newSources) {
        if (!existingIds.contains(s.id)) {
          updatedList.add(s);
        } else {
          final idx = updatedList.indexWhere((r) => r.id == s.id);
          if (idx != -1) updatedList[idx] = s;
        }
        importedSources++;
      }
      _senders = updatedList;
      _storageService.saveSenders(_senders);
    }

    int importedDests = 0;
    if (newDests.isNotEmpty) {
      final existingIds = _receivers.map((r) => r.id).toSet();
      final updatedList = List<EndpointRule>.from(_receivers);
      for (final d in newDests) {
        if (!existingIds.contains(d.id)) {
          updatedList.add(d);
        } else {
          final idx = updatedList.indexWhere((r) => r.id == d.id);
          if (idx != -1) updatedList[idx] = d;
        }
        importedDests++;
      }
      _receivers = updatedList;
      _storageService.saveReceivers(_receivers);
    }

    return {
      'protocols': importedProtos,
      'sources': importedSources,
      'destinations': importedDests,
    };
  }

  void updateReceiver(EndpointRule receiver) {
    _receivers = _receivers.map((r) => r.id == receiver.id ? receiver : r).toList();
    if (!_receivers.any((r) => r.id == receiver.id)) {
      _receivers.add(receiver);
    }
    _storageService.saveReceivers(_receivers);
  }

  void updateReceivers(List<EndpointRule> receivers) {
    _receivers = List.from(receivers);
    _storageService.saveReceivers(_receivers);
  }

  void deleteReceiver(String id) {
    _receivers = _receivers.where((r) => r.id != id).toList();
    _storageService.saveReceivers(_receivers);
  }

  Map<String, int> getTopSenders({
    int limit = 15,
    Set<TriageStatus> triageStatuses = const {
      TriageStatus.expected,
      TriageStatus.unclassified,
      TriageStatus.unexpected,
    },
    bool isTriageNot = false,
    bool silenceLanChatter = false,
    String destSearch = '',
    bool isDestSearchNot = false,
    Set<String> protocolPills = const {},
    bool isProtocolNot = false,
    Set<String> receiverFilters = const {},
    bool isReceiverNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
  }) =>
      _dbService.queryTopSenders(
        limit: limit,
        triageStatuses: triageStatuses,
        isTriageNot: isTriageNot,
        silenceLanChatter: silenceLanChatter,
        destSearch: destSearch,
        isDestSearchNot: isDestSearchNot,
        protocolPills: protocolPills,
        isProtocolNot: isProtocolNot,
        receiverFilters: receiverFilters,
        isReceiverNot: isReceiverNot,
        ipFilters: ipFilters,
        timeStartUs: timeStartUs,
        timeEndUs: timeEndUs,
      );

  Map<String, int> getTopReceivers({
    int limit = 15,
    Set<TriageStatus> triageStatuses = const {
      TriageStatus.expected,
      TriageStatus.unclassified,
      TriageStatus.unexpected,
    },
    bool isTriageNot = false,
    bool silenceLanChatter = false,
    String sourceSearch = '',
    bool isSourceSearchNot = false,
    Set<String> protocolPills = const {},
    bool isProtocolNot = false,
    Set<String> senderFilters = const {},
    bool isSenderNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
  }) =>
      _dbService.queryTopReceivers(
        limit: limit,
        triageStatuses: triageStatuses,
        isTriageNot: isTriageNot,
        silenceLanChatter: silenceLanChatter,
        sourceSearch: sourceSearch,
        isSourceSearchNot: isSourceSearchNot,
        protocolPills: protocolPills,
        isProtocolNot: isProtocolNot,
        senderFilters: senderFilters,
        isSenderNot: isSenderNot,
        ipFilters: ipFilters,
        timeStartUs: timeStartUs,
        timeEndUs: timeEndUs,
      );

  int countPacketsForEndpoint({
    required String ip,
    int? port,
    required bool isSender,
    Set<TriageStatus> triageStatuses = const {
      TriageStatus.expected,
      TriageStatus.unclassified,
      TriageStatus.unexpected,
    },
    bool isTriageNot = false,
    bool silenceLanChatter = false,
    String sourceSearch = '',
    bool isSourceSearchNot = false,
    String destSearch = '',
    bool isDestSearchNot = false,
    Set<String> protocolPills = const {},
    bool isProtocolNot = false,
    Set<String> senderFilters = const {},
    bool isSenderNot = false,
    Set<String> receiverFilters = const {},
    bool isReceiverNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
  }) =>
      _dbService.countPacketsForEndpoint(
        ip: ip,
        port: port,
        isSender: isSender,
        triageStatuses: triageStatuses,
        isTriageNot: isTriageNot,
        silenceLanChatter: silenceLanChatter,
        sourceSearch: sourceSearch,
        isSourceSearchNot: isSourceSearchNot,
        destSearch: destSearch,
        isDestSearchNot: isDestSearchNot,
        protocolPills: protocolPills,
        isProtocolNot: isProtocolNot,
        senderFilters: senderFilters,
        isSenderNot: isSenderNot,
        receiverFilters: receiverFilters,
        isReceiverNot: isReceiverNot,
        ipFilters: ipFilters,
        timeStartUs: timeStartUs,
        timeEndUs: timeEndUs,
      );

  Map<String, int> countPacketsForEndpoints({
    required Iterable<String> endpointKeys,
    required bool isSender,
    Set<TriageStatus> triageStatuses = const {
      TriageStatus.expected,
      TriageStatus.unclassified,
      TriageStatus.unexpected,
    },
    bool isTriageNot = false,
    bool silenceLanChatter = false,
    String sourceSearch = '',
    bool isSourceSearchNot = false,
    String destSearch = '',
    bool isDestSearchNot = false,
    Set<String> protocolPills = const {},
    bool isProtocolNot = false,
    Set<String> senderFilters = const {},
    bool isSenderNot = false,
    Set<String> receiverFilters = const {},
    bool isReceiverNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
  }) =>
      _dbService.countPacketsForEndpoints(
        endpointKeys: endpointKeys,
        isSender: isSender,
        triageStatuses: triageStatuses,
        isTriageNot: isTriageNot,
        silenceLanChatter: silenceLanChatter,
        sourceSearch: sourceSearch,
        isSourceSearchNot: isSourceSearchNot,
        destSearch: destSearch,
        isDestSearchNot: isDestSearchNot,
        protocolPills: protocolPills,
        isProtocolNot: isProtocolNot,
        senderFilters: senderFilters,
        isSenderNot: isSenderNot,
        receiverFilters: receiverFilters,
        isReceiverNot: isReceiverNot,
        ipFilters: ipFilters,
        timeStartUs: timeStartUs,
        timeEndUs: timeEndUs,
      );

  /// Loads a demo PCAP entirely in memory for instant inspection and tests.
  void loadDemoCapture() {
    final bytes = DemoPcapGenerator.generateClassicPcap();
    loadFromBytes(bytes, 'demo_capture.pcap');
  }

  /// Clears the currently loaded capture and resets the in-memory database.
  void clearCapture() {
    _loadedFilePath = null;
    _inMemoryBuffer = null;
    _resetDatabase();
  }

  /// Ingests a PCAP or PCAPNG buffer directly from memory.
  void loadFromBytes(Uint8List bytes, [String filename = 'capture.pcap']) {
    _inMemoryBuffer = bytes;
    _loadedFilePath = filename;

    _resetDatabase();

    final rawPackets = PcapBinaryReader.parseBytes(bytes);
    _processRawPackets(rawPackets);
  }

  /// Ingests a PCAP or PCAPNG file from disk synchronously.
  void loadFromFile(File file) {
    _loadedFilePath = file.path;
    _inMemoryBuffer = null;

    _resetDatabase();

    final rawPackets = PcapBinaryReader.parseFile(file);
    _processRawPackets(rawPackets);
  }

  /// Streams a potentially large PCAP or PCAPNG [file] from disk in constant
  /// memory via [PcapBinaryReader.readFile], inserting packets in batches.
  Future<void> loadFromFileStreaming(
    File file, {
    PcapDesyncCallback? onDesync,
    int batchSize = 2000,
  }) async {
    _loadedFilePath = file.path;
    _inMemoryBuffer = null;

    _resetDatabase();

    String? desyncReason;
    final batch = <PacketRecord>[];
    int? lastTimestampUs;
    final lastFlowTsMap = <int, int>{};

    await for (final raw in PcapBinaryReader.readFile(
      file,
      onDesync: (reason, offset) {
        desyncReason = reason;
        onDesync?.call(reason, offset);
      },
    )) {
      lastTimestampUs ??= raw.timestampUs;
      final globalDeltaUs = raw.timestampUs - lastTimestampUs;
      lastTimestampUs = raw.timestampUs;

      batch.add(_buildPacketRecord(raw, globalDeltaUs, lastFlowTsMap));
      if (batch.length >= batchSize) {
        _dbService.insertPacketsBatch(batch);
        batch.clear();
      }
    }

    if (desyncReason != null) {
      throw FormatException(
        'PCAP/PCAPNG stream desync (${file.path}): $desyncReason',
      );
    }

    if (batch.isNotEmpty) {
      _dbService.insertPacketsBatch(batch);
    }
    _dbService.buildFlowsAndBuckets();
  }

  void _resetDatabase() {
    _dbService.close();
    _dbService = PacketDatabaseService();
  }

  PacketRecord _buildPacketRecord(
    RawCapturedPacket raw,
    int globalDeltaUs,
    Map<int, int> lastFlowTsMap,
  ) {
    final info = PacketDissector.dissect(
      rawPacket: raw,
      customRules: _customRules,
    );

    final prevFlowTs = lastFlowTsMap[info.flowHash];
    final int streamDeltaUs = (prevFlowTs != null) ? (raw.timestampUs - prevFlowTs) : 0;
    lastFlowTsMap[info.flowHash] = raw.timestampUs;

    final triageStatus = _baselineProfile.evaluateTriage(
      srcIp: info.srcIp,
      dstIp: info.dstIp,
      detectedProtocol: info.detectedProtocol,
      isLanNoise: info.isLanNoise,
      defaultRuleStatus: info.customDefaultTriageStatus ?? TriageStatus.unclassified,
    );

    return PacketRecord(
      packetNo: raw.packetNo,
      timestampUs: raw.timestampUs,
      globalDeltaUs: globalDeltaUs >= 0 ? globalDeltaUs : 0,
      streamDeltaUs: streamDeltaUs >= 0 ? streamDeltaUs : 0,
      flowHash: info.flowHash,
      ethType: info.ethType,
      srcIp: info.srcIp,
      dstIp: info.dstIp,
      ipProto: info.ipProto,
      srcPort: info.srcPort,
      dstPort: info.dstPort,
      detectedProtocol: info.detectedProtocol,
      capturedLength: raw.capturedLength,
      originalLength: raw.originalLength,
      fileByteOffset: raw.fileByteOffset,
      payloadFileOffset: raw.fileByteOffset + info.payloadOffsetInPacket,
      payloadLength: info.payloadLength,
      payloadPreview: info.payloadPreview,
      summary: info.summary,
      triageStatus: triageStatus,
      isLanNoise: info.isLanNoise,
      customProtocolId: info.customProtocolId,
      customFields: info.customFields,
      baseProtocol: info.baseProtocol,
      baseSummary: info.baseSummary,
    );
  }

  void _processRawPackets(List<RawCapturedPacket> rawPackets) {
    if (rawPackets.isEmpty) return;

    final records = <PacketRecord>[];
    int lastTimestampUs = rawPackets.first.timestampUs;
    final lastFlowTsMap = <int, int>{};

    for (final raw in rawPackets) {
      final globalDeltaUs = raw.timestampUs - lastTimestampUs;
      lastTimestampUs = raw.timestampUs;
      records.add(_buildPacketRecord(raw, globalDeltaUs, lastFlowTsMap));
    }

    _dbService.insertPacketsBatch(records);
    _dbService.buildFlowsAndBuckets();
  }

  /// Reads the raw frame bytes or L4 payload bytes for a specific packet on demand.
  Uint8List readRawPacketBytes(PacketRecord packet, {bool payloadOnly = false}) {
    final int offset = payloadOnly ? packet.payloadFileOffset : packet.fileByteOffset;
    final int length = payloadOnly ? packet.payloadLength : packet.capturedLength;
    if (offset < 0 || length <= 0) {
      return Uint8List(0);
    }

    if (_inMemoryBuffer != null) {
      final buf = _inMemoryBuffer!;
      if (offset >= buf.length) return Uint8List(0);
      final readLen = (offset + length <= buf.length) ? length : (buf.length - offset);
      return buf.sublist(offset, offset + readLen);
    }

    final filePath = _loadedFilePath;
    if (filePath == null) {
      return Uint8List(0);
    }
    final file = File(filePath);
    if (!file.existsSync()) {
      return Uint8List(0);
    }

    final raf = file.openSync(mode: FileMode.read);
    try {
      final fileLen = raf.lengthSync();
      if (offset >= fileLen) return Uint8List(0);
      final readLen = (offset + length <= fileLen) ? length : (fileLen - offset);
      raf.setPositionSync(offset);
      return raf.readSync(readLen);
    } finally {
      raf.closeSync();
    }
  }

  /// Adds a new custom protocol rule, immediately re-labeling matching packets in SQLite!
  int addCustomProtocol(CustomProtocolRule rule) {
    _customRules = [
      ..._customRules.where((r) => r.id != rule.id),
      rule,
    ];
    _storageService.saveCustomProtocols(_customRules);
    return _dbService.relabelAllCustomProtocols(
      _customRules,
      baselineProfile: _baselineProfile,
    );
  }

  /// Deletes a custom protocol rule and retroactively re-evaluates remaining rules.
  /// Built-in protocol definitions cannot be deleted.
  int deleteCustomProtocol(String ruleId) {
    if (_customRules.any((r) => r.id == ruleId && r.isBuiltIn)) {
      return 0;
    }
    _customRules = _customRules.where((r) => r.id != ruleId).toList();
    _storageService.saveCustomProtocols(_customRules);
    return _dbService.relabelAllCustomProtocols(
      _customRules,
      baselineProfile: _baselineProfile,
    );
  }

  /// Bulk updates all custom protocol rules.
  int updateCustomProtocols(List<CustomProtocolRule> rules) {
    _customRules = List.from(rules);
    _storageService.saveCustomProtocols(_customRules);
    return _dbService.relabelAllCustomProtocols(
      _customRules,
      baselineProfile: _baselineProfile,
    );
  }

  void updateBaselineProfile(BaselineProfile profile) {
    _baselineProfile = profile;
    _storageService.saveBaselineProfile(profile);
    _dbService.reclassifyWithBaseline(profile, _customRules);
  }

  void setPacketTriage(int packetNo, TriageStatus status) {
    _dbService.updatePacketTriage(packetNo, status);
  }

  List<PacketRecord> queryPackets({
    int offset = 0,
    int limit = 100,
    Set<TriageStatus> triageStatuses = const {
      TriageStatus.expected,
      TriageStatus.unclassified,
      TriageStatus.unexpected,
    },
    bool isTriageNot = false,
    bool silenceLanChatter = true,
    String sourceSearch = '',
    bool isSourceSearchNot = false,
    String destSearch = '',
    bool isDestSearchNot = false,
    Set<String> protocolPills = const {},
    bool isProtocolNot = false,
    Set<String> senderFilters = const {},
    bool isSenderNot = false,
    Set<String> receiverFilters = const {},
    bool isReceiverNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
    String sortColumn = 'packet_no',
    bool sortAscending = true,
  }) {
    return _dbService.queryPackets(
      offset: offset,
      limit: limit,
      triageStatuses: triageStatuses,
      isTriageNot: isTriageNot,
      silenceLanChatter: silenceLanChatter,
      sourceSearch: sourceSearch,
      isSourceSearchNot: isSourceSearchNot,
      destSearch: destSearch,
      isDestSearchNot: isDestSearchNot,
      protocolPills: protocolPills,
      isProtocolNot: isProtocolNot,
      senderFilters: senderFilters,
      isSenderNot: isSenderNot,
      receiverFilters: receiverFilters,
      isReceiverNot: isReceiverNot,
      ipFilters: ipFilters,
      timeStartUs: timeStartUs,
      timeEndUs: timeEndUs,
      sortColumn: sortColumn,
      sortAscending: sortAscending,
    );
  }

  int getPacketCount({
    Set<TriageStatus> triageStatuses = const {
      TriageStatus.expected,
      TriageStatus.unclassified,
      TriageStatus.unexpected,
    },
    bool isTriageNot = false,
    bool silenceLanChatter = true,
    String sourceSearch = '',
    bool isSourceSearchNot = false,
    String destSearch = '',
    bool isDestSearchNot = false,
    Set<String> protocolPills = const {},
    bool isProtocolNot = false,
    Set<String> senderFilters = const {},
    bool isSenderNot = false,
    Set<String> receiverFilters = const {},
    bool isReceiverNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
  }) {
    return _dbService.getPacketCount(
      triageStatuses: triageStatuses,
      isTriageNot: isTriageNot,
      silenceLanChatter: silenceLanChatter,
      sourceSearch: sourceSearch,
      isSourceSearchNot: isSourceSearchNot,
      destSearch: destSearch,
      isDestSearchNot: isDestSearchNot,
      protocolPills: protocolPills,
      isProtocolNot: isProtocolNot,
      senderFilters: senderFilters,
      isSenderNot: isSenderNot,
      receiverFilters: receiverFilters,
      isReceiverNot: isReceiverNot,
      ipFilters: ipFilters,
      timeStartUs: timeStartUs,
      timeEndUs: timeEndUs,
    );
  }

  List<TimelineBucket> getTimelineBuckets() => _dbService.queryTimelineBuckets();

  Map<int, double> getPortBandwidth({int limit = 10}) => _dbService.queryPortBandwidth(limit: limit);

  double getCaptureBandwidthBps() => _dbService.queryCaptureBandwidthBps();

  Map<String, int> getProtocolCounts({
    Set<TriageStatus> triageStatuses = const {
      TriageStatus.expected,
      TriageStatus.unclassified,
      TriageStatus.unexpected,
    },
    bool isTriageNot = false,
    bool silenceLanChatter = false,
    String sourceSearch = '',
    bool isSourceSearchNot = false,
    String destSearch = '',
    bool isDestSearchNot = false,
    Set<String> senderFilters = const {},
    bool isSenderNot = false,
    Set<String> receiverFilters = const {},
    bool isReceiverNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
  }) =>
      _dbService.queryProtocolCounts(
        triageStatuses: triageStatuses,
        isTriageNot: isTriageNot,
        silenceLanChatter: silenceLanChatter,
        sourceSearch: sourceSearch,
        isSourceSearchNot: isSourceSearchNot,
        destSearch: destSearch,
        isDestSearchNot: isDestSearchNot,
        senderFilters: senderFilters,
        isSenderNot: isSenderNot,
        receiverFilters: receiverFilters,
        isReceiverNot: isReceiverNot,
        ipFilters: ipFilters,
        timeStartUs: timeStartUs,
        timeEndUs: timeEndUs,
      );

  Map<TriageStatus, int> getTriageCounts({
    bool silenceLanChatter = false,
    String sourceSearch = '',
    bool isSourceSearchNot = false,
    String destSearch = '',
    bool isDestSearchNot = false,
    Set<String> protocolPills = const {},
    bool isProtocolNot = false,
    Set<String> senderFilters = const {},
    bool isSenderNot = false,
    Set<String> receiverFilters = const {},
    bool isReceiverNot = false,
    Set<String> ipFilters = const {},
    int? timeStartUs,
    int? timeEndUs,
  }) =>
      _dbService.queryTriageCounts(
        silenceLanChatter: silenceLanChatter,
        sourceSearch: sourceSearch,
        isSourceSearchNot: isSourceSearchNot,
        destSearch: destSearch,
        isDestSearchNot: isDestSearchNot,
        protocolPills: protocolPills,
        isProtocolNot: isProtocolNot,
        senderFilters: senderFilters,
        isSenderNot: isSenderNot,
        receiverFilters: receiverFilters,
        isReceiverNot: isReceiverNot,
        ipFilters: ipFilters,
        timeStartUs: timeStartUs,
        timeEndUs: timeEndUs,
      );

  List<FlowSummary> getFlows({int limit = 100}) => _dbService.queryFlows(limit: limit);

  List<Map<String, dynamic>> getTopTalkers({
    required String metric,
    required int limit,
    bool onlyUnexpected = false,
  }) {
    return _dbService.queryTopTalkers(
      metric: metric,
      limit: limit,
      onlyUnexpected: onlyUnexpected,
    );
  }

  List<PacketRecord> getTimingAnomalies({
    required bool isBurst,
    required int thresholdUs,
    int limit = 20,
  }) {
    return _dbService.queryTimingAnomalies(
      isBurst: isBurst,
      thresholdUs: thresholdUs,
      limit: limit,
    );
  }

  void dispose() {
    _dbService.close();
  }
}
