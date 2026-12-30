import 'dart:io';

import 'package:packet_scout/cli/packet_scout_cli_runner.dart';

Future<void> main(List<String> args) async {
  final runner = PacketScoutCliRunner();
  runner.installSignalHandlers();
  try {
    exitCode = await runner.run(args);
  } finally {
    await runner.disposeSignalHandlers();
  }
}
