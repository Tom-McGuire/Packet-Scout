import 'package:flutter_test/flutter_test.dart';
import 'package:packet_scout/data/services/ai/ai_pii_sanitizer.dart';

void main() {
  group('AiPiiSanitizer', () {
    test('masks colon, hyphen, and mixed-case MAC addresses consistently and restores them', () {
      final sanitizer = AiPiiSanitizer();

      const input =
          'Source AA:BB:CC:DD:EE:FF talked to 00-11-22-33-44-55 and again aa:bb:cc:dd:ee:ff and aa-bb-cc-dd-ee-ff.';
      final sanitized = sanitizer.sanitize(input);

      expect(sanitized, equals('Source MAC_001 talked to MAC_002 and again MAC_001 and MAC_001.'));
      expect(sanitized, isNot(contains('AA:BB:CC:DD:EE:FF')));
      expect(sanitized, isNot(contains('00-11-22-33-44-55')));

      final restored = sanitizer.restore('Device MAC_001 sent ARP replies to MAC_002.');
      expect(restored, equals('Device AA:BB:CC:DD:EE:FF sent ARP replies to 00-11-22-33-44-55.'));
    });

    test('preserves OUI vendor prefix when preserveMacOui is true', () {
      final sanitizer = AiPiiSanitizer(
        config: const AiPrivacyConfig(preserveMacOui: true),
      );

      const input = 'NIC1 00:1A:2B:3C:4D:5E and NIC2 00:1a:2b:99:88:77 and NIC3 AA-BB-CC-11-22-33';
      final sanitized = sanitizer.sanitize(input);

      expect(
        sanitized,
        equals('NIC1 00:1a:2b:00:00:01 and NIC2 00:1a:2b:00:00:02 and NIC3 aa:bb:cc:00:00:03'),
      );

      final restored = sanitizer.restore(
        'Check 00:1a:2b:00:00:01 and aa:bb:cc:00:00:03',
      );
      expect(restored, equals('Check 00:1A:2B:3C:4D:5E and AA-BB-CC-11-22-33'));
    });

    test('preserves broadcast and multicast MAC addresses unmasked', () {
      final sanitizer = AiPiiSanitizer();

      const input =
          'Broadcast ff:ff:ff:ff:ff:ff FF-FF-FF-FF-FF-FF, IPv4 mcast 01:00:5e:00:00:fb, IPv6 mcast 33:33:00:00:00:01, unicast 02:42:ac:11:00:02';
      final sanitized = sanitizer.sanitize(input);

      expect(sanitized, contains('ff:ff:ff:ff:ff:ff'));
      expect(sanitized, contains('FF-FF-FF-FF-FF-FF'));
      expect(sanitized, contains('01:00:5e:00:00:fb'));
      expect(sanitized, contains('33:33:00:00:00:01'));
      expect(sanitized, contains('MAC_001'));
      expect(sanitized, isNot(contains('02:42:ac:11:00:02')));
    });

    test('masks IPv4 addresses while skipping broadcast, multicast, loopback, and unspecified', () {
      final sanitizer = AiPiiSanitizer();

      const input =
          'Host 192.168.1.10 -> 10.0.0.55 | skip 255.255.255.255, 224.0.0.251, 239.255.0.1, 127.0.0.1, 127.0.1.5, 0.0.0.0 | repeat 192.168.1.10';
      final sanitized = sanitizer.sanitize(input);

      expect(sanitized, contains('Host IP_001 -> IP_002'));
      expect(sanitized, contains('repeat IP_001'));
      expect(sanitized, isNot(contains('192.168.1.10')));
      expect(sanitized, isNot(contains('10.0.0.55')));
      expect(sanitized, contains('255.255.255.255'));
      expect(sanitized, contains('224.0.0.251'));
      expect(sanitized, contains('239.255.0.1'));
      expect(sanitized, contains('127.0.0.1'));
      expect(sanitized, contains('127.0.1.5'));
      expect(sanitized, contains('0.0.0.0'));

      final restored = sanitizer.restore('Top talker is IP_001 communicating with IP_002.');
      expect(restored, equals('Top talker is 192.168.1.10 communicating with 10.0.0.55.'));
    });

    test('restores 12+ IPv4 tokens without prefix collisions', () {
      final sanitizer = AiPiiSanitizer();
      final ips = List.generate(12, (i) => '10.20.30.${i + 1}');
      final input = ips.join(' ');
      final sanitized = sanitizer.sanitize(input);

      expect(sanitized, contains('IP_001'));
      expect(sanitized, contains('IP_010'));
      expect(sanitized, contains('IP_012'));
      for (final ip in ips) {
        expect(sanitized, isNot(contains(ip)));
      }

      final restored = sanitizer.restore(sanitized);
      expect(restored, equals(input));
    });

    test('masks IPv6 addresses while skipping multicast, loopback, and unspecified', () {
      final sanitizer = AiPiiSanitizer();

      const input =
          'Client 2001:db8::1 contacted 2001:0db8:85a3:0000:0000:8a2e:0370:7334 and 2001:DB8::1; '
          'keep ff02::1, ::1, and :: untouched.';
      final sanitized = sanitizer.sanitize(input);

      expect(sanitized, contains('Client IPV6_001 contacted IPV6_002 and IPV6_001;'));
      expect(sanitized, contains('keep ff02::1, ::1, and :: untouched.'));
      expect(sanitized, isNot(contains('2001:db8::1')));
      expect(sanitized, isNot(contains('8a2e:0370:7334')));

      final restored = sanitizer.restore('Flow between IPV6_001 and IPV6_002');
      expect(
        restored,
        equals('Flow between 2001:db8::1 and 2001:0db8:85a3:0000:0000:8a2e:0370:7334'),
      );
    });

    test('does not match timestamps as MAC or IPv6 addresses', () {
      final sanitizer = AiPiiSanitizer();

      const input = 'Packet captured at 12:34:56 and burst ended at 09:05:12.789 UTC.';
      final sanitized = sanitizer.sanitize(input);

      expect(sanitized, equals(input));
    });

    test('masks Unix and Windows local file paths and restores them', () {
      final sanitizer = AiPiiSanitizer();

      const input =
          'Loaded /home/alice/captures/prod.pcap, /Users/bob/Desktop/trace.pcapng, '
          '/tmp/scratch.pcap, /var/log/net.log, and C:\\Users\\charlie\\Documents\\site.pcap.';
      final sanitized = sanitizer.sanitize(input);

      expect(
        sanitized,
        equals(
          'Loaded <local_path_01>, <local_path_02>, <local_path_03>, <local_path_04>, and <local_path_05>.',
        ),
      );
      expect(sanitized, isNot(contains('alice')));
      expect(sanitized, isNot(contains('bob')));
      expect(sanitized, isNot(contains('charlie')));

      final restored = sanitizer.restore(sanitized);
      expect(restored, equals(input));
    });

    test('respects AiPrivacyConfig toggles and resetSession clears state', () {
      final disabled = AiPiiSanitizer(config: const AiPrivacyConfig(enabled: false));
      expect(disabled.sanitize('192.168.1.10 aa:bb:cc:dd:ee:ff /tmp/a.pcap'),
          equals('192.168.1.10 aa:bb:cc:dd:ee:ff /tmp/a.pcap'));

      final ipOnly = AiPiiSanitizer(
        config: const AiPrivacyConfig(
          maskMacAddresses: false,
          maskIpAddresses: true,
          maskFilePaths: false,
        ),
      );
      expect(
        ipOnly.sanitize('192.168.1.10 aa:bb:cc:dd:ee:ff /tmp/a.pcap'),
        equals('IP_001 aa:bb:cc:dd:ee:ff /tmp/a.pcap'),
      );

      ipOnly.resetSession();
      expect(ipOnly.tokenToRealMap, isEmpty);
      expect(ipOnly.sanitize('10.0.0.1'), equals('IP_001'));
    });
  });
}
