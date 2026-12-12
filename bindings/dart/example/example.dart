// Smoke test and example: dart run example/example.dart
import 'dart:convert';
import 'dart:typed_data';

import 'package:nextssl/nextssl.dart';

String hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void check(bool ok, String what) {
  if (!ok) {
    throw StateError(what);
  }
}

bool fails<E>(void Function() f) {
  try {
    f();
  } catch (e) {
    return e is E;
  }
  return false;
}

Future<void> main() async {
  final n = await NextSsl.load();
  check(hex(n.hash('sha3-256', utf8.encode('abc'))) == '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532', 'sha3-256');
  final keys = n.call('kem_keygen', ['ml-kem-768', null]);
  final enc = n.call('kem_encaps', ['ml-kem-768', null, keys[0]]);
  final dec = n.call('kem_decaps', ['ml-kem-768', null, keys[1], enc[0]]);
  check(hex(enc[1] as Uint8List) == hex(dec[0] as Uint8List), 'ml-kem-768');
  final x = n.call('xof', ['shake256', null, Uint8List(0), 5000]).first as Uint8List;
  check(x.length == 5000 && hex(x).startsWith('46b9dd2b0ba88d13233b3feb743eeb24'), 'shake256');
  check(fails<NextSslException>(() => n.hash('no-such-algorithm', [])), 'no error');
  check(fails<ArgumentError>(() => n.hash('sha3-256\u0000x', [])), 'NUL accepted');
  check(fails<ArgumentError>(() => n.call('hash_with', ['sha3-256'])), 'missing argument accepted');
  print('dart ok: ${NextSsl.version} ${(keys[0] as Uint8List).length} ${n.algorithms().length} algorithms');
}
