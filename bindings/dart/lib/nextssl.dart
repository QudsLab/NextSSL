/// NextSSL (Next Superset Security Library) for Dart: an open, programmable archive of cryptographic algorithms,
/// post-quantum first.
///
/// Early development: not audited, not for production.
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'src/abi.g.dart';
import 'src/native.dart';

const int _errBadOutputLen = 10;

/// A session step consumes its handle on the C side: 1 MiB up front, never retried.
const int _sessionOutCap = 1 << 20;
const Set<String> _noRetry = {'root_pake_start', 'root_pake_step', 'root_threshold_start', 'root_threshold_step'};

final class _In extends Struct {
  external Pointer<Uint8> ptr;
  @Size()
  external int len;
}

final class _Out extends Struct {
  external Pointer<Uint8> ptr;
  @Size()
  external int cap;
  @Size()
  external int len;
}

/// A non-zero return code of a NextSSL call.
class NextSslException implements Exception {
  /// The NextSSL return code.
  final int code;

  /// The text of the library for [code].
  final String message;

  /// Creates the exception for a return code.
  NextSslException(this.code, this.message);

  @override
  String toString() => 'nextssl error $code: $message';
}

/// A loaded NextSSL library.
///
/// ```dart
/// final n = await NextSsl.load();
/// final digest = n.hash('sha3-256', utf8.encode('abc'));
/// final [pk, sk] = n.call('kem_keygen', ['ml-kem-768', null]);
/// ```
class NextSsl {
  final DynamicLibrary _lib;

  NextSsl._(this._lib);

  /// The NextSSL release of this package.
  static String get version => abiVersion;

  static Future<NextSsl>? _main;
  static Future<NextSsl>? _copyleft;

  /// The main library of the release, downloaded and checked on first use. The environment variable
  /// `NEXTSSL_LIBRARY` overrides it, `NEXTSSL_CACHE` moves the cache.
  static Future<NextSsl> load() => _main ??= _open(false).onError<Object>((e, s) {
        _main = null;
        return Future.error(e, s);
      });

  /// The library that also holds the GPL/LGPL algorithms.
  static Future<NextSsl> loadCopyleft() => _copyleft ??= _open(true).onError<Object>((e, s) {
        _copyleft = null;
        return Future.error(e, s);
      });

  static Future<NextSsl> _open(bool copyleft) async => NextSsl._(DynamicLibrary.open(await libraryPath(copyleft)));

  /// Digest of [data] with a safe/standard hash algorithm.
  Uint8List hash(String alg, List<int> data) => call('hash_with', [alg, null, data]).first as Uint8List;

  /// Every algorithm of this library, or those of one [kind].
  List<Map<String, dynamic>> algorithms([String? kind]) {
    final text = utf8.decode(call('algorithms_json', [kind]).first as Uint8List);
    return ((jsonDecode(text) as Map<String, dynamic>)['algorithms'] as List).cast<Map<String, dynamic>>();
  }

  /// Calls the C function `nextssl_<name>` with the inputs in signature order: String (or null) for
  /// `const char *`, `List<int>` for bytes, int for scalars. Returns the outputs in signature order
  /// ([Uint8List] for buffers, int for out-values).
  List<Object> call(String name, List<Object?> args) {
    final codes = abiSignatures[name];
    if (codes == null) {
      throw ArgumentError.value(name, 'name', 'nextssl: unknown function');
    }
    final inputs = codes.where((c) => !_isOutput(c)).length;
    if (args.length != inputs) {
      throw ArgumentError('nextssl_$name: ${args.length} argument(s) given, $inputs expected');
    }
    List<int>? caps;
    while (true) {
      final memory = _Memory();
      try {
        final outs = <(String, Pointer<Void>, Pointer<Uint8>)>[];
        final rc = _attempt(name, codes, args, caps, memory, outs);
        if (name == 'abi_version') {
          return [rc];
        }
        if (rc == 0) {
          return [for (final o in outs) _result(o)];
        }
        if (rc != _errBadOutputLen || caps != null || _noRetry.contains(name)) {
          throw NextSslException(rc, _message(rc));
        }
        caps = [
          for (final (code, ptr, _) in outs)
            if (code == 'O') _larger(ptr.cast<_Out>().ref)
        ];
      } finally {
        memory.release();
      }
    }
  }

  static int _larger(_Out o) => o.len > o.cap ? o.len : o.cap;

  static bool _isOutput(String code) => code == 'O' || code == 'P64' || code == 'P32' || code == 'PZ';

  int _attempt(String name, List<String> codes, List<Object?> args, List<int>? caps, _Memory memory,
      List<(String, Pointer<Void>, Pointer<Uint8>)> outs) {
    final argv = <int>[];
    var next = 0;
    var buffers = 0;
    for (final code in codes) {
      switch (code) {
        case 'O':
          final cap = caps != null
              ? caps[buffers]
              : _noRetry.contains(name)
                  ? _sessionOutCap
                  : 4096;
          buffers++;
          final buf = memory.bytes(cap);
          final out = memory.bytes(sizeOf<_Out>()).cast<_Out>();
          out.ref
            ..ptr = buf
            ..cap = cap
            ..len = 0;
          outs.add((code, out.cast(), buf));
          argv.add(out.address);
        case 'P64' || 'P32' || 'PZ':
          final p = memory.bytes(8);
          outs.add((code, p.cast(), nullptr));
          argv.add(p.address);
        case 'S':
          argv.add(_string(name, args[next++], memory));
        case 'I':
          argv.add(_input(name, args[next++], memory));
        default:
          argv.add(_scalar(name, args[next++], code));
      }
    }
    return abiInvoke(_lib, 'nextssl_$name', codes.map((c) => abiClass[c]!).join(), argv);
  }

  static int _string(String name, Object? value, _Memory memory) {
    if (value == null) {
      return 0;
    }
    if (value is! String) {
      throw ArgumentError('nextssl_$name: String or null expected, got ${value.runtimeType}');
    }
    final text = utf8.encode(value);
    if (text.contains(0)) {
      throw ArgumentError('nextssl_$name: a string argument contains a NUL character');
    }
    final p = memory.bytes(text.length + 1);
    p.asTypedList(text.length + 1).setAll(0, text);
    return p.address;
  }

  static int _input(String name, Object? value, _Memory memory) {
    if (value != null && value is! List<int>) {
      throw ArgumentError('nextssl_$name: List<int> expected, got ${value.runtimeType}');
    }
    final data = value == null ? const <int>[] : value as List<int>;
    if (data is! Uint8List && data.any((b) => b < 0 || b > 255)) {
      throw ArgumentError('nextssl_$name: a byte input holds a value outside 0..255');
    }
    final p = memory.bytes(sizeOf<_In>()).cast<_In>();
    if (data.isNotEmpty) {
      final buf = memory.bytes(data.length);
      buf.asTypedList(data.length).setAll(0, data);
      p.ref.ptr = buf;
    }
    p.ref.len = data.length;
    return p.address;
  }

  static int _scalar(String name, Object? value, String code) {
    if (value is! int) {
      throw ArgumentError('nextssl_$name: int expected, got ${value.runtimeType}');
    }
    // U64 is passed as it is: a handle above 2^63 is a negative int in Dart.
    final ok = switch (code) {
      'U32' => value >= 0 && value <= 0xffffffff,
      'U16' => value >= 0 && value <= 0xffff,
      'Z' => value >= 0,
      _ => true,
    };
    if (!ok) {
      throw RangeError('nextssl_$name: $value is out of range');
    }
    return value;
  }

  static Object _result((String, Pointer<Void>, Pointer<Uint8>) o) {
    final (code, ptr, buf) = o;
    return switch (code) {
      'O' => Uint8List.fromList(buf.asTypedList(ptr.cast<_Out>().ref.len)),
      'P32' => ptr.cast<Uint32>().value,
      _ => ptr.cast<Uint64>().value,
    };
  }

  String _message(int rc) {
    final f = _lib.lookupFunction<Pointer<Utf8> Function(Int32), Pointer<Utf8> Function(int)>('nextssl_error_message');
    final p = f(rc);
    return p == nullptr ? 'unknown' : p.toDartString();
  }
}

/// Native memory of one call; wiped before it is released, because it can hold secrets.
class _Memory {
  final List<(Pointer<Uint8>, int)> _all = [];

  Pointer<Uint8> bytes(int size) {
    final n = size < 1 ? 1 : size;
    final p = calloc<Uint8>(n);
    _all.add((p, n));
    return p;
  }

  void release() {
    for (final (p, n) in _all) {
      p.asTypedList(n).fillRange(0, n, 0);
      calloc.free(p);
    }
    _all.clear();
  }
}
