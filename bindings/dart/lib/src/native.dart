/// Finds the native library of this release, downloading and checking it on first use.
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'abi.g.dart';

const _platforms = {
  Abi.linuxX64: ('linux-x64', 'libnextssl_ffi.so'),
  Abi.linuxArm64: ('linux-arm64', 'libnextssl_ffi.so'),
  Abi.windowsX64: ('windows-x64', 'nextssl_ffi.dll'),
  Abi.windowsArm64: ('windows-arm64', 'nextssl_ffi.dll'),
  Abi.macosArm64: ('macos-arm64', 'libnextssl_ffi.dylib'),
};

String? _env(String name) {
  final v = Platform.environment[name];
  return v == null || v.isEmpty ? null : v;
}

String _cacheDir() {
  final own = _env('NEXTSSL_CACHE');
  if (own != null) {
    return own;
  }
  final base = Platform.isWindows
      ? _env('LOCALAPPDATA')
      : Platform.isMacOS
          ? _join(_env('HOME'), 'Library/Caches')
          : _env('XDG_CACHE_HOME') ?? _join(_env('HOME'), '.cache');
  if (base == null) {
    throw StateError('nextssl: no cache directory: set NEXTSSL_CACHE');
  }
  return '$base/nextssl';
}

String? _join(String? dir, String name) => dir == null ? null : '$dir/$name';

/// Path of the native library.
Future<String> libraryPath(bool copyleft) async {
  final own = _env('NEXTSSL_LIBRARY');
  if (own != null) {
    return own;
  }
  final platform = _platforms[Abi.current()];
  if (platform == null) {
    throw UnsupportedError('nextssl $abiVersion: no prebuilt library for ${Abi.current()}');
  }
  final (name, lib) = platform;
  final key = copyleft ? '$name-copyleft' : name;
  final dest = Directory('${_cacheDir()}/$abiVersion/$key').absolute;
  if (!File('${dest.path}/VERIFIED').existsSync()) {
    await _fetch(key, lib, dest);
  }
  return '${dest.path}/$lib';
}

Future<void> _fetch(String key, String lib, Directory dest) async {
  final archive = 'nextssl-$abiVersion-$key.tar.gz';
  await dest.create(recursive: true);
  final tmp = File('${dest.path}/download-$pid.tar.gz');
  final http = HttpClient()..userAgent = 'nextssl-dart/$abiVersion';
  try {
    final sums = await utf8.decodeStream(await _get(http, 'SHA256SUMS'));
    String? want;
    for (final line in const LineSplitter().convert(sums)) {
      final f = line.trim().split(RegExp(r'\s+'));
      if (f.length == 2 && (f[1] == archive || f[1] == '*$archive')) {
        want = f[0];
      }
    }
    if (want == null) {
      throw StateError("nextssl: $archive is not in the release's SHA256SUMS");
    }
    await (await _get(http, archive)).pipe(tmp.openWrite());
    final got = (await sha256.bind(tmp.openRead()).first).toString();
    if (got != want) {
      throw StateError('nextssl: $archive has SHA-256 $got, expected $want');
    }
    if (!await _unpack(tmp, dest, lib)) {
      throw StateError('nextssl: $archive holds no $lib');
    }
    await File('${dest.path}/VERIFIED').writeAsString('$want\n', flush: true);
  } finally {
    http.close();
    if (tmp.existsSync()) {
      tmp.deleteSync();
    }
  }
}

Future<HttpClientResponse> _get(HttpClient http, String file) async {
  final url = Uri.parse('$abiReleaseUrl/$file');
  final res = await (await http.getUrl(url)).close();
  if (res.statusCode != 200) {
    throw HttpException('nextssl: download failed (${res.statusCode})', uri: url);
  }
  return res;
}

/// Unpacks the wanted files of a ustar archive: 512-byte headers, name at 0 (100 bytes), octal size at 124,
/// type at 156; the data is padded to 512 bytes.
Future<bool> _unpack(File archive, Directory dest, String lib) async {
  final wanted = {lib, 'LICENSE', 'BUILD_INFO.txt'};
  final header = BytesBuilder(copy: true);
  IOSink? out;
  String? base;
  var data = 0; // bytes of the current file still to come
  var skip = 0; // padding after it
  var found = false;
  var end = false;
  Future<void> finish() async {
    if (out != null) {
      await out!.close();
      await File('${dest.path}/$base.$pid').rename('${dest.path}/$base');
      found = found || base == lib;
      out = null;
    }
  }

  await for (final chunk in archive.openRead().transform(gzip.decoder)) {
    final bytes = chunk is Uint8List ? chunk : Uint8List.fromList(chunk);
    var at = 0;
    while (at < bytes.length && !end) {
      final left = bytes.length - at;
      if (data > 0) {
        final n = left < data ? left : data;
        out?.add(Uint8List.sublistView(bytes, at, at + n));
        data -= n;
        at += n;
        if (data == 0) {
          await finish();
        }
      } else if (skip > 0) {
        final n = left < skip ? left : skip;
        skip -= n;
        at += n;
      } else {
        final need = 512 - header.length;
        final n = left < need ? left : need;
        header.add(Uint8List.sublistView(bytes, at, at + n));
        at += n;
        if (header.length < 512) {
          continue;
        }
        final h = header.takeBytes();
        if (h[0] == 0) {
          end = true;
          break;
        }
        data = int.parse(_text(h, 124, 12).trim(), radix: 8);
        skip = (512 - data % 512) % 512;
        base = _text(h, 0, 100).split('/').last;
        final regular = h[156] == 0x30 || h[156] == 0;
        if (regular && wanted.contains(base)) {
          out = File('${dest.path}/$base.$pid').openWrite();
          if (data == 0) {
            await finish();
          }
        }
      }
    }
    // Wait for the disk, so that a large library is not held in memory.
    await out?.flush();
  }
  if (out != null) {
    await out!.close();
    throw const FormatException('nextssl: the archive is cut off');
  }
  return found;
}

String _text(Uint8List h, int at, int size) {
  final end = h.indexOf(0, at);
  return utf8.decode(h.sublist(at, end < 0 || end > at + size ? at + size : end));
}
