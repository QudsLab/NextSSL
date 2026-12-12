# NextSSL for Dart

**NextSSL (Next Superset Security Library)**: an open, programmable archive of cryptographic algorithms,
post-quantum first, by QudsLab. https://github.com/QudsLab/NextSSL

```
dart pub add nextssl
```

Needs Dart 3.4+. Command line, server and desktop; not Android, iOS or the web.

```dart
final n = await NextSsl.load();
final digest = n.hash('sha3-256', utf8.encode('abc'));
final [pk, sk] = n.call('kem_keygen', ['ml-kem-768', null]);
```

Every C function `nextssl_<name>` of the [C ABI](https://github.com/QudsLab/NextSSL/blob/main/docs/USAGE.md) is
reachable by its name: text or null for `const char *`, bytes for inputs, integers for scalars; the outputs come
back in order. An error code of the library is raised as an error.

On first use the package downloads the native library of the same release for your platform from the GitHub
release, checks it against the release's SHA256SUMS and caches it (override with `NEXTSSL_CACHE`;
`NEXTSSL_LIBRARY` points to a library of your own). Platforms: Linux x64/arm64, Windows x64/arm64, macOS arm64.
`NextSsl.loadCopyleft()` uses the library that also holds the GPL/LGPL algorithms.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
