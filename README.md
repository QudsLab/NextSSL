<div align="center">
  <p>
    <a href="#which-library"><img src="assets/nextssl_wordmark.svg" width="250" alt="NextSSL: Next Superset Security Library" /></a>
    <a href="#which-library"><img src="assets/commonssl_wordmark.svg" width="250" alt="CommonSSL: Common Standard Security Library" /></a>
    <a href="#which-library"><img src="assets/tinyssl_wordmark.svg" width="250" alt="TinySSL: Tiny Super Secure Layer" /></a>
  </p>
  <h1>NextSSL</h1>
  <p><b>An open, programmable archive of cryptographic algorithms, post-quantum first.</b></p>
  <p><sub>This repository builds three libraries: NextSSL (every algorithm), CommonSSL (the standard set and TLS 1.3) and TinySSL (the smallest).</sub></p>
  <p>
    <a href="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml"><img src="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <a href="https://github.com/QudsLab/NextSSL/releases/latest"><img src="https://img.shields.io/github/v/release/QudsLab/NextSSL?label=release" alt="latest release" /></a>
    <a href="docs/KNOWN_ISSUES.md"><img src="https://img.shields.io/badge/status-early%20development-orange" alt="early development" /></a>
    <a href="#release-files"><img src="https://img.shields.io/badge/platforms-linux%20%7C%20windows%20%7C%20macos%20%7C%20wasm-blue" alt="platforms" /></a>
  </p>
  <p>
    <a href="docs/algorithms/README.md"><img src="https://img.shields.io/badge/in%20the%20library-4340-2ea043" alt="4340 algorithms in the library" /></a>
    <a href="docs/PLANNED.md"><img src="https://img.shields.io/badge/planned-226-6e7681" alt="226 planned algorithms" /></a>
  </p>
  <p>
    <a href="https://www.bestpractices.dev/projects/18641"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/ossf/artwork@a2fab1660b77cafa00925666bb8f07596e86e1a9/openssf/horizontal/white/openssf-horizontal-white.svg" /><img src="https://cdn.jsdelivr.net/gh/ossf/artwork@a2fab1660b77cafa00925666bb8f07596e86e1a9/openssf/horizontal/color/openssf-horizontal-color.svg" width="130" alt="OpenSSF" /></picture></a><br />
    <a href="https://www.bestpractices.dev/projects/18641"><img src="https://www.bestpractices.dev/projects/18641/badge" alt="OpenSSF Best Practices: passing" /></a>
  </p>
</div>

**4340 algorithms** you can call today, taken from trustworthy upstreams, copied verbatim and pinned to a commit,
behind one safe Rust shell and reachable by name from any language that can call a C ABI. **226 more are planned**
and listed by name below: 4566 together.

> [!WARNING]
> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.

## Install

**Start with CommonSSL**: the standard algorithms most applications need, post-quantum first, and TLS 1.3.

<a id="which-library"></a>

| | Algorithms | TLS 1.3 | For |
|---|---|---|---|
| <a href="https://pypi.org/project/commonssl/"><img src="assets/commonssl_logo.svg" width="24" alt="" /></a> **CommonSSL** | 415: the standard set, post-quantum first [![profile](https://img.shields.io/badge/list-commonssl.toml-257de0)](profiles/commonssl.toml) | yes | most applications |
| <a href="https://github.com/QudsLab/NextSSL/releases/latest"><img src="assets/nextssl_logo.svg" width="24" alt="" /></a> **NextSSL** | 4340: everything | yes, every profile | research, migration, interoperability with old formats |
| <a href="https://pypi.org/project/tinyssl/"><img src="assets/tinyssl_logo.svg" width="24" alt="" /></a> **TinySSL** | 232: a small subset with a strict NIST category 5 core [![profile](https://img.shields.io/badge/list-tinyssl.toml-257de0)](profiles/tinyssl.toml) | yes | embedded, small binaries |

<a id="release-files"></a>

### Binaries

Size of the library itself. The link downloads its archive, with the C header and the licenses.

| Platform | <img src="assets/nextssl_logo.svg" width="22" alt="" /> NextSSL | <img src="assets/commonssl_logo.svg" width="22" alt="" /> CommonSSL | <img src="assets/tinyssl_logo.svg" width="22" alt="" /> TinySSL |
|---|---:|---:|---:|
| **Linux x64** | [313 MB](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-x64.tar.gz) | [8.8 MB](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-linux-x64.tar.gz) | [4.4 MB](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-linux-x64.tar.gz) |
| **Linux arm64** | [271 MB](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-arm64.tar.gz) | [6.0 MB](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-linux-arm64.tar.gz) | [3.2 MB](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-linux-arm64.tar.gz) |
| **Windows x64** | [221 MB](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-x64.tar.gz) | [7.8 MB](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-windows-x64.tar.gz) | [4.2 MB](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-windows-x64.tar.gz) |
| **Windows arm64** | [209 MB](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-arm64.tar.gz) | [5.8 MB](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-windows-arm64.tar.gz) | [3.1 MB](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-windows-arm64.tar.gz) |
| **macOS arm64** | [246 MB](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-macos-arm64.tar.gz) | [4.7 MB](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-macos-arm64.tar.gz) | [2.9 MB](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-macos-arm64.tar.gz) |
| **WebAssembly** | [242 MB](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-wasm.tar.gz) | [4.9 MB](https://www.npmjs.com/package/commonssl) | [2.7 MB](https://www.npmjs.com/package/tinyssl) |

### Packages

Version and download size (on Windows x64 where a package is per platform). The language opens its install command, the version its registry.

| Language | <img src="assets/nextssl_logo.svg" width="22" alt="" /> NextSSL | <img src="assets/commonssl_logo.svg" width="22" alt="" /> CommonSSL | <img src="assets/tinyssl_logo.svg" width="22" alt="" /> TinySSL |
|---|---:|---:|---:|
| <a href="docs/install/python.md" title="Python"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/python/python-original.svg" width="20" height="20" alt="Python" /></a> [Python](docs/install/python.md) | [0.0.3](https://pypi.org/project/nextssl/) · 13 kB | [0.0.3](https://pypi.org/project/commonssl/) · 3.3 MB | [0.0.3](https://pypi.org/project/tinyssl/) · 1.9 MB |
| <a href="docs/install/javascript.md" title="JavaScript, TypeScript"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/javascript/javascript-original.svg" width="20" height="20" alt="JavaScript" /></a> [JavaScript, TypeScript](docs/install/javascript.md) | [0.0.3](https://www.npmjs.com/package/nextssl) · 396 kB | [0.0.3](https://www.npmjs.com/package/commonssl) · 3.8 MB | [0.0.3](https://www.npmjs.com/package/tinyssl) · 2.2 MB |
| <a href="docs/install/deno.md" title="Deno, Bun"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/deno/white" /><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/denojs/denojs-original.svg" width="20" height="20" alt="Deno" /></picture></a> [Deno, Bun](docs/install/deno.md) | [0.0.3](https://jsr.io/@qudslab/nextssl) · 1.8 MB | [0.0.3](https://jsr.io/@qudslab/commonssl) · 7.1 MB | [0.0.3](https://jsr.io/@qudslab/tinyssl) · 3.8 MB |
| <a href="docs/install/go.md" title="Go"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/go/go-original-wordmark.svg" width="20" height="20" alt="Go" /></a> [Go](docs/install/go.md) | [0.0.3](https://pkg.go.dev/github.com/QudsLab/NextSSL/bindings/go) · 13 kB | [0.0.3](https://pkg.go.dev/github.com/QudsLab/NextSSL/commonssl) · 15 MB | [0.0.3](https://pkg.go.dev/github.com/QudsLab/NextSSL/tinyssl) · 8.4 MB |
| <a href="docs/install/rust.md" title="Rust"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/rust/CE412B" /><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/rust/rust-original.svg" width="20" height="20" alt="Rust" /></picture></a> [Rust](docs/install/rust.md) | [0.0.3](https://crates.io/crates/nextssl) · 19 kB | [0.0.3](https://crates.io/crates/commonssl) · 3.1 MB | [0.0.3](https://crates.io/crates/tinyssl) · 1.8 MB |
| <a href="docs/install/dotnet.md" title="C#, .NET 8+"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/csharp/csharp-original.svg" width="20" height="20" alt="C#" /></a> [C#, .NET 8+](docs/install/dotnet.md) | [0.0.3](https://www.nuget.org/packages/NextSSL) · 27 kB | [0.0.3](https://www.nuget.org/packages/CommonSSL) · 14 MB | [0.0.3](https://www.nuget.org/packages/TinySSL) · 8.2 MB |
| <a href="docs/install/java.md" title="Java, Kotlin (JVM 22+)"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/java/java-original.svg" width="20" height="20" alt="Java" /></a> [Java, Kotlin (JVM 22+)](docs/install/java.md) | [0.0.3](https://central.sonatype.com/artifact/io.github.qudslab/nextssl) · 21 kB | [0.0.3](https://central.sonatype.com/artifact/io.github.qudslab/commonssl) · 14 MB | [0.0.3](https://central.sonatype.com/artifact/io.github.qudslab/tinyssl) · 7.9 MB |
| <a href="docs/install/php.md" title="PHP"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/php/php-original.svg" width="20" height="20" alt="PHP" /></a> [PHP](docs/install/php.md) | [0.0.3](https://packagist.org/packages/qudslab/nextssl) · 16 kB | [0.0.3](https://packagist.org/packages/qudslab/commonssl) · 14 MB | [0.0.3](https://packagist.org/packages/qudslab/tinyssl) · 8.0 MB |
| <a href="docs/install/dart.md" title="Dart"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/dart/dart-original.svg" width="20" height="20" alt="Dart" /></a> [Dart](docs/install/dart.md) | [0.0.3](https://pub.dev/packages/nextssl) · 12 kB | [0.0.3](https://pub.dev/packages/commonssl) · 14 MB | [0.0.3](https://pub.dev/packages/tinyssl) · 8.1 MB |
| <a href="docs/install/ruby.md" title="Ruby"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/ruby/ruby-original.svg" width="20" height="20" alt="Ruby" /></a> [Ruby](docs/install/ruby.md) | [0.0.3](https://rubygems.org/gems/nextssl) · 13 kB | [0.0.3](https://rubygems.org/gems/commonssl) · 3.1 MB | [0.0.3](https://rubygems.org/gems/tinyssl) · 1.8 MB |
| <a href="docs/install/elixir.md" title="Elixir (Linux, macOS)"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/elixir/elixir-original.svg" width="20" height="20" alt="Elixir" /></a> [Elixir (Linux, macOS)](docs/install/elixir.md) | [0.0.3](https://hex.pm/packages/nextssl) · 18 kB | [0.0.3](https://hex.pm/packages/commonssl) · 8.3 MB | [0.0.3](https://hex.pm/packages/tinyssl) · 4.7 MB |
| <a href="docs/install/lua.md" title="Lua"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/lua/lua-original.svg" width="20" height="20" alt="Lua" /></a> [Lua](docs/install/lua.md) | [0.0.3](https://luarocks.org/modules/0xahmadyousuf/nextssl) · 13 kB | [0.0.3](https://luarocks.org/modules/0xahmadyousuf/commonssl) · 14 MB | [0.0.3](https://luarocks.org/modules/0xahmadyousuf/tinyssl) · 7.8 MB |
| <a href="docs/install/apt.md" title="Debian, Ubuntu (x64, arm64)"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/debian/debian-original.svg" width="20" height="20" alt="Debian" /></a> [Debian, Ubuntu (x64, arm64)](docs/install/apt.md) | [0.0.3](#apt) · 37 MB | [0.0.3](#apt) · 2.1 MB | [0.0.3](#apt) · 1.4 MB |

CommonSSL and TinySSL packages have the library inside. A NextSSL package is small and downloads the library of your
platform on first use, checks its SHA-256 and keeps it in a cache; in JavaScript it loads one small WebAssembly module
per algorithm, which you serve with your app.

## Quick start

```python
import commonssl as nx                       # same calls in the nextssl and tinyssl packages

digest = nx.hash("sha3-512", b"abc")                         # 64 raw bytes
label = nx.hash_label(b"abc")                                 # "nxh1:sha3-512:b751850b..." names its algorithm
assert nx.hash_label_verify(label, b"abc")                    # still works when the recommended hash changes

pk, sk = nx.call("kem_keygen", "ml-kem-1024", None)           # post-quantum key exchange
ct, ss = nx.call("kem_encaps", "ml-kem-1024", None, pk)
pk2, sk2 = nx.call("sign_keygen", "ml-dsa-87", None)          # post-quantum signature
sig = nx.call("sign_detached", "ml-dsa-87", None, sk2, b"message", b"")[0]
```

Every C function is reachable by name, in every language: `call("<function without nextssl_>", ...)`. Signing many
messages with one key: `signer_new`, `signer_sign`, `signer_free` (the key is prepared once).
Legacy, broken and research algorithms (MD5, round-1 candidates, ...) need the `root_*` calls and the NextSSL library.

`hash_label` and `default_algorithm` are new in 0.0.4.

Guides, with complete examples:

[![guide C ABI](https://img.shields.io/badge/guide-C%20ABI-00599C?logo=c&logoColor=white)](docs/bindings/c-abi.md)
[![guide Rust](https://img.shields.io/badge/guide-Rust-CE412B?logo=rust&logoColor=white)](docs/bindings/rust.md)
[![guide Python](https://img.shields.io/badge/guide-Python-3776AB?logo=python&logoColor=white)](docs/bindings/python.md)
[![guide JavaScript](https://img.shields.io/badge/guide-JavaScript-B8A000?logo=javascript&logoColor=white)](docs/bindings/js.md)
[![guide Java](https://img.shields.io/badge/guide-Java-4E7896?logo=openjdk&logoColor=white)](docs/bindings/java.md)
[![guide PHP](https://img.shields.io/badge/guide-PHP-777BB4?logo=php&logoColor=white)](docs/bindings/php.md)
[![guide Swift](https://img.shields.io/badge/guide-Swift-F05138?logo=swift&logoColor=white)](docs/bindings/swift.md)
[![source all bindings](https://img.shields.io/badge/source-all%20bindings-6e7681?logo=github&logoColor=white)](bindings)

[![docs tiers features security](https://img.shields.io/badge/docs-tiers%20features%20security-257de0)](docs/README-full.md)
[![docs profiles](https://img.shields.io/badge/docs-profiles-257de0)](docs/PROFILES.md)
[![docs licenses](https://img.shields.io/badge/docs-licenses-257de0)](docs/LICENSING.md)
[![docs upstream changes](https://img.shields.io/badge/docs-upstream%20changes-257de0)](docs/UPSTREAM_CHANGES.md)

## How the profiles work

Same source, same functions, three selections. A **profile** decides what is compiled in, which implementation runs and
what is recommended.

| Part | What is in it | CommonSSL | TinySSL |
|---|---|---:|---:|
| **core** | published standards, at least NIST category 3 against a quantum computer, vectors replayed | 145 | 67 |
| of which **strict** | category 5 only, authenticated encryption only | 100 | 67 |
| **compat** | classical and smaller algorithms, to talk to existing systems | 270 | 165 |
| **Total** | | **415** | **232** |

- **Recommended algorithms**, in every library: `sha3-512`, `xchacha20-poly1305`, `ml-kem-1024`, `ml-dsa-87`, `argon2id`.
- **Results that name their algorithm.** Hash labels and password hashes carry it, so a later recommendation does not
  break what you stored.
- **An algorithm that is not in the library is an error**, never a silent replacement.

[![docs profiles](https://img.shields.io/badge/docs-profiles%20and%20labels-257de0)](docs/PROFILES.md)

## Speed against OpenSSL

<p align="center"><a href="docs/bench.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/speed/post-quantum-dark.svg" /><img src="assets/speed/post-quantum-light.svg" width="860" alt="Post-quantum: key exchange and signatures, speed as a multiple of OpenSSL: ML-KEM-768 keygen 3.05, ML-KEM-768 encaps 1.76, ML-KEM-768 decaps 2.17, ML-KEM-1024 keygen 3.43, ML-KEM-1024 encaps 1.70, ML-KEM-1024 decaps 2.04, ML-DSA-65 keygen 2.58, ML-DSA-65 sign 6.96, ML-DSA-65 verify 2.69, ML-DSA-87 keygen 2.45, ML-DSA-87 sign 4.72, ML-DSA-87 verify 2.61, SLH-DSA-SHA2-256f keygen 2.52, SLH-DSA-SHA2-256f sign 2.64, SLH-DSA-SHA2-256f verify 1.82, SLH-DSA-SHAKE-256f keygen 2.67, SLH-DSA-SHAKE-256f sign 2.72, SLH-DSA-SHAKE-256f verify 2.17" /></picture></a></p>
<p align="center"><a href="docs/bench.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/speed/symmetric-dark.svg" /><img src="assets/speed/symmetric-light.svg" width="860" alt="Encryption, hashes and MACs, speed as a multiple of OpenSSL: AES-256-GCM-SIV 16 B 1.20, AES-256-GCM-SIV 1 KiB 3.29, AES-256-GCM-SIV 16 KiB 6.11, AES-256-CTR 16 B 2.70, AES-256-CTR 1 KiB 1.65, AES-256-CTR 16 KiB 1.92, AES-256-GCM 16 B 1.09, AES-256-GCM 1 KiB 1.30, AES-256-GCM 16 KiB 1.05, ChaCha20-Poly1305 16 B 1.10, BLAKE2b-512 16 B 1.75, BLAKE2b-512 1 KiB 1.29, BLAKE2b-512 16 KiB 1.15, SHA-384 16 B 1.33, SHA-384 1 KiB 1.05, SHA3-512 16 B 1.26, HMAC-SHA-256 16 B 1.32, HMAC-SHA-512 16 B 1.06" /></picture></a></p>
<p align="center"><a href="docs/bench.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/speed/curves-dark.svg" /><img src="assets/speed/curves-light.svg" width="860" alt="Elliptic curves, speed as a multiple of OpenSSL: X25519 derive 1.23, Ed25519 sign 3.78, Ed25519 verify 2.43, ECDH P-521 derive 2.92, ECDSA P-521 sign 1.53, ECDSA P-521 verify 2.24" /></picture></a></p>

<sub>Of 161 measured operations, NextSSL is ahead in 85, level (within 5 %) in 67 and behind in 9. The charts show operations where it is ahead. Measured the way `openssl speed` measures (same
operation, message size, key setup and timing, one thread) on one machine: AMD Ryzen 9 7900X 12-Core Processor, Windows, OpenSSL 3.5.6 7 Apr 2026.</sub>

[![why it is faster](https://img.shields.io/badge/why-it%20is%20faster-257de0)](docs/WHY_FASTER.md)
[![all numbers](https://img.shields.io/badge/all%20numbers-slower%20ones%20too-6e7681)](docs/bench.md)
[![the benchmark](https://img.shields.io/badge/run%20it-tools%2Fbench-6e7681)](tools/bench)

## apt

x64 and arm64. `nextssl` needs glibc 2.34 (Debian 12, Ubuntu 22.04 or newer), `nextssl-copyleft` glibc 2.38 (Debian 13,
Ubuntu 24.04 or newer); CI installs both on Ubuntu 26.04 (x64, arm64) and Debian 13 in every release. The repository is part of every GitHub release and is signed; `apt upgrade`
follows new releases. `nextssl-copyleft` has the GPL/LGPL algorithms too and replaces `nextssl`.

```sh
curl -fsSL https://github.com/QudsLab/NextSSL/releases/latest/download/nextssl-archive-keyring.gpg | sudo tee /usr/share/keyrings/nextssl.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/nextssl.gpg] https://github.com/QudsLab/NextSSL/releases/latest/download ./" | sudo tee /etc/apt/sources.list.d/nextssl.list
sudo apt update && sudo apt install nextssl
```

It installs `libnextssl_ffi.so` and `nextssl.h`: `cc app.c -lnextssl_ffi`.

The same repository also has `commonssl` and `tinyssl` (`sudo apt install commonssl`). They can be installed
next to `nextssl`: each keeps its header in its own directory, `cc app.c -I/usr/include/commonssl -lcommonssl`.

## All release files

<details><summary>Archive sizes, checksums and the archives with the GPL/LGPL algorithms</summary>

Version 0.0.3. Each archive has the library, `nextssl.h` (not for WebAssembly) and the licenses; the native ones also the static library, which is most of the size. The GPL/LGPL algorithms are only in the `copyleft` archives. 

[![checksums SHA256SUMS](https://img.shields.io/badge/checksums-SHA256SUMS-6e7681)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/SHA256SUMS)

| | Platform | Download | Library alone, unpacked | With GPL/LGPL algorithms |
|:---:|---|---:|---:|---:|
| <a href="https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-x64.tar.gz"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/linux/linux-original.svg" width="28" height="28" alt="Linux" /></a> | **Linux x64** | [![download 403 MB](https://img.shields.io/badge/download-403%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-x64.tar.gz) | 313 MB | [![download 408 MB](https://img.shields.io/badge/download-408%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-x64-copyleft.tar.gz) |
| <a href="https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-arm64.tar.gz"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/linux/linux-original.svg" width="28" height="28" alt="Linux" /></a> | **Linux arm64** | [![download 401 MB](https://img.shields.io/badge/download-401%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-arm64.tar.gz) | 271 MB | [![download 406 MB](https://img.shields.io/badge/download-406%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-linux-arm64-copyleft.tar.gz) |
| <a href="https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-x64.tar.gz"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/windows11/windows11-original.svg" width="28" height="28" alt="Windows" /></a> | **Windows x64** | [![download 506 MB](https://img.shields.io/badge/download-506%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-x64.tar.gz) | 221 MB | [![download 513 MB](https://img.shields.io/badge/download-513%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-x64-copyleft.tar.gz) |
| <a href="https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-arm64.tar.gz"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/windows11/windows11-original.svg" width="28" height="28" alt="Windows" /></a> | **Windows arm64** | [![download 515 MB](https://img.shields.io/badge/download-515%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-arm64.tar.gz) | 209 MB | [![download 521 MB](https://img.shields.io/badge/download-521%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-windows-arm64-copyleft.tar.gz) |
| <a href="https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-macos-arm64.tar.gz"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/apple/white" /><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/apple/apple-original.svg" width="28" height="28" alt="macOS" /></picture></a> | **macOS arm64** | [![download 354 MB](https://img.shields.io/badge/download-354%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-macos-arm64.tar.gz) | 246 MB | [![download 358 MB](https://img.shields.io/badge/download-358%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-macos-arm64-copyleft.tar.gz) |
| <a href="https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-wasm.tar.gz"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/wasm/wasm-original.svg" width="28" height="28" alt="WebAssembly" /></a> | **WebAssembly, one module** | [![download 100 MB](https://img.shields.io/badge/download-100%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-wasm.tar.gz) | 242 MB | - |
| <a href="https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-wasm-algos.tar.gz"><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/wasm/wasm-original.svg" width="28" height="28" alt="WebAssembly" /></a> | **WebAssembly, one module per algorithm** | [![download 756 MB](https://img.shields.io/badge/download-756%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/v0.0.3/nextssl-0.0.3-wasm-algos.tar.gz) | - | - |

**CommonSSL and TinySSL**, version 0.0.3: shared and static library, `nextssl.h` and the licenses.

| | Platform | CommonSSL | TinySSL |
|:---:|---|---:|---:|
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/linux/linux-original.svg" width="28" height="28" alt="Linux" /> | **Linux x64** | [![download 14 MB](https://img.shields.io/badge/download-14%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-linux-x64.tar.gz) | [![download 7.7 MB](https://img.shields.io/badge/download-7.7%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-linux-x64.tar.gz) |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/linux/linux-original.svg" width="28" height="28" alt="Linux" /> | **Linux arm64** | [![download 12 MB](https://img.shields.io/badge/download-12%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-linux-arm64.tar.gz) | [![download 6.7 MB](https://img.shields.io/badge/download-6.7%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-linux-arm64.tar.gz) |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/windows11/windows11-original.svg" width="28" height="28" alt="Windows" /> | **Windows x64** | [![download 15 MB](https://img.shields.io/badge/download-15%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-windows-x64.tar.gz) | [![download 8.1 MB](https://img.shields.io/badge/download-8.1%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-windows-x64.tar.gz) |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/windows11/windows11-original.svg" width="28" height="28" alt="Windows" /> | **Windows arm64** | [![download 14 MB](https://img.shields.io/badge/download-14%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-windows-arm64.tar.gz) | [![download 7.2 MB](https://img.shields.io/badge/download-7.2%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-windows-arm64.tar.gz) |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/apple/white" /><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/apple/apple-original.svg" width="28" height="28" alt="macOS" /></picture> | **macOS arm64** | [![download 9.7 MB](https://img.shields.io/badge/download-9.7%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/commonssl-v0.0.3/commonssl-0.0.3-macos-arm64.tar.gz) | [![download 5.6 MB](https://img.shields.io/badge/download-5.6%20MB-257de0)](https://github.com/QudsLab/NextSSL/releases/download/tinyssl-v0.0.3/tinyssl-0.0.3-macos-arm64.tar.gz) |

All files of a release together: [NextSSL 0.0.3](https://github.com/QudsLab/NextSSL/releases/tag/v0.0.3) 5.4 GB in 28 files, [CommonSSL 0.0.3](https://github.com/QudsLab/NextSSL/releases/tag/commonssl-v0.0.3) 108 MB in 14 files, [TinySSL 0.0.3](https://github.com/QudsLab/NextSSL/releases/tag/tinyssl-v0.0.3) 59 MB in 14 files.

The main NextSSL library has the 4090 algorithms that are not GPL/LGPL.

</details>

## Why NextSSL

- **Breadth.** Post-quantum KEMs and signatures next to the classical ones, plus AEADs, hashes, ciphers, MACs, KDFs,
  password hashes, PAKEs and more: the full list is below.
- **Nothing hand-written.** Cryptographic cores are upstream code, unchanged except for documented portability
  patches ([docs/UPSTREAM_CHANGES.md](docs/UPSTREAM_CHANGES.md)). NextSSL's own code is the Rust shell, glue and tooling.
- **Safe by default.** All untrusted input (lengths, parameters, encodings) is validated in Rust; every error is
  explicit. Only `safe`/`standard` tiers are on the default API; legacy, broken and research algorithms need the
  `nextssl_root` API.
- **Tested.** Published test vectors are replayed where they exist (2586 algorithms; 534 of them against
  vectors made independently of the code: NIST ACVP/CAVP, the standard, an RFC, Wycheproof). Every algorithm gets
  round-trip, tamper and size checks and sanitizer builds, in CI on Linux, Windows, macOS and WASM. CommonSSL and
  TinySSL are also checked for secret-dependent branches ([docs/CONSTANT_TIME.md](docs/CONSTANT_TIME.md)).
- **Clear licenses for products.** CommonSSL and TinySSL contain only code with a recorded license. NextSSL also holds
  1,786 algorithms whose upstream states no license. They are a research archive, outside the project's open-source
  scope: [docs/LICENSING.md](docs/LICENSING.md#scope-what-the-project-offers-as-open-source).
  Planning a copy or a fork, by hand or with an AI tool? Read [TRADEMARKS.md](TRADEMARKS.md) first.
- **Open about how it is built.** Governance, decisions and the use of AI tools are written down:
  [GOVERNANCE.md](GOVERNANCE.md), [docs/DECISIONS.md](docs/DECISIONS.md), [docs/AI_ASSISTANCE.md](docs/AI_ASSISTANCE.md).

## Algorithms

<!-- ALGOS:BEGIN (generated by tools/readme_build.py; do not edit by hand) -->

| | Algorithms | Where |
|---|---:|---|
| **In the library**, usable now | **4340** | [docs/algorithms](docs/algorithms/README.md), [registry/algo.txt](registry/algo.txt) |
| **Planned**, not usable yet | **226** | [docs/PLANNED.md](docs/PLANNED.md), [registry/planned.toml](registry/planned.toml) |
| Together | **4566** | [docs/algo-index.json](docs/algo-index.json): one permanent number each |

### In the library <sub>4340</sub>

🟢 KAT verified **2586** · 🔷 self-tested **1750** · 🟠 upstream limited **4** · ⚪ pending **0**

<sub>🟢 KAT verified: published test vectors replayed, all checks pass · 🔷 self-tested: no published vectors replayed; round trip, tamper and size checks pass · 🟠 upstream limited: the published code itself is incomplete (kept as published) · ⚪ pending: in the library, the full check was not run yet (it needs hours or more memory than a CI machine has). ⚠ = tier broken (kept for completeness and interoperability, not for new security use).</sub>

Tiers: `safe` 59 · `standard` 603 · `legacy` 198 · `broken` 328 · `research` 2745 · `candidate` 407. Only `safe` and `standard` are on the default API; `candidate` means that the source was found and the checks above pass where shown, but nobody independent has reviewed it. 250 algorithms are GPL/LGPL and only in the `copyleft` archives.

Of the 2586 KAT-verified algorithms, 534 are checked against vectors made independently of the code (NIST ACVP/CAVP, the standard, an RFC, Wycheproof); the others replay the authors' or SUPERCOP's published vectors.

Every family with its variants, evidence and links: **[docs/ALGORITHMS.md](docs/ALGORITHMS.md)**.

<!-- ALGOS:END -->
