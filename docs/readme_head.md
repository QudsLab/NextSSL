<div align="center">
  <p>
    <img src="assets/nextssl_wordmark.svg" width="250" alt="NextSSL: Next Superset Security Library" />
    <img src="assets/commonssl_wordmark.svg" width="250" alt="CommonSSL: Common Standard Security Library (planned)" />
    <img src="assets/tinyssl_wordmark.svg" width="250" alt="TinySSL: Tiny Super Secure Layer (planned)" />
  </p>
  <h1>NextSSL</h1>
  <p><b>An open, programmable archive of cryptographic algorithms, post-quantum first.</b></p>
  <p><sub>This repository is NextSSL. CommonSSL and TinySSL are its planned sister libraries; they are not released yet.</sub></p>
  <p>
    <a href="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml"><img src="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <a href="https://github.com/QudsLab/NextSSL/releases/latest"><img src="https://img.shields.io/github/v/release/QudsLab/NextSSL?label=release" alt="latest release" /></a>
    <img src="https://img.shields.io/badge/status-early%20development-orange" alt="early development" />
    <img src="https://img.shields.io/badge/platforms-linux%20%7C%20windows%20%7C%20macos%20%7C%20wasm-blue" alt="platforms" />
  </p>
  <p>
    <img src="https://img.shields.io/badge/in%20the%20library-{library}-2ea043" alt="{library} algorithms in the library" />
    <a href="docs/PLANNED.md"><img src="https://img.shields.io/badge/planned-{planned}-6e7681" alt="{planned} planned algorithms" /></a>
  </p>
</div>

**{library} algorithms** you can call today, taken from trustworthy upstreams, copied verbatim and pinned to a commit,
behind one safe Rust shell and reachable by name from any language that can call a C ABI. **{planned} more are planned**
and listed by name below: {total} together.

> [!WARNING]
> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.

## Install

| | Language | Install | Version | Package |
|:---:|-----|---|---|---:|
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/python/python-original.svg" width="32" height="32" alt="Python" /> | **Python** | `pip install nextssl` | [![Python](https://img.shields.io/pypi/v/nextssl?label=PyPI&style=for-the-badge&logo=python&logoColor=FFD43B&labelColor=3776AB&color=FFD43B)](https://pypi.org/project/nextssl/) | {size:pypi} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/javascript/javascript-original.svg" width="32" height="32" alt="JavaScript" /> <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/typescript/typescript-original.svg" width="32" height="32" alt="TypeScript" /> | **JavaScript, TypeScript** | `npm install nextssl` | [![JavaScript, TypeScript](https://img.shields.io/npm/v/nextssl?label=npm&style=for-the-badge&logo=npm&logoColor=F7DF1E&labelColor=323330&color=F7DF1E)](https://www.npmjs.com/package/nextssl) | {size:npm} |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/deno/white" /><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/denojs/denojs-original.svg" width="32" height="32" alt="Deno" /></picture> <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/bun/bun-original.svg" width="32" height="32" alt="Bun" /> | **Deno, Bun** | `deno add jsr:@qudslab/nextssl` | [![Deno, Bun](https://img.shields.io/jsr/v/@qudslab/nextssl?label=JSR&style=for-the-badge&logo=jsr&logoColor=F7DF1E&labelColor=083344&color=F7DF1E)](https://jsr.io/@qudslab/nextssl) | {size:jsr} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/go/go-original-wordmark.svg" width="32" height="32" alt="Go" /> | **Go** | `go get github.com/QudsLab/NextSSL/bindings/go` | [![Go](https://img.shields.io/github/v/release/QudsLab/NextSSL?label=module&style=for-the-badge&logo=go&logoColor=white&labelColor=00758D&color=00ADD8)](https://pkg.go.dev/github.com/QudsLab/NextSSL/bindings/go) | {size:go} |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/rust/CE412B" /><img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/rust/rust-original.svg" width="32" height="32" alt="Rust" /></picture> | **Rust** | `cargo add nextssl` | [![Rust](https://img.shields.io/crates/v/nextssl?label=crates.io&style=for-the-badge&logo=rust&logoColor=white&labelColor=2B2B2B&color=CE412B)](https://crates.io/crates/nextssl) | {size:crates} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/csharp/csharp-original.svg" width="32" height="32" alt="C#" /> <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/dot-net/dot-net-original.svg" width="32" height="32" alt=".NET" /> | **C#, .NET 8+** | `dotnet add package NextSSL` | [![C#, .NET 8+](https://img.shields.io/nuget/v/NextSSL?label=NuGet&style=for-the-badge&logo=nuget&logoColor=white&labelColor=512BD4&color=68217A)](https://www.nuget.org/packages/NextSSL) | {size:nuget} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/java/java-original.svg" width="32" height="32" alt="Java" /> <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/kotlin/kotlin-original.svg" width="32" height="32" alt="Kotlin" /> | **Java, Kotlin (JVM 22+)** | `io.github.qudslab:nextssl` | [![Java, Kotlin (JVM 22+)](https://img.shields.io/maven-central/v/io.github.qudslab/nextssl?label=Maven%20Central&style=for-the-badge&logo=openjdk&logoColor=white&labelColor=4E7896&color=F58219)](https://central.sonatype.com/artifact/io.github.qudslab/nextssl) | {size:maven} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/php/php-original.svg" width="32" height="32" alt="PHP" /> | **PHP** | `composer require qudslab/nextssl` | [![PHP](https://img.shields.io/packagist/v/qudslab/nextssl?label=Packagist&style=for-the-badge&logo=php&logoColor=white&labelColor=4F5B93&color=777BB4)](https://packagist.org/packages/qudslab/nextssl) | {size:packagist} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/dart/dart-original.svg" width="32" height="32" alt="Dart" /> | **Dart** | `dart pub add nextssl` | [![Dart](https://img.shields.io/pub/v/nextssl?label=pub.dev&style=for-the-badge&logo=dart&logoColor=40C4FF&labelColor=01579B&color=29B6F6)](https://pub.dev/packages/nextssl) | {size:pub} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/ruby/ruby-original.svg" width="32" height="32" alt="Ruby" /> | **Ruby** | `gem install nextssl` | [![Ruby](https://img.shields.io/gem/v/nextssl?label=RubyGems&style=for-the-badge&logo=rubygems&logoColor=white&labelColor=701516&color=CC342D)](https://rubygems.org/gems/nextssl) | {size:rubygems} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/elixir/elixir-original.svg" width="32" height="32" alt="Elixir" /> | **Elixir (Linux, macOS)** | `{:nextssl, "~> 0.0.3"}` in `mix.exs` | [![Elixir (Linux, macOS)](https://img.shields.io/hexpm/v/nextssl?label=Hex&style=for-the-badge&logo=elixir&logoColor=white&labelColor=4B275F&color=9A6FC0)](https://hex.pm/packages/nextssl) | {size:hex} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/lua/lua-original.svg" width="32" height="32" alt="Lua" /> | **Lua** | `luarocks install nextssl` | [![Lua](https://img.shields.io/luarocks/v/0xahmadyousuf/nextssl?label=LuaRocks&style=for-the-badge&logo=lua&logoColor=white&labelColor=000080&color=4A6FD4)](https://luarocks.org/modules/0xahmadyousuf/nextssl) | {size:luarocks} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/debian/debian-original.svg" width="32" height="32" alt="Debian" /> <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/ubuntu/ubuntu-original.svg" width="32" height="32" alt="Ubuntu" /> | **Debian, Ubuntu (x64, arm64)** | `sudo apt install nextssl` after [adding the repository](#apt) | [![Debian, Ubuntu](https://img.shields.io/github/v/release/QudsLab/NextSSL?label=apt&style=for-the-badge&logo=debian&logoColor=white&labelColor=A81D33&color=D70A53)](#apt) | {size:apt} |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/c/c-original.svg" width="32" height="32" alt="C" /> <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/cplusplus/cplusplus-original.svg" width="32" height="32" alt="C++" /> | **C, C++, anything else** | [archive](#release-files) with the library and `nextssl.h` | [![C, C++, anything else](https://img.shields.io/github/v/release/QudsLab/NextSSL?label=GitHub&style=for-the-badge&logo=cplusplus&logoColor=white&labelColor=00427E&color=659AD2)](https://github.com/QudsLab/NextSSL/releases/latest) | see below |

**The package itself is small, the library is not.** On first use a package downloads the [release file](#release-files) of
your platform (all {library_main} algorithms that are not GPL/LGPL), checks its SHA-256, keeps the library in a cache and calls it from there.
JavaScript is different: it loads one small WebAssembly module per algorithm, which you serve with your app.

### apt

x64 and arm64. `nextssl` needs glibc 2.34 (Debian 12, Ubuntu 22.04 or newer), `nextssl-copyleft` glibc 2.38 (Debian 13,
Ubuntu 24.04 or newer); CI installs both on Ubuntu 26.04 (x64, arm64) and Debian 13 in every release. The repository is part of every GitHub release and is signed; `apt upgrade`
follows new releases. `nextssl-copyleft` has the GPL/LGPL algorithms too and replaces `nextssl`.

```sh
curl -fsSL https://github.com/QudsLab/NextSSL/releases/latest/download/nextssl-archive-keyring.gpg | sudo tee /usr/share/keyrings/nextssl.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/nextssl.gpg] https://github.com/QudsLab/NextSSL/releases/latest/download ./" | sudo tee /etc/apt/sources.list.d/nextssl.list
sudo apt update && sudo apt install nextssl
```

It installs `libnextssl_ffi.so` and `nextssl.h`: `cc app.c -lnextssl_ffi`.

## Release files

{files}

## Quick start

```python
import nextssl
digest = nextssl.hash("sha3-256", b"abc")
```

From the source tree, in Rust:

```rust
let digest = nextssl_root::md5::hash(b"abc")?;
let (pk, sk) = nextssl_root::ml_kem_768::keygen()?;
let (ct, ss) = nextssl_root::ml_kem_768::encapsulate(&pk)?;
```

Packages by language: [bindings/](bindings). Building the C ABI library yourself, with complete examples:
[C ABI](docs/bindings/c-abi.md) · [Rust](docs/bindings/rust.md) · [Python](docs/bindings/python.md) ·
[JavaScript](docs/bindings/js.md) · [Java](docs/bindings/java.md) · [PHP](docs/bindings/php.md) ·
[Swift](docs/bindings/swift.md). Tiers, features, composition and security: [docs/README-full.md](docs/README-full.md).
Licenses of the bundled upstreams: [docs/LICENSING.md](docs/LICENSING.md).

## Why NextSSL

- **Breadth.** Post-quantum KEMs and signatures next to the classical ones, plus AEADs, hashes, ciphers, MACs, KDFs,
  password hashes, PAKEs and more: the full list is below.
- **Nothing hand-written.** Cryptographic cores are upstream code, unchanged except for documented portability
  patches ([docs/UPSTREAM_CHANGES.md](docs/UPSTREAM_CHANGES.md)). NextSSL's own code is the Rust shell, glue and tooling.
- **Safe by default.** All untrusted input (lengths, parameters, encodings) is validated in Rust; every error is
  explicit. Only `safe`/`standard` tiers are on the default API; legacy, broken and research algorithms need the
  `nextssl_root` API.
- **Tested.** Published test vectors (NIST KAT, ACVP/CAVP, RFC, Wycheproof) are replayed where they exist; every
  algorithm gets round-trip, tamper and size checks, sanitizer builds and a symbol check, in CI on Linux, Windows,
  macOS and WASM.

## Algorithms
