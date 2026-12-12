<div align="center">
  <img src="assets/nextssl_logo.svg" width="140" alt="NextSSL logo" />
  <h1>NextSSL</h1>
  <p><i>Next Superset Security Library</i></p>
  <p><b>An open, programmable archive of cryptographic algorithms, post-quantum first.</b></p>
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

| Language | Command | Registry |
|---|---|---|
| Python | `pip install nextssl` | [![PyPI](https://img.shields.io/pypi/v/nextssl?label=PyPI)](https://pypi.org/project/nextssl/) |
| JavaScript, TypeScript | `npm install nextssl` | [![npm](https://img.shields.io/npm/v/nextssl?label=npm)](https://www.npmjs.com/package/nextssl) |
| Deno, Bun | `deno add jsr:@qudslab/nextssl` | [![JSR](https://img.shields.io/jsr/v/@qudslab/nextssl?label=JSR)](https://jsr.io/@qudslab/nextssl) |
| Go | `go get github.com/QudsLab/NextSSL/bindings/go` | [module](https://pkg.go.dev/github.com/QudsLab/NextSSL/bindings/go) |
| PHP | `composer require qudslab/nextssl` | [![Packagist](https://img.shields.io/packagist/v/qudslab/nextssl?label=Packagist)](https://packagist.org/packages/qudslab/nextssl) |
| Java, Kotlin (JVM 22+) | `io.github.qudslab:nextssl` | [![Maven Central](https://img.shields.io/maven-central/v/io.github.qudslab/nextssl?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.qudslab/nextssl) |
| Dart | `dart pub add nextssl` | [![pub.dev](https://img.shields.io/pub/v/nextssl?label=pub.dev)](https://pub.dev/packages/nextssl) |
| Rust | `cargo add nextssl` | [![crates.io](https://img.shields.io/crates/v/nextssl?label=crates.io)](https://crates.io/crates/nextssl) |
| Ruby | `gem install nextssl` | [![RubyGems](https://img.shields.io/gem/v/nextssl?label=RubyGems)](https://rubygems.org/gems/nextssl) |
| C#, .NET 8+ | `dotnet add package NextSSL` | [![NuGet](https://img.shields.io/nuget/v/NextSSL?label=NuGet)](https://www.nuget.org/packages/NextSSL) |
| Elixir (Linux, macOS) | `{:nextssl, "~> 0.0.2"}` in `mix.exs` | [![Hex](https://img.shields.io/hexpm/v/nextssl?label=Hex)](https://hex.pm/packages/nextssl) |
| Lua | `luarocks install nextssl` | [![LuaRocks](https://img.shields.io/luarocks/v/0xahmadyousuf/nextssl?label=LuaRocks)](https://luarocks.org/modules/0xahmadyousuf/nextssl) |
| C, C++, anything else | archives with the library and `nextssl.h` | [GitHub releases](https://github.com/QudsLab/NextSSL/releases/latest) |

Most packages are small: on first use they download the library of the same release for your platform from GitHub and
check it against the release's SHA-256 list.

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
