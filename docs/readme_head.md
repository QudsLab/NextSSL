<div align="center">
  <p>
    <img src="assets/nextssl_wordmark.svg" width="250" alt="NextSSL: Next Superset Security Library" />
    <img src="assets/commonssl_wordmark.svg" width="250" alt="CommonSSL: Common Standard Security Library" />
    <img src="assets/tinyssl_wordmark.svg" width="250" alt="TinySSL: Tiny Super Secure Layer" />
  </p>
  <h1>NextSSL</h1>
  <p><b>An open, programmable archive of cryptographic algorithms, post-quantum first.</b></p>
  <p><sub>This repository builds three libraries: NextSSL (every algorithm), CommonSSL (the standard set and TLS 1.3) and TinySSL (the smallest).</sub></p>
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

<p align="center"><img src="assets/commonssl_wordmark.svg" width="260" alt="CommonSSL" /></p>

**Start with CommonSSL**: the standard algorithms most applications need, post-quantum first, and TLS 1.3. Pick your
language for the exact command of each library (CommonSSL, NextSSL with every algorithm, TinySSL the smallest):

{logo_row}

<a id="which-library"></a>

| | Algorithms | TLS 1.3 | For |
|---|---|---|---|
| <img src="assets/commonssl_logo.svg" width="24" alt="" /> **CommonSSL** | the standard set, post-quantum first ([profile](profiles/commonssl.toml)) | yes | most applications |
| <img src="assets/nextssl_logo.svg" width="24" alt="" /> **NextSSL** | all {library} | yes, every profile | research, migration, interoperability with old formats |
| <img src="assets/tinyssl_logo.svg" width="24" alt="" /> **TinySSL** | a strict, small subset, NIST category 5 ([profile](profiles/tinyssl.toml)) | yes | embedded, small binaries |

Today the registries carry NextSSL; the CommonSSL and TinySSL packages follow. Until then the install pages show how
to build either library from this repository and load it through the NextSSL package.

### Sizes

{sizes}

<sub>Library: the shared library alone, as a release archive or tools/product_build.py builds it. Package: the size the
registry reports (the package downloads the library on first use).</sub>

### Speed against OpenSSL

{speed}

<sub>Measured the way `openssl speed` measures (same operation, buffer size, key setup and timing; tools/bench), on
one machine: {bench_machine}. Full table: [docs/bench.md](docs/bench.md).</sub>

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
