<div align="center">
  <img src="assets/nextssl_logo.svg" width="140" alt="NextSSL logo" />
  <h1>NextSSL</h1>
  <p><b>An open, programmable archive of cryptographic algorithms, post-quantum first.</b></p>
  <p>
    <a href="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml"><img src="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <img src="https://img.shields.io/badge/status-early%20development-orange" alt="early development" />
    <img src="https://img.shields.io/badge/platforms-linux%20%7C%20windows%20%7C%20macos%20%7C%20wasm-blue" alt="platforms" />
  </p>
</div>

Every algorithm that can be sourced from a trustworthy upstream, copied verbatim and pinned to a commit, behind one
safe Rust shell and reachable by name from Rust, C and any language with a C ABI (Python, JavaScript/WASM, Java,
PHP, Swift).

> [!WARNING]
> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.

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

## Quick start

```bash
cargo build -p nextssl-ffi --release      # the C ABI library every binding uses
```

```rust
let digest = nextssl_root::md5::hash(b"abc")?;
let (pk, sk) = nextssl_root::ml_kem_768::keygen()?;
let (ct, ss) = nextssl_root::ml_kem_768::encapsulate(&pk)?;
```

Bindings and examples: [Rust](docs/bindings/rust.md) · [C ABI](docs/bindings/c-abi.md) ·
[Python](docs/bindings/python.md) · [JavaScript](docs/bindings/js.md) · [Java](docs/bindings/java.md) ·
[PHP](docs/bindings/php.md) · [Swift](docs/bindings/swift.md).
Full documentation (tiers, features, composition, security): [docs/README-full.md](docs/README-full.md).
Licenses of the bundled upstreams: [docs/LICENSING.md](docs/LICENSING.md).

## Algorithms
