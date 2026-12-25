<div align="center"><img src="../assets/nextssl_logo.svg" width="140" alt="NextSSL logo" /></div>

# NextSSL: tiers, features, composition, security

The [README](../README.md) has the install commands, the downloads, the current counts and every algorithm with its
evidence. This page explains how the library is meant to be used.

> **Early development, not for production.** No external security audit, not FIPS validated, and the API may change.

## Tiers and root access

| Tier | Meaning | Reachable from |
|---|---|---|
| `safe` | modern, recommended | safe API and root |
| `standard` | standardised and sound | safe API and root |
| `legacy` | old but not broken | root only |
| `broken` | practical attacks exist | root only |
| `research` | experimental or unclassified | root only |
| `candidate` | correctness not independently proven | root only |

The **safe API** (`nextssl_*` in C) reaches only `safe` and `standard` algorithms. The **root API** (`nextssl_root_*`)
reaches every tier: it will hand you MD5, a research KEM or an unproven port, and using it means you accept the risk of the
algorithm you pick. Nothing falls back silently to another algorithm, and every length and parameter is checked with an
explicit error. Checksums, non-cryptographic generators and encodings are in the library as building blocks; they must not be
used where security matters.

A tier says how an algorithm may be used. What was shown about it by tests (published vectors replayed, self-tested, upstream
limited, pending) is a separate label: see the README and the pages under [docs/algorithms](algorithms/README.md).

CommonSSL and TinySSL hold a reviewed selection of the `safe` and `standard` algorithms: [PROFILES.md](PROFILES.md).

## How the library is built

```
your code --> Rust shell (validation, tiers, zeroizing keys, envelopes, registry)
                 |-- pinned Rust upstream crates
                 `-- pinned C / C++ upstream sources, compiled by each algorithm's build.rs
```

- **Upstreams are copied, not rewritten.** Each core is stored in the algorithm's `upstream/` folder at a pinned version, with its
  license. Every change to it is a recorded patch: [UPSTREAM_CHANGES.md](UPSTREAM_CHANGES.md).
- **Rust is the safe shell.** Untrusted input (parsers, envelopes, parameters, lengths) is handled in Rust.
- **Ports are labelled.** A core whose only trustworthy source is in another language may be ported line by line to C. A port is always
  tier `candidate` and must match the original in a differential test.
- Upstream symbols get a prefix per algorithm, so two cores never collide; every export starts with `nextssl_`.

## Use it

The README lists the package for each language. To build the C library yourself:

```bash
cargo build -p nextssl-ffi --release                         # libnextssl_ffi, header crates/nextssl-ffi/include/nextssl.h
cargo build -p nextssl-ffi --release --features everything   # with the copyleft and heavy algorithms
```

Function reference: [bindings/c-abi.md](bindings/c-abi.md). One-file examples without a package: [examples/](../examples) with a guide
each for [Rust](bindings/rust.md), [Python](bindings/python.md), [JavaScript](bindings/js.md), [Java](bindings/java.md),
[PHP](bindings/php.md) and [Swift](bindings/swift.md).

## Composition

Constructions are built from parts by name. A composition is a small expression, nested up to four deep and checked before
anything runs.

```rust
let mac  = nextssl_root::compose("hmac(sha256)")?;
let kdf  = nextssl_root::compose("hkdf(sha256)")?;
let pw   = nextssl_root::compose("pbkdf2(hmac(sha256))")?;   // nested
let cbc  = nextssl_root::compose("cbc(aes-256)")?;
let drbg = nextssl_root::compose("hmac-drbg(sha256)")?;
```

A name in the wrong slot, an unknown name or an unsupported combination is an explicit error.

## Cargo features

| Feature | Effect |
|---|---|
| `copyleft` | Includes the GPL/LGPL-family algorithms. Off by default; the releases have separate `-copyleft` archives. |
| `all-heavy` | Algorithms with large dependency trees. |
| `compose-all` | Every digest and cipher in the composition engine. |
| `everything` | (`nextssl-ffi`) `copyleft` plus `all-heavy`. |

## How it is tested

Every push runs, in GitHub Actions: published test vectors and a behaviour test (round trip, tampering, lengths) on Linux, Windows
(x64 and arm64) and macOS (arm64) and in WebAssembly; AddressSanitizer, UBSan and LeakSanitizer; Miri; a short fuzzing run; and a check of
all exported symbols. Algorithms whose single check takes many minutes are left out of the push runs and checked separately;
those that were never run in full are marked pending. Findings: [KNOWN_ISSUES.md](KNOWN_ISSUES.md). "Tested against NIST ACVP vectors" is the
only claim made about NIST, and only where the algorithm's vector file says so.

## Security and license

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md). The terms of NextSSL's own code are in [LICENSE](../LICENSE) and
[LICENSING.md](LICENSING.md). **Each algorithm keeps the license of its upstream**, recorded in its `algo.toml` and collected under
[licenses/](../licenses/README.md); some upstreams state no license (`NOASSERTION`). Check it before you redistribute.
