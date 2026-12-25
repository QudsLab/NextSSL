# Decisions that affect users

The maintainer's decisions about scope, products, versions and licensing, newest first. Each one says what it means
for someone who uses the libraries.

## 2026-12-25

- **Algorithms with no recorded license are out of the open-source scope.** The 1,786 NextSSL algorithms whose upstream
  states no license are a research archive; the project grants no rights to them. CommonSSL, TinySSL and the project's
  own code are the open-source part. The exact scope: [LICENSING.md](LICENSING.md#scope-what-the-project-offers-as-open-source).
- **Results can name their algorithm.** A stored hash must stay checkable after the recommended algorithm changes, so
  0.0.4 adds labels (`nxh1:sha3-512:...`) and a function that returns the recommended algorithm per role. The plain
  hash functions are unchanged.
- **One set of recommended algorithms.** CommonSSL, TinySSL and NextSSL recommend the same five, from the strict level,
  so that what one library makes the others can check. Details: [PROFILES.md](PROFILES.md).

## 2026-12-17

- **License of the project's own code stays Apache-2.0.** Third-party algorithm code keeps its own license. The
  names and logos are protected by [TRADEMARKS.md](../TRADEMARKS.md) instead of by a restrictive license, so that
  modified copies cannot pass as the official libraries.
- **Security releases do not wait for every package.** A normal release ships all three libraries in every language
  together. A release that only fixes a vulnerability is published at once to every registry that works; the rest
  follow as soon as they can.
- **Library sizes are targets, not hard limits.** TinySSL aims for under 5 MB and CommonSSL for under 10 MB per shared
  library. A standard algorithm that belongs in the profile may push a library over the target; the size is reported.
- **API plan.** Version 0.1.0 brings the easy layer (the same small set of calls in every language), streaming
  hash/MAC/XOF/AEAD, prepared signing keys, and a CI check that frozen signatures, error numbers and algorithm ids do
  not change. 1.0.0 comes after an external review; from then on SemVer applies.
- **Licenses of third-party code are read from the code.** `tools/license_scan.py` records a license where every
  source file of an upstream states it; GPL-licensed code found this way moves to the copyleft archive.
  CommonSSL and TinySSL never contain code without a recorded license (the generator refuses it); `bash256/384/512`
  now come from bee2 (Apache-2.0), and `snow-3g` and `trivium` left CommonSSL because no licensed upstream exists.
  NextSSL's main library keeps the remaining unrecorded rows, for research and testing ([LICENSING.md](LICENSING.md)).

## 2026-12-17: one version

NextSSL, CommonSSL and TinySSL always carry the same version number and are released together.

## 2026-12-14: what CommonSSL and TinySSL contain

- CommonSSL: published standards (NIST, IETF, ISO/IEC) of tier `safe`/`standard` with known-answer tests, at NIST
  post-quantum category 3 or higher. Classical public-key algorithms (RSA, ECDSA, EdDSA, X25519, ...) only inside a
  hybrid with a post-quantum partner, plus a `compat` set for interoperability.
- TinySSL: the category-5 subset, authenticated encryption only, plus the same kind of `compat` set.
- The lists are in `profiles/commonssl.toml` and `profiles/tinyssl.toml`. Within a major version an id is never renamed
  or removed, except for a security reason stated in the release notes.

## 2026-12-14: speed

The libraries aim to match or beat OpenSSL using trusted upstream code (OpenSSL, AWS-LC, libcrux, XKCP, ...), copied
unchanged. Every fast variant must pass the original's known-answer tests and a differential test against the base
crate. Speed claims are measured exactly the way `openssl speed` measures ([WHY_FASTER.md](WHY_FASTER.md)).

## Tiers

`safe` and `standard` algorithms are reachable from the safe API. `legacy`, `broken`, `research` and `candidate`
algorithms are reachable only through `nextssl_root_*`. `candidate` means the source was found but not fully proven.
