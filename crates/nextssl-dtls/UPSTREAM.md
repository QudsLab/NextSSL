# nextssl-dtls: upstream choice

The DTLS engine is **dimpl 0.9.0** (crates.io, pinned `=0.9.0`, unmodified), repository
https://github.com/algesten/dimpl, license `MIT OR Apache-2.0`. Crate archive sha256
`b2c7b707106416bb46237cf25b702975015079fc5fa8791232b639bc4619c2de` (downloaded 2026-12-20 from
`https://crates.io/api/v1/crates/dimpl/0.9.0/download`). This crate contains no DTLS state machine,
record layer, key schedule or cipher: only a socket loop, certificate pinning and error mapping.

## Candidates compared (crates.io data, 2026-12-20)

| Crate | Version / last release | License | DTLS versions | Crypto | Notes |
|---|---|---|---|---|---|
| **dimpl** | 0.9.0 / 2026-10-25 (6 releases since 2026-08) | MIT OR Apache-2.0 | 1.2 (RFC 6347) and 1.3 (RFC 9147), plus auto-sense | **Pluggable**: public `CryptoProvider` struct of traits (`src/crypto/provider.rs`: `Cipher`, `HashProvider`, `HmacProvider`, `SupportedKxGroup`, `KeyProvider`, `SignatureVerifier`, `SecureRandom`, DTLS 1.2/1.3 suite traits). Built-in providers: `aws-lc-rs` (default) and `rust-crypto`. | Sans-IO, `#![forbid(unsafe_code)]`, 3.3 M downloads, used by the str0m WebRTC stack. Upstream tests include wolfSSL interop for DTLS 1.3 (`tests/dtls13/wolfssl.rs`). No PKI validation (app pins/validates). No RSA, no DHE, no DTLS 1.0. |
| webrtc-dtls | 0.12.0 / 2025-05-14 | MIT OR Apache-2.0 | 1.2 only | Fixed: ring + RustCrypto (p256, p384, aes-gcm, x25519-dalek ...), no provider trait | tokio-async only; no DTLS 1.3; last release 19 months old. |
| tokio-dtls | 0.4.1 / 2026-10-29 | MPL-2.0 | via `dimpl13` | wraps a dimpl fork | 136 downloads; a wrapper, not an engine. |
| udp-dtls | 0.1.0 / 2019-12-06 | MIT | via OpenSSL | OpenSSL C library | unmaintained, needs system OpenSSL. |

Decision: dimpl. It is the only maintained Rust engine with both DTLS 1.2 and 1.3, it is Sans-IO (no async
runtime forced on CommonSSL/TinySSL), and its crypto is a caller-supplied provider, so it can later run on
NextSSL algorithm crates without patching the engine.

## Crypto routing (state: NOT routed to NextSSL)

`Cargo.toml` enables only dimpl's built-in `rust-crypto` provider (aes-gcm, chacha20poly1305, p256, p384,
x25519-dalek, sha2, hmac, hkdf, ecdsa from RustCrypto). `aws-lc-rs` is off (C/cmake build, extra MSVC
toolchain) and so is `rcgen` (needs aws-lc-rs).

So today **nextssl-dtls is a protocol wrapper, not NextSSL crypto**. Do not count it as a NextSSL algorithm
or claim its primitives as NextSSL's.

Routing is possible without touching dimpl: implement `dimpl::crypto::CryptoProvider` with NextSSL crates
(AES-GCM, ChaCha20-Poly1305, SHA-256/384, HMAC, X25519, P-256/P-384 ECDH, ECDSA P-256/P-384 verify/sign,
OS entropy) and pass it with `Config::builder().with_crypto_provider(...)` in `src/lib.rs::config()`.
Limits that stay even then: dimpl's groups are X25519/P-256/P-384 only (no ML-KEM hybrid), signatures are
ECDSA P-256/P-384 only (no ML-DSA), so a DTLS profile cannot meet the CommonSSL/TinySSL quantum-hard rule.
That is an engine limit, recorded here, not hidden.

## What this crate adds

- `Endpoint::client` / `Endpoint::server` over a blocking `std::net::UdpSocket`, explicit `Version`
  (no silent version negotiation).
- Mandatory peer pinning: the exact peer leaf certificate DER must match, or the handshake fails
  (`PeerCertificateMismatch` / `PeerCertificateMissing`). dimpl itself does no PKI validation.
- Every engine error, short write, unknown output and timeout is an explicit `Error`.

## Known gaps

- No chain/PKI validation (pinning only), no PSK API exposed (dimpl supports `PSK_AES128_CCM_8`), no
  DTLS-SRTP keying export exposed.
- One peer per server socket (first datagram wins; datagrams from other addresses are dropped).
- The private key bytes are handed to dimpl; their zeroization is dimpl's responsibility, not checked here.
- Not yet run: build, clippy, the loopback test, fuzz, Miri, interop (OpenSSL `s_server -dtls`).
