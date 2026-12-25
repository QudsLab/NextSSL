# Changelog

What changed in each release of NextSSL, CommonSSL and TinySSL, and what an upgrade means for you. Downloads:
<https://github.com/QudsLab/NextSSL/releases>. Fixed and open findings: [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md).

Every release so far is a beta: no external audit, not for production use. No vulnerability fixed in these releases
had a CVE or a published advisory for NextSSL when the release was made.

## Unreleased (0.0.4, in development on `dev`)

- NextSSL: 4,340 algorithms (0.0.3 development tree: 3,523); 2,586 of them replay published test vectors.
- CommonSSL: 415 algorithms (was 217). TinySSL: 232 (was 137). New in both: composite ML-DSA signatures (RFC 10073), XMSS
  (RFC 8391), AES key wrap, CMAC, GMAC, more HMAC/HKDF sizes, ARIA and Camellia modes. The libraries grew accordingly.
- New: `nextssl_hash_label` and `nextssl_hash_label_verify`, a hash result that names its algorithm
  (`nxh1:sha3-512:...`) and can still be checked after the recommended hash changes; `nextssl_default_algorithm` returns
  what the library recommends per role. Python has them as named functions, other languages through `call`. How profiles
  and labels work: [docs/PROFILES.md](https://github.com/QudsLab/NextSSL/blob/dev/docs/PROFILES.md).
- nextssl-tls: optional QUIC packet protection (RFC 9001) and an optional `compat` client for classical web servers.
- `evidence` is stricter: vectors made by this project itself no longer count as "KAT verified".
- **Security fixes in signature ids behind the root API:** `gcksign-*` accepted a crafted signature of the empty message;
  105 ids and seven more families accepted shortened signatures that made the upstream read past its buffer; `rainbow5640`,
  `rainbow6440`, `3icp`, `tts6440` and `4hfe` wrote six bytes past an array. Details: [docs/KNOWN_ISSUES.md](https://github.com/QudsLab/NextSSL/blob/dev/docs/KNOWN_ISSUES.md).
- **Security fix in KEM ids behind the root API:** 56 research and broken KEMs (53 of them in 0.0.3) returned an all-zero shared
  secret, not an error, for a ciphertext their upstream rejected. `ntrukem443` and `ntrukem743` could also crash the process
  and print secret-derived values. If you use one of them, upgrade. Details: [docs/KNOWN_ISSUES.md](https://github.com/QudsLab/NextSSL/blob/dev/docs/KNOWN_ISSUES.md).
- **Security fix in LIMA (8 research ids behind the root API, all in 0.0.3):** a crafted ciphertext could write past an array in
  `decaps`. If you use LIMA, upgrade.
- `frodo-ccs16` gave other keys on Windows than on Linux; both now follow the Linux result.
- `base85`: invalid text whose group exceeds 32 bits is an error in every build. Before, a build with overflow checks
  (debug) panicked; release builds already rejected it.
- Security updates: `curve25519-dalek` 5.1.0 (RUSTSEC-2026-0620), `p521` 0.14.1 (RUSTSEC-2026-0662), `serde_json` 1.0.157
  (RUSTSEC-2026-0649, -0650, -0659). Some research and candidate ids still use affected versions: [docs/KNOWN_ISSUES.md](https://github.com/QudsLab/NextSSL/blob/dev/docs/KNOWN_ISSUES.md).
- `ecdh-secp192r1`, `ecdh-brainpoolp192r1`, `ecdh-brainpoolp192t1` and `trivium` are `legacy` now: below today's minimum
  strength, so only the root API reaches them.
- **Upgrade:** recommended because of the security updates. If you use one of the four ids above, move to a stronger one.

## CommonSSL 0.0.3 (2026-12-16)

- Faster ML-KEM-768/1024 (mlkem-native), X25519 (s2n-bignum), AES-256-GCM and AES-256-CTR (Linux kernel assembly),
  HMAC-SHA-256 (OpenSSL assembly) and SLH-DSA 192/256-bit sets (AVX2). A CPU without the instructions uses the portable code.
- Faster AES-256-XTS and AES-256-GCM for short messages.
- 254 algorithms (0.0.2: 244).
- **Upgrade:** recommended for speed. The new implementations follow the same standards, so keys, ciphertexts and
  signatures stay compatible.

## TinySSL 0.0.3 (2026-12-16)

- Faster ML-KEM-768/1024, X25519, AES-256-GCM, AES-256-CTR, HMAC-SHA-256 and SLH-DSA 256-bit sets, from the same
  sources as CommonSSL 0.0.3.
- 155 algorithms.
- **Upgrade:** recommended for speed. Keys, ciphertexts and signatures stay compatible.

## CommonSSL 0.0.2 and TinySSL 0.0.2 (2026-12-15)

- First release of both products: TLS 1.3 with post-quantum key exchange and signatures, a C library and Python wheels.
- CommonSSL holds 244 algorithms.

## NextSSL 0.0.3 (2026-12-13)

- The memory errors that the sanitizers found in upstream code after 0.0.2 are fixed. Eighteen more algorithms, checked
  separately, had errors when verifying a damaged signature; those are fixed too.
- `shamir` picks its coefficients without bias.
- Packages for more languages: Ruby, Java, Rust, Dart, Elixir and Lua.
- No API change.
- **Upgrade:** recommended for everyone on 0.0.2, because of the memory errors. Results for valid input are unchanged.

## NextSSL 0.0.2 (2026-12-12)

- Packages for Python, npm, JSR, Go, PHP and .NET.
- One WebAssembly module per algorithm, and a separate library for copyleft algorithms.
- Many memory errors and platform bugs in upstream code are fixed (Windows, arm64, WebAssembly).
- Known at release: sanitizer findings in some algorithms of the root API, fixed in 0.0.3.
- **Upgrade:** use 0.0.3 or later instead.

## NextSSL 0.0.1 (2026-11-26)

- First beta of the remake: one C ABI over the whole algorithm archive, built for every supported platform.
