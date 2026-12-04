# KAT provenance: opaque-p256-sha256

The registry check for a PAKE is a two-party round trip (matching session keys, wrong password rejected); it does not
replay a fixed vector.

Published vectors, kept for a later replay:
- rfc9807-p256-vectors.json: RFC 9807 appendix C.1 real test vectors with OPRF P256-SHA256, extracted by script (no
  vector typed by hand): rfc9807-c1-5, rfc9807-c1-6.
  - URL: https://www.rfc-editor.org/rfc/rfc9807.txt
  - sha256: 424103278391d8955713ea8b3a85509e5178fab536be42144b99d298458acc03
  - downloaded: 2026-11-28

Why they are not replayed: the RFC vectors use KSF Identity (no stretching) and fix every random draw (blinds, nonces,
key-share seeds), while this adapter uses Argon2 and draws its randomness from one seeded ChaCha20 stream. A replay
needs a test-only cipher suite with the Identity KSF and an RNG that yields the draws in opaque-ke's order. Until that
exists the algorithm stays tier `unverified` (same as opaque-ristretto255-sha512).
