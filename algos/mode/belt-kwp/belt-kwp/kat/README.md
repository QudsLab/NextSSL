# KAT provenance: belt-kwp

Vectors were extracted by script (no vector typed by hand, none produced by the crate under test).

Sources:
- STB 34.101.31-2020 (belt), annex tables A.21 and A.22 (belt-KWP). The standard: https://apmi.bsu.by/assets/files/std/belt-spec371.pdf
- RustCrypto belt-kwp 0.2.1 tests/mod.rs (crates.io crate, the file the values were read from; the crate under test, but its test constants come from the standard)
- Independent cross-check: bee2 test/crypto/belt_test.c at commit 4341f7a5c300f8e6dc292559e671eb899d831433
  - URL: https://raw.githubusercontent.com/agievich/bee2/4341f7a5c300f8e6dc292559e671eb899d831433/test/crypto/belt_test.c
  - sha256: 8b3ba3bc0f70058d2b829060cfc2ddb51f82fc105922b2821402a66e2e8a6ecc
  - agrees with the A.21 wrapped output and the A.22 unwrapped key and header (checked by the generator).
  - downloaded: 2026-11-28

Only two published vectors exist (A.21 wrap, A.22 unwrap); `invalid` entries are those ciphertexts with one bit flipped or with a wrong header.
