# KAT provenance: xaes-256-gcm

Vectors in this folder were extracted from the published file below by a script (no vector typed by hand, none produced by the upstream crate under test).

Sources:
- XAES-256-GCM.md (C2SP specification, section "Test vectors")
  - URL: https://raw.githubusercontent.com/C2SP/C2SP/main/XAES-256-GCM.md (last commit touching the file: fc7f312aff098ed080f3dd5a3da4fd820be17a2e, 2026-07-29)
  - sha256: bcce71811d53d1d19f0298dc52746fd4f92f42bc4aec55abad5d2bd1ab9b2810
  - downloaded: 2026-11-28
  - kat/c2sp-xaes.json holds the two spec vectors (one with MSB1(L)=0, one with MSB1(L)=1).

Not replayed (needs a SHAKE-128 driver; recorded for a later test): the spec's accumulated randomized test.
Deterministic RNG = one SHAKE-128 instance with empty input (stream starts 7f9c2ba4e88f827d616045507605853e); per iteration it
reads key[32], nonce[24], plaintext<0..255> (length byte then bytes), aad<0..255>; the ciphertexts are hashed with a second SHAKE-128.
- 10 000 iterations: e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939
- 1 000 000 iterations: 2163ae1445985a30b60585ee67daa55674df06901b890593e824b8a7c885ab15

The crate's own test (xaes-256-gcm 0.1.0, tests/xaes256gcm.rs) uses the same two vectors.
Crate source: https://crates.io/api/v1/crates/xaes-256-gcm/0.1.0/download, sha256 bc0e35bc669c7ce781caf52f51a1e672237825014c7a8cbb1292e194800d97fe.
