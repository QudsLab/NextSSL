# KAT provenance: hpke-p256-sha256-chacha20poly1305

- source: https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json (the RFC 9180 vector set from the authors' repository; Appendix A.5 is this suite)
- sha256 of the downloaded file: 61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6 (downloaded 2026-11-28)
- selection: the entry with mode 0 (base), kem_id 16 (DHKEM P-256, HKDF-SHA256), kdf_id 1 (HKDF-SHA256), aead_id 3 (ChaCha20-Poly1305); copied unmodified into vectors.json
- independent: yes, produced by the draft authors' reference code, not by the `hpke` crate
- status: recorded, not replayed; no vector typed by hand
