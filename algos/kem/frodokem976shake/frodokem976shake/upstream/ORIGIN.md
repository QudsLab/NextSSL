# ORIGIN: frodokem976shake

- package: SUPERCOP crypto_kem/frodokem976shake
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from collection/supercop-crypto_kem/frodokem976shake
- license: unknown (per-implementation notices kept in upstream/ where present)

## Variant switched (2026-11-29)

The x64/ variant (AES-NI / AVX2 intrinsics, x86-64 only; failed with 'inlining failed ... target specific option mismatch' without -maes/-mavx2) was replaced by SUPERCOP's optimized/ variant of the same scheme (portable C), verbatim from the same supercop-20261018.tar.xz, crypto_kem/frodokem976shake/optimized/. Same api.h sizes. Old x64 tree kept in git history.
