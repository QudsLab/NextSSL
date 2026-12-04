# ORIGIN: luov6468330

- package: SUPERCOP crypto_sign/luov6468330 (nistpqc1 marker: NIST PQC round 1 LUOV submission, parameter set luov-64-68-330)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from collection/supercop-crypto_sign/luov6468330/ref (the unused `namespacing` macro file is left out)
- license: unknown (no license file in the submission; owner policy accepts NOASSERTION)

## XKCP support files

upstream/xkcp/ holds verbatim files from the SUPERCOP-pinned XKCP tree (same files as crypto_kem/titaniumccahi/upstream/xkcp), CC0 / public domain (Keccak Team), plus a BSD notice in brg_endian.h. NextSSL-authored shims (not upstream): compat/xkcp/config.h, compat/libkeccak.a.headers/*.h, compat/crypto_sign.h, compat/randombytes.h.
Patches: upstream.patches (alignment-safe Keccak, applied to a copy at build time; files on disk stay verbatim).
