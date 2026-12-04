# ORIGIN: limasp1306cca

- package: SUPERCOP crypto_kem/limasp1306cca
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from crypto_kem/limasp1306cca/ref of the extracted tarball (plus cryptoint/ support headers from the same tree)
- license: unknown (per-implementation notices kept in upstream/ where present)

## XKCP support files

upstream/xkcp/ holds verbatim files from the SUPERCOP-pinned XKCP tree (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288), directory k/lib/ (KeccakHash, KeccakSponge, KeccakP-1600 plain-64bits, SP800-185), copied unchanged from algos/kem/round5/r5n13kem0d/upstream/xkcp.
License: CC0 / public domain (XKCP, Keccak Team), plus BSD notice in brg_endian.h. The package expects the XKCP static library `libkeccak.a` and its headers (`libkeccak.a.headers/*`), which its own build system generates; this tree compiles the same sources instead.
NextSSL-authored shims (not upstream): compat/xkcp/config.h, compat/libkeccak.a.headers/*.h.
