upstream: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz#sha256=9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
license: NOASSERTION
language: c
downloaded: 2026-11-08
variants: 6, without license and not copied: 0. Name-prefix match, verify.

upstream/xkcp/ holds verbatim files from the SUPERCOP-pinned XKCP tree (supercop-20261018.tar.xz), directory k/lib/ (KeccakHash, SimpleFIPS202, KeccakSponge, KeccakP-1600 plain-64bits), copied unchanged from algos/kem/ramstakers216091/ramstakers216091/upstream/xkcp.
NextSSL-authored shims (not upstream): compat/xkcp/config.h, compat/libkeccak.a.headers/*.h.

upstream/gemss128/ is crypto_sign/gemss128/opt of the same SUPERCOP tarball (2026-12-01: the earlier mix lacked the C++ files).
