upstream: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz#sha256=9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
license: NOASSERTION
language: c
downloaded: 2026-11-08
variants: 2, without license and not copied: 0. Name-prefix match, verify.

## Variant switched (2026-11-29)

The bitslice variant (needs the assembly files finalize.s / lane256compress.s, which are not compiled: undefined symbols finalize, lane256_compress) was replaced by SUPERCOP's portable C variant crypto_hash/lane256/c (lane.c, lane.h; api.h and nist.c are byte-identical to the previous ones), verbatim from the same pinned package (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288).
