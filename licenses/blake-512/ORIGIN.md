upstream: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz#sha256=9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
license: NOASSERTION
language: c
downloaded: 2026-11-08
variants: 1, without license and not copied: 0. Name-prefix match, verify.

## Variant switched (2026-11-29)

Only blake512/api.h had been imported (no source file, so the build produced an empty library). The SUPERCOP ref variant (crypto_hash/blake512/ref: hash.c, api.h) is now wired, plus the cryptoint/ support files, copied byte-identical from the same pinned package (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288) like crate blake256. blake512/api.h was removed (replaced by ref/api.h, same content).
