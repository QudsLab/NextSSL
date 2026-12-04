# ORIGIN: lsh-512-384

- package: SUPERCOP crypto_hash/lsh512 (KISA/NSR LSH reference code, ref/ implementation)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from algos/hash/lsh512/lsh512/upstream/ref (same files, which are verbatim from the tarball above)
- not copied: ref/lsh.c (a byte-identical duplicate of lsh-impl.c in SUPERCOP), ref/wrapper.c (SUPERCOP wrapper hard-wired to the full-width variant; replaced by compat/wrapper.c, ours)
- license: MIT, Copyright (c) 2016 NSR (National Security Research Institute); the text is in upstream/LICENSE
