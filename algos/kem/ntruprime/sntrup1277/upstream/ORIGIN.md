# ORIGIN: sntrup1277

- package: SUPERCOP crypto_kem/sntrup1277 (implementation ref)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from crypto_kem/sntrup1277/ref of the extracted tarball (api.h from crypto_kem/sntrup1277/avx, which ref/api.h symlinks to), plus cryptoint/ headers, crypto_hash/sha512/ref, crypto_hashblocks/sha512/ref and crypto_sort/uint32/compact from the same tree (support/)
- license: SUPERCOP public-domain statement (upstream/LICENSE: LicenseRef-PD-hp OR CC0-1.0 OR 0BSD OR MIT-0 OR MIT)
- NextSSL files (not upstream): compat/*.h, ns_support_*.c (compile the support code under its SUPERCOP names), shim.c (randombytes), build.rs, glue.rs
