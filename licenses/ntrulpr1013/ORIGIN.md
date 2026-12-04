# ORIGIN: ntrulpr1013

- package: SUPERCOP crypto_kem/ntrulpr1013 (implementation ref; AES-256-CTR from PQClean common/aes.c)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from crypto_kem/ntrulpr1013/ref of the extracted tarball, plus cryptoint/ headers, crypto_hash/sha512/ref, crypto_hashblocks/sha512/ref and crypto_sort/uint32/compact from the same tree (support/)
- license: SUPERCOP public-domain statement (upstream/LICENSE: LicenseRef-PD-hp OR CC0-1.0 OR 0BSD OR MIT-0 OR MIT)
- upstream/common/aes.{c,h}: PQClean https://github.com/PQClean/PQClean commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f, common/aes.c and common/aes.h verbatim (MIT, BearSSL-derived, see upstream/common/LICENSE-aes). SUPERCOP has no portable AES-256-CTR (only OpenSSL, Crypto++ and x86 intrinsics code); ns_aes256ctr.c (ours, glue only) maps crypto_stream_aes256ctr onto it.
- NextSSL files (not upstream): compat/*.h, ns_support_*.c (compile the support code under its SUPERCOP names), shim.c (randombytes), build.rs, glue.rs, ns_aes256ctr.c
