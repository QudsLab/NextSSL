# ORIGIN: r5nd1kem4longkey

- package: SUPERCOP crypto_kem/r5nd1kem4longkey (implementation `ref`), the Round5 reference code (Koninklijke Philips N.V. / PQShield)
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from collection/supercop-crypto_kem/r5nd1kem4longkey/ref (Makefile and rebuild script left out)
- also published at https://github.com/round5/code (commit 35e97f07c313ecd651ac66fb55127218f7933dba)
- license: NOASSERTION. Files carry "Copyright (c) 2018/2019, Koninklijke Philips N.V."; no license text ships in the SUPERCOP tree or in the NIST round-2 package. upstream/LICENSE is a NextSSL placeholder; the owner must add the real text. Owner accepts NOASSERTION.
- Not compiled: r5_dem.c, r5_cca_pke.c, cca_encrypt.c (CCA PKE; they need OpenSSL AES-GCM and the KEM does not use them).
- Build defines: NO_OPENSSL_SHAKE (documented upstream option: use libkeccak instead of OpenSSL SHAKE). USE_AES_DRBG stays undefined (upstream default: cSHAKE DRBG).

## XKCP support files

upstream/xkcp/ holds verbatim files from the SUPERCOP-pinned XKCP tree (same tarball, sha256 9a44c3e6...ac8288), directory k/lib/:
high/Keccak/FIPS202/KeccakHash.{c,h}, high/Keccak/KeccakSponge.{c,h,inc}, low/KeccakP-1600/plain-64bits/{KeccakP-1600-opt64.c,KeccakP-1600-SnP.h},
plain-64bits/u6/KeccakP-1600-opt64-config.h, low/KeccakP-1600/common/*.macros, low/common/SnP-Relaned.h, common/{align,brg_endian}.h,
high/Keccak/SP800-185/SP800-185.{c,h,inc}, high/common/Phases.h.
License: CC0 / public domain (XKCP, Keccak Team), plus BSD notice in brg_endian.h. Same files as in algos/kem/titanium/*/upstream/xkcp.
NextSSL-authored shims (not upstream): compat/xkcp/config.h, compat/sha3/*.h, compat/libkeccak.a.headers/*.h, compat/crypto_kem.h, compat/randombytes.h.
