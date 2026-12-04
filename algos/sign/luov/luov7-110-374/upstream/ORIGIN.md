# ORIGIN: luov7-110-374

- package: LUOV (NIST PQC round 2, version 2.1 of 2019-08-29), parameter set LUOV-7-110-374, Keccak (SHAKE128/256) PRNG variant, message recovery off, Reference_Implementation
- source URL: https://github.com/WardBeullens/LUOV commit d4f397b1160ed97acb3c2a84ae774dc0a1e107e8 ("LUOV version 2.1"), fetched as https://codeload.github.com/WardBeullens/LUOV/zip/d4f397b116
- archive sha256: 93707b624aba9da1c0affe61b52923955542cd7e4ecc85173eecc0b9f89411db
- copied verbatim: Reference_Implementation/luov-7-110-374-keccak/ (rng.c, PQCgenKAT_sign.c, test.c, test_precompute.c, Makefile left out) and the XKCP subtree files needed for KeccakHash (lib/high/Keccak, lib/low/KeccakP-1600 Optimized64 + ufull config, lib/common)
- KAT: KAT/luov-7-110-374-keccak/PQCsignKAT_32.rsp of the same commit
- license: none in the repository (NOASSERTION); XKCP part CC0/public domain with BSD brg_endian.h
- NextSSL-authored, not upstream: shim.c, glue.rs, build.rs, compat/*, upstream.patches (alignment-safe Keccak, applied to a copy at build time)
