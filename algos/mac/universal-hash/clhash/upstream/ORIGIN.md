# clhash: upstream

- Upstream: https://github.com/lemire/clhash
- Commit: c35030af08df1503e7b880435a804431f7ac73ca
- License: Apache-2.0 (LICENSE in this folder)
- Files: `src/clhash.c` -> `src/clhash.c`, `include/clhash.h` -> `include/clhash.h`. Modified (portability only): `src/clhash.c`: `#if defined(__x86_64__) || defined(__i386__) || defined(_M_X64) || defined(_M_IX86) ` -> `#if 1 /* NextSSL patch: the portable intrinsics of compat/immintrin.h on every target */ `, `enum {CLHASH_DEBUG=0};` -> `enum {CLHASH_DEBUG=0}; /* NextSSL patch: comment only */`.
- Algorithm: CLHASH (Lemire, Kaser): 64-bit almost-universal hash over GF(2^64). Spec: https://doi.org/10.1007/s13389-015-0110-5
- Byte order: key = 1064 bytes of random key material in the memory layout of the upstream; the tag is the 64-bit result, little-endian
- A keyed universal hash: use a fresh key or mask for every tag; it is not a MAC on its own.
