# cryptopro-key-wrap: upstream

- Upstream: https://github.com/gost-engine/engine
- Commit: 5b44bcafed9bce7e5468cd1df0754aef38beb7e0
- License: Apache-2.0 (LICENSE in this folder)
- Files: `gost89.c` -> `gost89.c`, `gost89.h` -> `gost89.h`, `gost_keywrap.c` -> `gost_keywrap.c`, `gost_keywrap.h` -> `gost_keywrap.h`, `gost_visibility.h` -> `gost_visibility.h`, `gost_value_barrier.h` -> `gost_value_barrier.h`, `gost_simd_wipe.h` -> `gost_simd_wipe.h`, `gost89_hw.h` -> `gost89_hw.h`. Not modified.
- Algorithm: CryptoPro key wrap with GOST 28147-89 (TC26 S-box Z). Spec: RFC 4357 section 6.3 and 6.4; RFC 7836 section 4.6
- Byte order: the byte arrays are passed to the upstream functions as they are
