# mantis-6: verbatim upstream

- Upstream: https://github.com/rweather/skinny-c
- Commit: 99b80702071ee6417e81c4bcfcc07cfc5f1426ba
- License: MIT (LICENSE in this folder)
- Files: `src/mantis-cipher.c` -> `mantis-cipher.c`, `include/mantis-cipher.h` -> `mantis-cipher.h`, `src/skinny-internal.h` -> `skinny-internal.h`. Not modified.
- Algorithm: MANTIS-6 (CRYPTO 2016), 64-bit block, 128-bit key, 64-bit tweak. Spec: https://eprint.iacr.org/2016/660
- Byte order: the byte arrays are passed to the upstream functions as they are
