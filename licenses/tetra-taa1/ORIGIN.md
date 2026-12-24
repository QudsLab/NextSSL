# tetra-taa1: upstream

- Upstream: https://github.com/MidnightBlueLabs/TETRA_crypto
- Commit: defed030f6155ac70ff5d8bea97b348cb92ee1f6
- License: Apache-2.0 (LICENSE in this folder)
- Files: `taa1.c` -> `taa1.c`, `taa1.h` -> `taa1.h`, `hurdle.c` -> `hurdle.c`, `hurdle.h` -> `hurdle.h`, `common.c` -> `common.c`, `common.h` -> `common.h`. Modified (portability only): `taa1.c`: `#include "taa1.h"` -> `#include "taa1.h" #if defined(_MSC_VER) && !defined(__clang__) /* NextSSL patch */ #define __builtin_bswap16(x) ((uint16_t)((uint16_t)(x) >> 8 | (uint16_t)(x) << 8)) #include <stdlib.h> #define __builtin_bswap32(x) _byteswap_ulong(x) #define __builtin_bswap64(x) _byteswap_uint64(x) #endif`.
- Algorithm: TETRA TAA1 authentication: TA11 then TA12, output XRES1 (4 bytes) and DCK1 (10 bytes). Spec: https://www.etsi.org/deliver/etsi_ts/101000_101099/10105301/
- Byte order: key = K, salt = RS, info = RAND1
- The upstream's own test program (tests.c: TA11, TA21, TA31/32, TA51/52, TA61, TA71, TA81/82, TA91/92) passes with these files.
