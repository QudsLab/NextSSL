# lightmac: upstream

- Upstream: https://github.com/KULeuven-COSIC/lightmac
- Commit: 1376e8b8df69e895665cd8ac0f836f1faf2af1b3
- License: NOASSERTION: no separate license file in the upstream
- Files: `c/src/lightmac.c` -> `lightmac.c`, `c/src/present128.c` -> `present128.c`, `c/src/present.c` -> `present.c`, `c/src/boxes.inc` -> `boxes.inc`, `c/src/verbose.inc` -> `verbose.inc`, `c/include/lightmac.h` -> `lightmac.h`, `c/include/present.h` -> `present.h`, `c/include/utils.h` -> `utils.h`, `c/present128_lightmac_32_64/parameters.h` -> `parameters.h`. Modified (portability only): `present128.c`: `  result = encrypt(bcinput, subkey, 32, 0);` -> `  result = encrypt(bcinput, subkey, 32, 0);   free(subkey);`, `#include <stdint.h>` -> `#include <stdint.h> #include <stdlib.h>`.
- Algorithm: LightMAC with PRESENT-128, 32-bit counters and a 64-bit tag. Spec: https://eprint.iacr.org/2016/190
- Byte order: big-endian
