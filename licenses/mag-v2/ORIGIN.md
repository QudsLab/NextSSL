# mag-v2: upstream

- Upstream: https://github.com/LittleBigBug/QuickBMS
- Commit: 5315ffe664b88dc09ae783ad17d9dfd252b1c927
- License: NOASSERTION: no separate license file in the upstream
- Files: `include/ecrypt-config.h` -> `ecrypt-config.h`, `include/ecrypt-machine.h` -> `ecrypt-machine.h`, `include/ecrypt-portable.h` -> `ecrypt-portable.h`, `submissions/mag/v2/ecrypt-sync.h` -> `ecrypt-sync.h`, `submissions/mag/v2/mag.c` -> `mag.c`. Not modified.
- Algorithm: MAG (eSTREAM phase 1), version 2 of the code, 128-bit key, 32-bit IV. Spec: https://www.ecrypt.eu.org/stream/mag.html
- Byte order: the byte arrays are passed to the upstream functions as they are
