# abc-v2: upstream

- Upstream: https://github.com/LittleBigBug/QuickBMS
- Commit: 5315ffe664b88dc09ae783ad17d9dfd252b1c927
- License: NOASSERTION: no separate license file in the upstream
- Files: `include/ecrypt-config.h` -> `ecrypt-config.h`, `include/ecrypt-machine.h` -> `ecrypt-machine.h`, `include/ecrypt-portable.h` -> `ecrypt-portable.h`, `submissions/abc/v2/ecrypt-sync.h` -> `ecrypt-sync.h`, `submissions/abc/v2/abc.h` -> `abc.h`, `submissions/abc/v2/abc-tables.h` -> `abc-tables.h`, `submissions/abc/v2/abc-v2.c` -> `abc-v2.c`. Not modified.
- Algorithm: ABC version 2 (eSTREAM phase 1 tweak), 128-bit key, 128-bit IV. Spec: https://www.ecrypt.eu.org/stream/abc.html
- Byte order: the byte arrays are passed to the upstream functions as they are
