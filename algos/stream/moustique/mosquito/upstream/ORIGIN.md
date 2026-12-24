# mosquito: upstream

- Upstream: https://github.com/LittleBigBug/QuickBMS
- Commit: 5315ffe664b88dc09ae783ad17d9dfd252b1c927
- License: NOASSERTION: no separate license file in the upstream
- Files: `include/ecrypt-config.h` -> `ecrypt-config.h`, `include/ecrypt-machine.h` -> `ecrypt-machine.h`, `include/ecrypt-portable.h` -> `ecrypt-portable.h`, `submissions/mosquito/mosquito/ecrypt-ssyn.h` -> `ecrypt-ssyn.h`, `submissions/mosquito/mosquito/mosquito.c` -> `mosquito.c`. Not modified.
- Algorithm: Mosquito (eSTREAM phase 1), self-synchronizing stream cipher, 96-bit key, 104-bit IV. Spec: https://www.ecrypt.eu.org/stream/mosquito.html
- Byte order: the byte arrays are passed to the upstream functions as they are
