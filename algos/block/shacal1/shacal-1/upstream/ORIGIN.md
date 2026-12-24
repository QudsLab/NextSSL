# shacal-1: verbatim upstream

- Upstream: https://github.com/cantora/avr-crypto-lib
- Commit: b14938245d00969fde184d6c8490ff0d1a7ab7e1
- License: GPL-3.0-or-later (LICENSE in this folder)
- Files: `shacal1/shacal1_enc.c` -> `shacal1_enc.c`, `shacal1/shacal1_enc.h` -> `shacal1_enc.h`, `sha1/sha1.c` -> `sha1.c`, `sha1/sha1.h` -> `sha1.h`. Not modified.
- Algorithm: SHACAL-1 (NESSIE), 160-bit block, 512-bit key, 80 steps. Spec: https://www.cosic.esat.kuleuven.be/nessie/
- Byte order: the byte arrays are passed to the upstream functions as they are
