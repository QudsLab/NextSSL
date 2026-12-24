# sea-96: verbatim upstream

- Upstream: https://github.com/kmarquet/bloc
- Commit: 6e0e50dc58cdd22ddec4a72fe3c9956aa512ee3e
- License: LGPL-2.1-only (LICENSE in this folder)
- Files: `SEA/sea.c` -> `sea.c`. Not modified.
- Algorithm: SEA(96,16) (CARDIS 2006), 96-bit block, 96-bit key, 51 rounds. Spec: https://doi.org/10.1007/11733447_16
- Byte order: key and blocks are big-endian numbers (word 0 is the lowest 16 bits)
