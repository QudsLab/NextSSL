# mibs-80: verbatim upstream

- Upstream: https://github.com/kmarquet/bloc
- Commit: 6e0e50dc58cdd22ddec4a72fe3c9956aa512ee3e
- License: LGPL-2.1-only (LICENSE in this folder)
- Files: `MIBS80/mibs80.c` -> `mibs80.c`. Not modified.
- Algorithm: MIBS-80 (CANS 2009), 64-bit block, 80-bit key, 32 rounds. Spec: https://doi.org/10.1007/978-3-642-10433-6_22
- Byte order: key and blocks are big-endian numbers (the upstream arrays are little-endian); the upstream returns the two halves before the final Feistel swap, shim.c swaps them back (checked against an independent implementation)
