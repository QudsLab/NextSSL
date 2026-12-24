# klein-80: verbatim upstream

- Upstream: https://github.com/kmarquet/bloc
- Commit: 6e0e50dc58cdd22ddec4a72fe3c9956aa512ee3e
- License: LGPL-2.1-only (LICENSE in this folder)
- Files: `KLEIN80/klein80.c` -> `klein80.c`. Not modified.
- Algorithm: KLEIN-80 (RFIDSec 2011), 64-bit block, 80-bit key, 16 rounds. Spec: https://doi.org/10.1007/978-3-642-25286-0_1
- Byte order: the byte arrays are passed to the upstream functions as they are
