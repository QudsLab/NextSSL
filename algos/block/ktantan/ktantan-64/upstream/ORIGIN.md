# ktantan-64: verbatim upstream

- Upstream: https://github.com/kmarquet/bloc
- Commit: 6e0e50dc58cdd22ddec4a72fe3c9956aa512ee3e
- License: LGPL-2.1-only (LICENSE in this folder)
- Files: `KTANTAN64/ktantan64.c` -> `ktantan64.c`. Not modified.
- Algorithm: KTANTAN64 (CHES 2009), 64-bit block, 80-bit key, 254 rounds. Spec: https://doi.org/10.1007/978-3-642-04138-9_20
- Byte order: key and blocks are big-endian numbers whose bit i is the element i of the designers' bitsliced reference code
