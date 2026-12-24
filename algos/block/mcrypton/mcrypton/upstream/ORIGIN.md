# mcrypton: verbatim upstream

- Upstream: https://github.com/kmarquet/bloc
- Commit: 6e0e50dc58cdd22ddec4a72fe3c9956aa512ee3e
- License: LGPL-2.1-only (LICENSE in this folder)
- Files: `MCRYPTON128/mCrypton128.c` -> `mCrypton128.c`. Not modified.
- Algorithm: mCrypton (WISA 2005) with a 128-bit key, 64-bit block, 12 rounds. Spec: https://doi.org/10.1007/11604938_19
- Byte order: key words are big-endian; the first nibble of a byte is its high half
