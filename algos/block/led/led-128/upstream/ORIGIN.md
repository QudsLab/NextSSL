# led-128: verbatim upstream

- Upstream: https://github.com/kmarquet/bloc
- Commit: 6e0e50dc58cdd22ddec4a72fe3c9956aa512ee3e
- License: LGPL-2.1-only (LICENSE in this folder)
- Files: `LED128/LED128.c` -> `LED128.c`. Not modified.
- Algorithm: LED-128 (CHES 2011), 64-bit block, 128-bit key, 48 rounds. Spec: https://doi.org/10.1007/978-3-642-23951-9_22
- Byte order: the first nibble of a byte is its high half; nibbles fill the 4x4 state row by row
- The upstream has the 2011 round constants; the key-size constants of the 2012 revision (KEY_SIZE>>4 and KEY_SIZE&15 on the first column) are added in shim.c.
