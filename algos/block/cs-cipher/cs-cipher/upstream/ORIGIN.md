# cs-cipher: verbatim upstream

- Upstream: https://github.com/cantora/avr-crypto-lib
- Commit: b14938245d00969fde184d6c8490ff0d1a7ab7e1
- License: GPL-3.0-or-later (LICENSE in this folder)
- Files: `cscipher/cscipher.h` -> `cscipher.h`, `cscipher/cscipher_sbox.c` -> `cscipher_sbox.c`, `cscipher/cscipher_sbox.h` -> `cscipher_sbox.h`, `cscipher/cscipher_small.c` -> `cscipher_small.c`, `memxor/memxor.h` -> `memxor.h`, `memxor/memxor_c.c` -> `memxor_c.c`. Not modified.
- Algorithm: CS-Cipher (FSE 1998), 64-bit block, 128-bit key, 8 rounds. Spec: https://doi.org/10.1007/3-540-69710-1_13
- Byte order: the byte arrays are passed to the upstream functions as they are
