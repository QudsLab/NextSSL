# iclass-cipher: upstream

- Upstream: https://github.com/RfidResearchGroup/proxmark3
- Commit: f9fe6af50ea33d1026917cb50974ff9db7463806
- License: GPL-3.0-or-later (LICENSE in this folder)
- Files: `client/src/loclass/cipher.c` -> `cipher.c`, `client/src/loclass/cipher.h` -> `cipher.h`. Not modified.
- Algorithm: HID iCLASS cipher used as MAC, 64-bit diversified key, 32-bit tag. Spec: https://www.cs.bham.ac.uk/~garciaf/publications/dismantling.iClass.pdf
- Byte order: the byte arrays are passed to the upstream functions as they are
