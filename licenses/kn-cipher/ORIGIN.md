# kn-cipher: verbatim upstream

- Upstream: https://github.com/doslahtm/KN_Cipher
- Commit: 229996bb4972c7cca7ca87cc9cbc84afd0f568c4
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `main.c` -> `main.c`. Not modified.
- Algorithm: KN-Cipher (Nyberg, Knudsen 1995), 64-bit block, six 32-bit round keys, 6 rounds. Spec: https://doi.org/10.1007/BF00204800
- Byte order: little-endian 32-bit words
- The cipher ends with exchanged halves, so decryption is encryption with the round keys reversed. The key is the six independent round keys. No published vector was found.
