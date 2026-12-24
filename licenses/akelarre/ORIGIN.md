# akelarre: verbatim upstream

- Upstream: https://github.com/JustSlavic/akelarre_cipher
- Commit: 87a9f599168b8a49ef2c07f67c1faa08cd127291
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `akelarre.c` -> `akelarre.c`, `akelarre.h` -> `akelarre.h`, `keygen.c` -> `keygen.c`, `keygen.h` -> `keygen.h`. Modified (portability only): `keygen.c`: `g->__tmp[i++] = g->__tmp[i++] = g->master_key[j++];` -> `g->__tmp[i] = g->__tmp[i + 1] = g->master_key[j++]; i += 2;`.
- Algorithm: Akelarre (SAC 1996), 128-bit block, 128-bit key, 4 rounds. Spec: https://doi.org/10.1007/BFb0052359
- Byte order: little-endian words, as the upstream reads its files
- The upstream line had two unsequenced increments (undefined in C). The upstream default is 1 round; 4 is the number in the paper. No published vector was found.
