# grain-128a: upstream

- Upstream: https://github.com/rweather/lightweight-crypto
- Commit: x
- License: MIT (LICENSE in this folder)
- Files: `internal-grain128.c` -> `internal-grain128.c`, `internal-grain128.h` -> `internal-grain128.h`, `internal-util.h` -> `internal-util.h`. Not modified.
- Algorithm: Grain-128a (Agren, Hell, Johansson, Meier 2011): 128-bit key, 96-bit IV; the first IV bit selects the mode. Spec: https://doi.org/10.1504/IJWMC.2011.044106
- Byte order: IV0 = 0: the pre-output is the keystream; IV0 = 1: every second pre-output bit after the first 64 (the mode with authentication, see grain-128a-mac)
- The round function and the pre-output function are those of the Grain-128AEAD code (Rhys Weatherley); Grain-128AEAD uses the ones of Grain-128a unchanged.
