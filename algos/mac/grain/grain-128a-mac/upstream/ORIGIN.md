# grain-128a-mac: upstream

- Upstream: https://github.com/rweather/lightweight-crypto
- Commit: x
- License: MIT (LICENSE in this folder)
- Files: `internal-grain128.c` -> `internal-grain128.c`, `internal-grain128.h` -> `internal-grain128.h`, `internal-util.h` -> `internal-util.h`. Not modified.
- Algorithm: Authentication of Grain-128a (Agren, Hell, Johansson, Meier 2011), 32-bit tag. Spec: https://doi.org/10.1504/IJWMC.2011.044106
- Byte order: key = K (16) || IV (12, first bit 1)
- The round function and the pre-output function are those of the Grain-128AEAD code (Rhys Weatherley); Grain-128AEAD uses the ones of Grain-128a unchanged.
