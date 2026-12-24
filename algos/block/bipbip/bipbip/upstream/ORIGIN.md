# bipbip: verbatim upstream

- Upstream: https://gitlab.science.ru.nl/shahramr/bipbip_tweakable_block_cipher
- Commit: 6ae3618121bb402a2e0be1cc6c7ba237da35cd8a
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `BipBip.cpp` -> `BipBip.cpp`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: BipBip (CHES 2022), 24-bit block, 256-bit key, 40-bit tweak, 11 rounds. Spec: https://doi.org/10.46586/tches.v2022.i4.326-368
- Byte order: block and tweak big-endian, the key four little-endian 64-bit words MK[0..3]
- The designers' reference code; only the one C++ reference parameter changed to a return value. No published vector was found in the repository.
