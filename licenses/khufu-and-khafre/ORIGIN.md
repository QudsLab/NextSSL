# khufu-and-khafre: verbatim upstream

- Upstream: https://github.com/ab300819/applied-cryptography
- Commit: 3fddc4cda2e1874e978608259034d36c60a4dbba
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `KHUFU.C` -> `KHUFU.C`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Khufu (CRYPTO 1990), 64-bit block, 64-bit key, 16 rounds. Spec: https://doi.org/10.1007/3-540-38424-3_34
- Byte order: little-endian 32-bit words
- Zachariassen's 1989 implementation; its author calls the S-box setup (random() seeded with 5 instead of the RAND book) a simplification of the paper. No published vector was found.
