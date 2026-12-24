# matyas-meyer-oseas: upstream

- Upstream: https://github.com/ab300819/applied-cryptography
- Commit: 3fddc4cda2e1874e978608259034d36c60a4dbba
- License: NOASSERTION: no separate license file in the upstream
- Files: `PATE/mmohash.c` -> `mmohash.c`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Matyas-Meyer-Oseas hash with DES (HAC algorithm 9.41), 64-bit digest. Spec: https://cacr.uwaterloo.ca/hac/about/chap9.pdf
- Byte order: the byte arrays are passed to the upstream functions as they are
- blocks are read big-endian, the arithmetic is 32-bit unsigned (the original is written for a 32-bit big-endian long), the chaining value starts at the fixed IV of MDC-2 (0x52.. and 0x25..) instead of rand()
