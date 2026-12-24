# n-hash: upstream

- Upstream: https://github.com/ab300819/applied-cryptography
- Commit: 3fddc4cda2e1874e978608259034d36c60a4dbba
- License: NOASSERTION: no separate license file in the upstream
- Files: `NHASH/NHASH` -> `NHASH.c.txt`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: N-Hash (NTT, 1990), 8 rounds, 128-bit digest, whole 16-byte blocks. Spec: https://cacr.uwaterloo.ca/hac/about/chap9.pdf
- Byte order: the byte arrays are passed to the upstream functions as they are
- N-Hash defines no padding: the message must be a whole number of blocks. Start value: the second one of the source file (0x52.., 0x25..). The port drops the printing and the global buffers
