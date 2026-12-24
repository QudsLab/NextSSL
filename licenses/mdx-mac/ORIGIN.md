# mdx-mac: upstream

- Upstream: https://github.com/ab300819/applied-cryptography
- Commit: 3fddc4cda2e1874e978608259034d36c60a4dbba
- License: NOASSERTION: no separate license file in the upstream
- Files: `crypto32/md5mac.cpp` -> `md5mac.cpp`, `crypto32/md5mac.h` -> `md5mac.h`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: MDx-MAC with MD5 (MD5-MAC, Preneel and van Oorschot; ISO/IEC 9797-2 MAC algorithm 1 construction). Spec: Preneel, van Oorschot: MDx-MAC and building fast MACs from hash functions, CRYPTO 1995
- Byte order: digest words little-endian as in MD5
