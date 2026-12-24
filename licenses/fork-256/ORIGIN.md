# fork-256: upstream

- Upstream: https://github.com/randombit/botan
- Commit: b158a23eb8495b442eaa70bdde077355c77bca7b
- License: BSD-2-Clause (LICENSE in this folder)
- Files: `src/hash/fork256/fork256.cpp` -> `fork256.cpp`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: FORK-256 (Hong et al., FSE 2006), 256-bit digest. Spec: https://doi.org/10.1007/11799313_13
- Byte order: the byte arrays are passed to the upstream functions as they are
- The Merkle-Damgard padding is that of the MDx_HashFunction base class of Botan
