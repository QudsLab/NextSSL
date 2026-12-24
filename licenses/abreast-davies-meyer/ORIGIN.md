# abreast-davies-meyer: upstream

- Upstream: https://github.com/ab300819/applied-cryptography
- Commit: 3fddc4cda2e1874e978608259034d36c60a4dbba
- License: NOASSERTION: no separate license file in the upstream
- Files: `safer.c` -> `safer.c`, `safer.h` -> `safer.h`, `safercmd.c` -> `safercmd.c`. Modified (portability only): `safer.c`: `static unsigned char exp_tab[TAB_LEN]; static unsigned char log_tab[TAB_LEN];` -> `#if defined(_MSC_VER) #define NSL_TLS __declspec(thread) #else #define NSL_TLS __thread #endif static NSL_TLS unsigned char exp_tab[TAB_LEN]; static NSL_TLS unsigned char log_tab[TAB_LEN];`.
- Algorithm: Abreast Davies-Meyer hash with SAFER K-128 (10 rounds), 128-bit digest. Spec: https://doi.org/10.1007/3-540-47555-9_5
- Byte order: the byte arrays are passed to the upstream functions as they are
- The hash step is the one of the command line program safercmd.c (kept for reference, not compiled): last block filled with zeros, then one block with the length in bits (little-endian), start value 0
