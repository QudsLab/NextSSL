# g-des: verbatim upstream

- Upstream: https://ftp.nic.funet.fi/pub/crypt/cryptography/symmetric/des/gladman/
- Commit: c40c742a981d80539acce31c05caf87c9ca724b0
- License: NOASSERTION (LICENSE in this folder)
- Files: `des/des.c` -> `des/des.c`, `des/des.h` -> `des/des.h`, `des/key.c` -> `des/key.c`. Modified (portability only): `des/des.c`: `unsigned long` -> `uint32_t`, `#include "des.h"` -> `#include <stdint.h> /* NextSSL patch: uint32_t instead of unsigned long in this folder */ #include "des.h"`; `des/des.h`: `unsigned long` -> `uint32_t`; `des/key.c`: `unsigned long` -> `uint32_t`, `#include "des.h"` -> `#include <stdint.h> #include "des.h"`.
- Algorithm: G-DES (Schaumueller-Bichl): generalized DES, 256-bit block of eight 32-bit parts, 16 rounds, DES key schedule. Spec: https://en.wikipedia.org/wiki/GDES
- Byte order: each round: f of the rightmost part is XORed to the other seven parts, then the block is rotated right by one part; no initial or final permutation
- Gladman's DES; the composition is the shim. With two parts instead of eight the same rounds give DES without its initial and final permutations (checked in the Python version).
