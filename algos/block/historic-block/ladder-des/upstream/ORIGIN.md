# ladder-des: verbatim upstream

- Upstream: https://ftp.nic.funet.fi/pub/crypt/cryptography/symmetric/des/gladman/
- Commit: c40c742a981d80539acce31c05caf87c9ca724b0
- License: NOASSERTION (LICENSE in this folder)
- Files: `des/des.c` -> `des/des.c`, `des/des.h` -> `des/des.h`, `des/key.c` -> `des/key.c`. Modified (portability only): `des/des.c`: `unsigned long` -> `uint32_t`, `#include "des.h"` -> `#include <stdint.h> /* NextSSL patch: uint32_t instead of unsigned long in this folder */ #include "des.h"`; `des/des.h`: `unsigned long` -> `uint32_t`; `des/key.c`: `unsigned long` -> `uint32_t`, `#include "des.h"` -> `#include <stdint.h> #include "des.h"`.
- Algorithm: Ladder-DES (Ritter 1994): 128-bit block, four-round Feistel network with DES as the round function, four DES keys. Spec: https://en.wikipedia.org/wiki/Ladder-DES
- Byte order: left half ^= DES(K1, right), right ^= DES(K2, left), left ^= DES(K3, right), right ^= DES(K4, left); no final swap
- Gladman's DES; the composition is the shim.
