# mcmambo: upstream

- Upstream: https://github.com/wbl/Mambo
- Commit: 1b8cc87f53e35744c77eb385bd3b92544f90467d
- License: NOASSERTION: no separate license file in the upstream
- Files: `encrypt.c` -> `encrypt.c`, `impl.c` -> `impl.c`, `impl.h` -> `impl.h`, `crypto_aed.h` -> `crypto_aed.h`, `api.h` -> `api.h`. Modified (portability only): `encrypt.c`: `for(ull i=0; i+64<adlen; i+=64)` -> `for(ull i=0; i+64<=adlen; i+=64) /* NextSSL patch: the last whole block was left out */`, `for(where=63; !tmp[where]; where--);   if(! where>64)     for(ull i=0; i<remainder; i++)` -> `/* NextSSL patch: no read below tmp[0]; the plaintext length is where, not the AD remainder */   for(where=63; where && !tmp[where]; where--);     for(ull i=0; i<where; i++)`.
- Algorithm: McMambo V1 (CAESAR round 1): 64-byte tweakable block cipher in an MCM-like mode. Spec: https://competitions.cr.yp.to/round1/mcmambov1.pdf
- Byte order: the byte arrays are passed to the upstream functions as they are
- Two bugs of the upstream are patched: associated data of a whole number of blocks lost its last block, and decryption copied the wrong number of bytes. Plaintext must be a multiple of 64 bytes; the 128 bytes of overhead are the padding block and the 64-byte tag.
