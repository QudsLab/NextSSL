/*
 * NextSSL stand-in for OpenSSL's include/crypto/modes.h, holding only what upstream/crypto/modes/ctr128.c uses
 * (the real header pulls in OpenSSL's generated configuration). The typedefs and the portable GETU32/PUTU32 are
 * copied from OpenSSL 3.5.6 include/crypto/modes.h and include/openssl/modes.h (the non-BSWAP branch).
 */
#ifndef NEXTSSL_OSSL_MODES_H
#define NEXTSSL_OSSL_MODES_H
#include <stddef.h>
#include <string.h>

typedef unsigned int u32;
typedef unsigned char u8;

typedef void (*block128_f)(const unsigned char in[16],
    unsigned char out[16], const void *key);

typedef void (*ctr128_f)(const unsigned char *in, unsigned char *out,
    size_t blocks, const void *key,
    const unsigned char ivec[16]);

#define GETU32(p) ((u32)(p)[0] << 24 | (u32)(p)[1] << 16 | (u32)(p)[2] << 8 | (u32)(p)[3])
#define PUTU32(p, v) ((p)[0] = (u8)((v) >> 24), (p)[1] = (u8)((v) >> 16), (p)[2] = (u8)((v) >> 8), (p)[3] = (u8)(v))

void CRYPTO_ctr128_encrypt(const unsigned char *in, unsigned char *out,
    size_t len, const void *key,
    unsigned char ivec[16],
    unsigned char ecount_buf[16], unsigned int *num,
    block128_f block);

void CRYPTO_ctr128_encrypt_ctr32(const unsigned char *in, unsigned char *out,
    size_t len, const void *key,
    unsigned char ivec[16],
    unsigned char ecount_buf[16],
    unsigned int *num, ctr128_f ctr);
#endif
