/*
 * NextSSL stand-in for OpenSSL's include/crypto/modes.h, holding only what upstream/crypto/modes/cfb128.c uses (the
 * real header pulls in OpenSSL's generated configuration). The typedefs and the declaration are copied from
 * OpenSSL 3.5.6 include/crypto/modes.h and include/openssl/modes.h.
 */
#ifndef NEXTSSL_OSSL_MODES_H
#define NEXTSSL_OSSL_MODES_H
#include <stddef.h>
#include <string.h>

typedef unsigned int u32;
typedef unsigned char u8;

typedef void (*block128_f)(const unsigned char in[16],
    unsigned char out[16], const void *key);

void CRYPTO_cfb128_encrypt(const unsigned char *in, unsigned char *out,
    size_t len, const void *key,
    unsigned char ivec[16], int *num,
    int enc, block128_f block);
void CRYPTO_cfb128_8_encrypt(const unsigned char *in, unsigned char *out,
    size_t length, const void *key,
    unsigned char ivec[16], int *num,
    int enc, block128_f block);
void CRYPTO_cfb128_1_encrypt(const unsigned char *in, unsigned char *out,
    size_t bits, const void *key,
    unsigned char ivec[16], int *num,
    int enc, block128_f block);
#endif
