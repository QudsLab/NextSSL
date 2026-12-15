/*
 * NextSSL stub of OpenSSL's include/openssl/sha.h (not cryptographic code): the SHA-256 part, copied from
 * OpenSSL 3.5.6 (SHA_LONG, SHA_LBLOCK, SHA256_CBLOCK, SHA256_CTX, digest lengths, the SHA-224/256
 * prototypes, SHA_CBLOCK, SHA256_192_DIGEST_LENGTH), plus incomplete SHA_CTX / SHA512_CTX types for the prototypes in include/crypto/sha.h. The
 * OSSL_DEPRECATEDIN_3_0 annotations are left out.
 */
#ifndef NEXTSSL_OSSL_SHA_H
#define NEXTSSL_OSSL_SHA_H
#include <stddef.h>

#define SHA_LONG unsigned int
#define SHA_LBLOCK 16
#define SHA_CBLOCK (SHA_LBLOCK * 4)

#define SHA256_192_DIGEST_LENGTH 24
#define SHA224_DIGEST_LENGTH 28
#define SHA256_DIGEST_LENGTH 32
#define SHA384_DIGEST_LENGTH 48
#define SHA512_DIGEST_LENGTH 64

typedef struct SHAstate_st SHA_CTX;
typedef struct SHA512state_st SHA512_CTX;

#define SHA256_CBLOCK (SHA_LBLOCK * 4) /* SHA-256 treats input data as a  \
                                        * contiguous array of 32 bit wide \
                                        * big-endian values. */

typedef struct SHA256state_st {
    SHA_LONG h[8];
    SHA_LONG Nl, Nh;
    SHA_LONG data[SHA_LBLOCK];
    unsigned int num, md_len;
} SHA256_CTX;

int SHA224_Init(SHA256_CTX *c);
int SHA224_Update(SHA256_CTX *c, const void *data, size_t len);
int SHA224_Final(unsigned char *md, SHA256_CTX *c);
int SHA256_Init(SHA256_CTX *c);
int SHA256_Update(SHA256_CTX *c, const void *data, size_t len);
int SHA256_Final(unsigned char *md, SHA256_CTX *c);
void SHA256_Transform(SHA256_CTX *c, const unsigned char *data);

unsigned char *SHA224(const unsigned char *d, size_t n, unsigned char *md);
unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md);

#endif
