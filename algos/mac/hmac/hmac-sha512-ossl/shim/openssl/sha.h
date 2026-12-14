/*
 * NextSSL stub of OpenSSL's include/openssl/sha.h (not cryptographic code): the SHA-512 part, copied from
 * OpenSSL 3.5.6 (SHA_LBLOCK, SHA512_CBLOCK, SHA_LONG64, SHA512_CTX, digest lengths, the SHA-384/512
 * prototypes), plus incomplete SHA_CTX / SHA256_CTX types for the prototypes in include/crypto/sha.h. The
 * OSSL_DEPRECATEDIN_3_0 annotations are left out.
 */
#ifndef NEXTSSL_OSSL_SHA_H
#define NEXTSSL_OSSL_SHA_H
#include <stddef.h>

#define SHA_LBLOCK 16
#define SHA224_DIGEST_LENGTH 28
#define SHA256_DIGEST_LENGTH 32
#define SHA384_DIGEST_LENGTH 48
#define SHA512_DIGEST_LENGTH 64

typedef struct SHAstate_st SHA_CTX;
typedef struct SHA256state_st SHA256_CTX;

/*
 * SHA-512 treats input data as a
 * contiguous array of 64 bit
 * wide big-endian values.
 */
#define SHA512_CBLOCK (SHA_LBLOCK * 8)
#if (defined(_WIN32) || defined(_WIN64)) && !defined(__MINGW32__)
#define SHA_LONG64 unsigned __int64
#elif defined(__arch64__)
#define SHA_LONG64 unsigned long
#else
#define SHA_LONG64 unsigned long long
#endif

typedef struct SHA512state_st {
    SHA_LONG64 h[8];
    SHA_LONG64 Nl, Nh;
    union {
        SHA_LONG64 d[SHA_LBLOCK];
        unsigned char p[SHA512_CBLOCK];
    } u;
    unsigned int num, md_len;
} SHA512_CTX;

int SHA384_Init(SHA512_CTX *c);
int SHA384_Update(SHA512_CTX *c, const void *data, size_t len);
int SHA384_Final(unsigned char *md, SHA512_CTX *c);
int SHA512_Init(SHA512_CTX *c);
int SHA512_Update(SHA512_CTX *c, const void *data, size_t len);
int SHA512_Final(unsigned char *md, SHA512_CTX *c);
void SHA512_Transform(SHA512_CTX *c, const unsigned char *data);

#endif
