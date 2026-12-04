/* NextSSL compat (not upstream): the EVP calls the NIST rng.c makes (AES-256-ECB of one block),
 * answered by the verbatim PQClean AES (upstream/pqclean/aes.c) instead of OpenSSL. The only caller is rng.c. */
#ifndef NEXTSSL_COMPAT_OPENSSL_EVP_H
#define NEXTSSL_COMPAT_OPENSSL_EVP_H

#include <stdlib.h>
#include <string.h>
#include "aes.h"

typedef struct { unsigned char key[32]; } EVP_CIPHER_CTX;
typedef struct { int tag; } EVP_CIPHER;

static const EVP_CIPHER nextssl_evp_aes_256_ecb_tag = { 256 };

static inline const EVP_CIPHER *EVP_aes_256_ecb(void) { return &nextssl_evp_aes_256_ecb_tag; }

static inline EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) {
    return (EVP_CIPHER_CTX *)calloc(1, sizeof(EVP_CIPHER_CTX));
}

static inline void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx) {
    if (ctx != NULL) {
        volatile unsigned char *p = ctx->key;
        for (size_t i = 0; i < sizeof ctx->key; i++) p[i] = 0;
        free(ctx);
    }
}

static inline int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, void *impl,
                                     const unsigned char *key, const unsigned char *iv) {
    (void)impl; (void)iv;
    if (ctx == NULL || type != &nextssl_evp_aes_256_ecb_tag || key == NULL) return 0;
    memcpy(ctx->key, key, 32);
    return 1;
}

static inline int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                                    const unsigned char *in, int inl) {
    aes256ctx c;
    if (ctx == NULL || out == NULL || in == NULL || outl == NULL || inl != 16) return 0;
    aes256_ecb_keyexp(&c, ctx->key);
    aes256_ecb(out, in, 1, &c);
    aes256_ctx_release(&c);
    *outl = 16;
    return 1;
}

#endif
