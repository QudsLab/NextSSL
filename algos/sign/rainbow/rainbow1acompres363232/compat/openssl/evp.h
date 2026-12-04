/* NextSSL compat header (not upstream code): the three EVP calls rng.c's AES256_ECB makes (AES-256-ECB, one block at a
 * time), over liboqs' plain C AES (copied verbatim under upstream/liboqs/). No OpenSSL here. */
#ifndef NS_OPENSSL_EVP_H
#define NS_OPENSSL_EVP_H
#include <stdlib.h>
#include <string.h>
#include <oqs/aes.h>
typedef struct { unsigned char key[32]; int keyed; } EVP_CIPHER_CTX;
typedef struct { int unused; } EVP_CIPHER;
static inline EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) {
    EVP_CIPHER_CTX *c = (EVP_CIPHER_CTX *)calloc(1, sizeof *c);
    return c;
}
static inline void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *c) {
    if (c != NULL) { memset(c->key, 0, sizeof c->key); free(c); }
}
static inline const EVP_CIPHER *EVP_aes_256_ecb(void) { static const EVP_CIPHER e = {0}; return &e; }
static inline int EVP_EncryptInit_ex(EVP_CIPHER_CTX *c, const EVP_CIPHER *t, void *engine, const unsigned char *key, const unsigned char *iv) {
    (void)t; (void)engine; (void)iv;
    if (c == NULL || key == NULL) return 0;
    memcpy(c->key, key, 32);
    c->keyed = 1;
    return 1;
}
static inline int EVP_EncryptUpdate(EVP_CIPHER_CTX *c, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    if (c == NULL || !c->keyed || inl < 0 || (inl % 16) != 0) return 0;
    OQS_AES256_ECB_enc(in, (size_t)inl, c->key, out);
    *outl = inl;
    return 1;
}
#endif
