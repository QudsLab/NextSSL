/* NextSSL compat header (not upstream code): AES-128-ECB of the matrix A and AES-256-CTR of the noise over the AES of PQClean (compat/aes.c, verbatim). */
#ifndef NS_OPENSSL_EVP_H
#define NS_OPENSSL_EVP_H
#include <stdlib.h>
#include <string.h>
#include "../aes.h"
typedef struct { unsigned char key[32]; int ctr; } EVP_CIPHER_CTX;
static inline EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) { return (EVP_CIPHER_CTX *)calloc(1, sizeof(EVP_CIPHER_CTX)); }
static inline void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *c) { volatile unsigned char *p = c->key; size_t i; for (i = 0; i < 32; i++) p[i] = 0; free(c); }
#define OPENSSL_malloc malloc
#define OPENSSL_free free
#define OPENSSL_assert(e) ((void)(e))
#define OPENSSL_cleanse ns_bzero
void ns_bzero(void *p, size_t n);
#define EVP_aes_128_ecb() 0
#define EVP_aes_256_ctr() 1
static inline int EVP_EncryptInit_ex(EVP_CIPHER_CTX *c, int ctr, void *e, const unsigned char *k, const unsigned char *iv) { (void)e; (void)iv; /* the IV is zero */ memcpy(c->key, k, ctr ? 32 : 16); c->ctr = ctr; return 1; }
#define EVP_CIPHER_CTX_set_padding(c, n) ((void)(c))
/* one call for each stream; the CTR input is all zero bytes; without a context (no entropy) nothing is written and the adapter reports the failure */
static inline int EVP_EncryptUpdate(EVP_CIPHER_CTX *c, unsigned char *out, int *len, const unsigned char *in, int n) {
    if (c == NULL) return 0;
    if (c->ctr) { aes256ctx x; const unsigned char iv[16] = {0}; aes256_ctr_keyexp(&x, c->key); aes256_ctr(out, (size_t)n, iv, &x); aes256_ctx_release(&x); }
    else { aes128ctx x; aes128_ecb_keyexp(&x, c->key); aes128_ecb(out, in, (size_t)n / 16, &x); aes128_ctx_release(&x); }
    *len = n;
    return 1;
}
#define EVP_EncryptFinal_ex(c, o, l) (*(l) = 0, 1)
#endif
