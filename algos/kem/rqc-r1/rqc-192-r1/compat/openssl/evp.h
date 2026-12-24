/* NextSSL compat header (not upstream code): the AES-256-ECB block call of rng.c over the AES of PQClean (compat/aes.c, verbatim). */
#ifndef NS_OPENSSL_EVP_H
#define NS_OPENSSL_EVP_H
#include <stdlib.h>
#include <string.h>
#include "../aes.h"
typedef struct { unsigned char key[32]; } EVP_CIPHER_CTX;
#define EVP_CIPHER_CTX_new() ((EVP_CIPHER_CTX *)calloc(1, sizeof(EVP_CIPHER_CTX)))
#define EVP_CIPHER_CTX_free(c) free(c)
#define EVP_aes_256_ecb() 0
#define EVP_EncryptInit_ex(c, t, e, k, iv) (memcpy((c)->key, (k), 32), 1)
static inline int ns_evp_update(EVP_CIPHER_CTX *c, unsigned char *out, int *len, const unsigned char *in, int n) {
    aes256ctx x;
    aes256_ecb_keyexp(&x, c->key);
    aes256_ecb(out, in, (size_t)n / 16, &x);
    aes256_ctx_release(&x);
    *len = n;
    return 1;
}
#define EVP_EncryptUpdate ns_evp_update
#endif
