/* NextSSL compat (not upstream code): the AES-256-ECB calls of the EVP interface, on the AES of aes_core.c. */
#ifndef NS_OSSL_EVP
#define NS_OSSL_EVP
#include <stdlib.h>
#include <openssl/aes.h>
#include <openssl/crypto.h>
typedef struct {
    AES_KEY k;
} EVP_CIPHER_CTX;
static inline EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) {
    EVP_CIPHER_CTX *c = (EVP_CIPHER_CTX *)calloc(1, sizeof(EVP_CIPHER_CTX));
    if (c == NULL) abort();
    return c;
}
#define EVP_aes_256_ecb() NULL
static inline int EVP_EncryptInit_ex(EVP_CIPHER_CTX *c, const void *type, void *impl, const unsigned char *key, const unsigned char *iv) {
    (void)type;
    (void)impl;
    (void)iv;
    if (AES_set_encrypt_key(key, 256, &c->k) != 0) abort();
    return 1;
}
#define EVP_CIPHER_CTX_set_padding(c, p) ((void)0)
static inline int EVP_EncryptUpdate(EVP_CIPHER_CTX *c, unsigned char *out, int *outlen, const unsigned char *in, int len) {
    int i;
    for (i = 0; i + 16 <= len; i += 16) AES_encrypt(in + i, out + i, &c->k);
    *outlen = i;
    return 1;
}
static inline void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *c) {
    if (c != NULL) {
        OPENSSL_cleanse(c, sizeof *c);
        free(c);
    }
}
#endif
