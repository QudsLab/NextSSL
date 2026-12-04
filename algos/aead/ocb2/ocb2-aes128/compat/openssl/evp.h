// NextSSL compat (not upstream code): the AES-128-ECB calls of the EVP interface on the AES of nextssl-ossl-min.
#ifndef NS_EVP
#define NS_EVP
#include <cstdlib>
#include <openssl/aes.h>
struct EVP_CIPHER_CTX {
    AES_KEY k;
};
static inline EVP_CIPHER_CTX *EVP_CIPHER_CTX_new() {
    EVP_CIPHER_CTX *c = static_cast<EVP_CIPHER_CTX *>(std::calloc(1, sizeof(EVP_CIPHER_CTX)));
    if (c == nullptr) std::abort();
    return c;
}
static inline void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *c) {
    if (c != nullptr) {
        volatile unsigned char *p = reinterpret_cast<unsigned char *>(c);
        for (unsigned i = 0; i < sizeof *c; i++) p[i] = 0;
        std::free(c);
    }
}
#define EVP_aes_128_ecb() nullptr
#define EVP_CIPHER_CTX_set_padding(c, p) ((void)0)
static inline int EVP_EncryptInit_ex(EVP_CIPHER_CTX *c, const void *, void *, const unsigned char *key, const unsigned char *) {
    if (AES_set_encrypt_key(key, 128, &c->k) != 0) std::abort();
    return 1;
}
static inline int EVP_DecryptInit_ex(EVP_CIPHER_CTX *c, const void *, void *, const unsigned char *key, const unsigned char *) {
    if (AES_set_decrypt_key(key, 128, &c->k) != 0) std::abort();
    return 1;
}
static inline int EVP_EncryptUpdate(EVP_CIPHER_CTX *c, unsigned char *out, int *outlen, const unsigned char *in, int len) {
    if (len != 16) std::abort();
    AES_encrypt(in, out, &c->k);
    *outlen = 16;
    return 1;
}
static inline int EVP_DecryptUpdate(EVP_CIPHER_CTX *c, unsigned char *out, int *outlen, const unsigned char *in, int len) {
    if (len != 16) std::abort();
    AES_decrypt(in, out, &c->k);
    *outlen = 16;
    return 1;
}
static inline int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *, unsigned char *, int *outlen) { *outlen = 0; return 1; }
static inline int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *, unsigned char *, int *outlen) { *outlen = 0; return 1; }
#endif
