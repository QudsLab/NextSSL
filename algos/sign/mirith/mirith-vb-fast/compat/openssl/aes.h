/* NextSSL compat header (not upstream code): OpenSSL's low-level AES encrypt API (AES_set_encrypt_key, AES_encrypt,
 * AES_ecb_encrypt with AES_ENCRYPT) mapped onto liboqs' plain C AES (verbatim under upstream/liboqs/). Decryption is
 * not available and not declared: code that needs it fails to compile. */
#ifndef NS_OPENSSL_AES_H
#define NS_OPENSSL_AES_H
#include <stdlib.h>
#include <string.h>
#include <oqs/aes.h>
#define AES_ENCRYPT 1
#define AES_BLOCK_SIZE 16
typedef struct { unsigned char k[32]; int bits; } AES_KEY;
static inline int AES_set_encrypt_key(const unsigned char *key, const int bits, AES_KEY *k) {
    if (key == NULL || k == NULL || (bits != 128 && bits != 192 && bits != 256)) return -1;
    memset(k, 0, sizeof *k);
    memcpy(k->k, key, (size_t)bits / 8);
    k->bits = bits;
    return 0;
}
static inline void AES_encrypt(const unsigned char *in, unsigned char *out, const AES_KEY *k) {
    if (k->bits == 128) OQS_AES128_ECB_enc(in, 16, k->k, out);
    else if (k->bits == 192) OQS_AES192_ECB_enc(in, 16, k->k, out);
    else OQS_AES256_ECB_enc(in, 16, k->k, out);
}
static inline void AES_ecb_encrypt(const unsigned char *in, unsigned char *out, const AES_KEY *k, const int enc) {
    if (enc != AES_ENCRYPT) abort();   /* no AES decryption here: never return silently */
    AES_encrypt(in, out, k);
}
#endif
