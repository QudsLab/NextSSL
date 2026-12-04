/* Shim (not crypto): one-shot wrappers over libtomcrypt ocb3_*_memory with AES from the descriptor API.
 * shim_init registers the AES descriptor once (the Rust side calls it under std::sync::Once); it only calls the upstream functions. */
#include "tomcrypt.h"

static int aes_idx = -1;

int shim_init(void) {
    aes_idx = register_cipher(&aes_desc);
    return aes_idx < 0 ? -1 : 0;
}

int shim_seal(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen,
              const unsigned char *aad, unsigned long aadlen, const unsigned char *pt, unsigned long ptlen,
              unsigned char *ct, unsigned char *tag) {
    unsigned long tl = 16;
    if (aes_idx < 0) return -1;
    if (ocb3_encrypt_authenticate_memory(aes_idx, key, keylen, nonce, noncelen, aad, aadlen, pt, ptlen, ct, tag, &tl) != CRYPT_OK) return -1;
    return tl == 16 ? 0 : -1;
}

/* returns 0 = authentic, 1 = authentication failed, -1 = error */
int shim_open(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen,
              const unsigned char *aad, unsigned long aadlen, const unsigned char *ct, unsigned long ctlen,
              const unsigned char *tag, unsigned char *pt) {
    int stat = 0;
    if (aes_idx < 0) return -1;
    if (ocb3_decrypt_verify_memory(aes_idx, key, keylen, nonce, noncelen, aad, aadlen, ct, ctlen, pt, tag, 16, &stat) != CRYPT_OK) return -1;
    if (stat != 1) {
        zeromem(pt, ctlen);
        return 1;
    }
    return 0;
}
