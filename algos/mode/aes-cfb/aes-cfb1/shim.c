/* NextSSL shim (not crypto, not upstream): one-shot AES-CFB1 with libtomcrypt cfb_start_ex(width = 1).
 * shim_init registers the AES descriptor once (the Rust side calls it under std::sync::Once). */
#include "tomcrypt.h"

static int aes_idx = -1;

int shim_init(void) {
    aes_idx = register_cipher(&aes_desc);
    return aes_idx < 0 ? -1 : 0;
}

int shim_crypt(int enc, const unsigned char *key, int keylen, const unsigned char *iv, const unsigned char *in,
               unsigned char *out, unsigned long len) {
    symmetric_CFB cfb;
    int err;
    if (aes_idx < 0) return -1;
    if (cfb_start_ex(aes_idx, iv, key, keylen, 0, 1, &cfb) != CRYPT_OK) return -1;
    err = enc ? cfb_encrypt(in, out, len, &cfb) : cfb_decrypt(in, out, len, &cfb);
    cfb_done(&cfb);
    zeromem(&cfb, sizeof(cfb));
    return err == CRYPT_OK ? 0 : -1;
}
