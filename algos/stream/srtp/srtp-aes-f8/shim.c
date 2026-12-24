/* NextSSL shim (not crypto, not upstream): one-shot AES f8 with libtomcrypt f8_start/f8_encrypt/f8_done.
 * shim_init registers the AES descriptor once (the Rust side calls it under std::sync::Once). */
#include "tomcrypt.h"

static int aes_idx = -1;

int shim_init(void) {
    aes_idx = register_cipher(&aes_desc);
    return aes_idx < 0 ? -1 : 0;
}

/* in place: f8 encryption and decryption are the same keystream XOR */
int shim_apply(const unsigned char *key, int keylen, const unsigned char *salt, int saltlen, const unsigned char *iv,
               unsigned char *data, unsigned long len) {
    symmetric_F8 f8;
    int err;
    if (aes_idx < 0) return -1;
    if (f8_start(aes_idx, iv, key, keylen, salt, saltlen, 0, &f8) != CRYPT_OK) return -1;
    err = f8_encrypt(data, data, len, &f8);
    f8_done(&f8);
    zeromem(&f8, sizeof(f8));
    return err == CRYPT_OK ? 0 : -1;
}
