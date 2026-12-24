/* NextSSL shim (not crypto, not upstream): one-shot LRW over AES with libtomcrypt lrw_start/encrypt/decrypt/done.
 * shim_init registers the AES descriptor once (the Rust side calls it under std::sync::Once). */
#include "tomcrypt.h"

static int aes_idx = -1;

int shim_init(void) {
    aes_idx = register_cipher(&aes_desc);
    return aes_idx < 0 ? -1 : 0;
}

/* key: keylen bytes (16, 24 or 32), tweak: 16-byte tweak key, iv: 16-byte block index, len: multiple of 16 */
int shim_crypt(int enc, const unsigned char *key, int keylen, const unsigned char *tweak, const unsigned char *iv,
               const unsigned char *in, unsigned char *out, unsigned long len) {
    symmetric_LRW lrw;
    int err;
    if (aes_idx < 0) return -1;
    if (lrw_start(aes_idx, iv, key, keylen, tweak, 0, &lrw) != CRYPT_OK) return -1;
    err = enc ? lrw_encrypt(in, out, len, &lrw) : lrw_decrypt(in, out, len, &lrw);
    lrw_done(&lrw);
    zeromem(&lrw, sizeof(lrw));
    return err == CRYPT_OK ? 0 : -1;
}
