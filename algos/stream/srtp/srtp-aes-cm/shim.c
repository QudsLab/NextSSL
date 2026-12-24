/* NextSSL shim (not crypto, not upstream): one-shot SRTP AES-ICM through libsrtp's cipher type descriptors
 * (srtp_aes_icm_128 / srtp_aes_icm_256). The cipher state is wiped by the upstream's dealloc. */
#include <string.h>
#include "config.h"
#include "aes_icm.h"
#include "srtp.h"

extern const srtp_cipher_type_t srtp_aes_icm_128;
extern const srtp_cipher_type_t srtp_aes_icm_256;

/* key = k_e || k_s (30 or 46 bytes), iv = 16-byte SRTP IV before the salt is applied */
int shim_apply(const unsigned char *key, size_t keylen, const unsigned char *iv16, const unsigned char *in,
               unsigned char *out, size_t len) {
    const srtp_cipher_type_t *t;
    srtp_cipher_t *c = NULL;
    uint8_t iv[16];
    size_t outlen = len;
    int rc = -1;
    if (keylen == SRTP_AES_ICM_128_KEY_LEN_WSALT) t = &srtp_aes_icm_128;
    else if (keylen == SRTP_AES_ICM_256_KEY_LEN_WSALT) t = &srtp_aes_icm_256;
    else return -1;
    memcpy(iv, iv16, sizeof iv);
    if (t->alloc(&c, keylen, 0) != srtp_err_status_ok) return -1;
    if (t->init(c->state, key) == srtp_err_status_ok &&
        t->set_iv(c->state, iv, srtp_direction_encrypt) == srtp_err_status_ok &&
        t->encrypt(c->state, in, len, out, &outlen) == srtp_err_status_ok && outlen == len)
        rc = 0;
    t->dealloc(c);
    return rc;
}
