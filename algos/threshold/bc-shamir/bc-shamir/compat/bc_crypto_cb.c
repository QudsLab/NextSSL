/* NextSSL compat (not upstream, not crypto): bc-crypto-base's hmac_sha256() as a call into RustCrypto hmac + sha2
   (glue.rs nextssl__bc_shamir__hmac_cb) and memzero() as a volatile wipe. */
#include "bc-crypto-base/bc-crypto-base.h"

extern void nextssl__bc_shamir__hmac_cb(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t *digest32);

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t *digest) {
    nextssl__bc_shamir__hmac_cb(key, key_len, msg, msg_len, digest);
}

void memzero(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}
