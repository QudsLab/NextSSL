/* NextSSL shim (not crypto, not upstream): calls of the libsodium functions. libsodium's random source is replaced: the
 * only random octets are the ones the caller passes in; asking for more aborts the call's result. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

/* this construction draws no randomness */
void randombytes_buf(void *const buf, const size_t size) { (void)buf; (void)size; abort(); }
void randombytes_stir(void) { }

int shim_public(unsigned char *out, const unsigned char *ed_pk) {
    return crypto_sign_ed25519_pk_to_curve25519(out, ed_pk);
}

/* the upstream reads the 32-byte seed from the first half of the 64-byte secret key */
int shim_secret(unsigned char *out, const unsigned char *seed) {
    unsigned char sk[64] = {0};
    int rc;
    memcpy(sk, seed, 32);
    rc = crypto_sign_ed25519_sk_to_curve25519(out, sk);
    sodium_memzero(sk, sizeof sk);
    return rc;
}
