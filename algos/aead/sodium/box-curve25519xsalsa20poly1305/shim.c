/* NextSSL shim (not crypto, not upstream): calls of the libsodium functions. libsodium's random source is replaced: the
 * only random octets are the ones the caller passes in; asking for more aborts the call's result. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

/* this construction draws no randomness */
void randombytes_buf(void *const buf, const size_t size) { (void)buf; (void)size; abort(); }
void randombytes_stir(void) { }

/* key = peer public key (32) || own secret key (32) */
int shim_seal(const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *pt, size_t ptlen, unsigned char *ct) {
    (void)aad;
    if (aadlen != 0) return -1;
    return crypto_box_easy(ct, pt, ptlen, nonce, key, key + 32);
}

int shim_open(const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *ct, size_t ctlen, unsigned char *pt) {
    (void)aad;
    if (aadlen != 0) return -1;
    return crypto_box_open_easy(pt, ct, ctlen, nonce, key, key + 32);
}
