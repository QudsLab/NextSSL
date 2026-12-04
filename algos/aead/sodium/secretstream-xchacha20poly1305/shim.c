/* NextSSL shim (not crypto, not upstream): calls of the libsodium functions. libsodium's random source is replaced: the
 * only random octets are the ones the caller passes in; asking for more aborts the call's result. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

/* this construction draws no randomness */
void randombytes_buf(void *const buf, const size_t size) { (void)buf; (void)size; abort(); }
void randombytes_stir(void) { }

/* one message per stream, tagged FINAL; nonce = the stream header. Both directions start from init_pull, which sets
 * the state from (header, key) exactly as init_push does after it has drawn the header. */
int shim_seal(const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *pt, size_t ptlen, unsigned char *ct) {
    crypto_secretstream_xchacha20poly1305_state st;
    int rc;
    if (crypto_secretstream_xchacha20poly1305_init_pull(&st, nonce, key) != 0) return -1;
    rc = crypto_secretstream_xchacha20poly1305_push(&st, ct, NULL, pt, ptlen, aad, aadlen,
                                                   crypto_secretstream_xchacha20poly1305_TAG_FINAL);
    sodium_memzero(&st, sizeof st);
    return rc;
}

int shim_open(const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *ct, size_t ctlen, unsigned char *pt) {
    crypto_secretstream_xchacha20poly1305_state st;
    unsigned char tag = 0;
    int rc;
    if (crypto_secretstream_xchacha20poly1305_init_pull(&st, nonce, key) != 0) return -1;
    rc = crypto_secretstream_xchacha20poly1305_pull(&st, pt, NULL, &tag, ct, ctlen, aad, aadlen);
    sodium_memzero(&st, sizeof st);
    if (rc == 0 && tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
        sodium_memzero(pt, ctlen - crypto_secretstream_xchacha20poly1305_ABYTES);
        rc = -1;
    }
    return rc;
}
