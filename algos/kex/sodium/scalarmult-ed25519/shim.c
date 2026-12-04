/* NextSSL shim (not crypto, not upstream): calls of the libsodium functions. libsodium's random source is replaced: the
 * only random octets are the ones the caller passes in; asking for more aborts the call's result. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

/* this construction draws no randomness */
void randombytes_buf(void *const buf, const size_t size) { (void)buf; (void)size; abort(); }
void randombytes_stir(void) { }

int shim_base(unsigned char *pk, const unsigned char *sk) {
    return crypto_scalarmult_ed25519_base(pk, sk);
}

int shim_agree(const unsigned char *sk, const unsigned char *peer, unsigned char *out) {
    return crypto_scalarmult_ed25519(out, sk, peer);
}
