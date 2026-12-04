/* NextSSL shim (not crypto, not upstream): calls of the libsodium functions. libsodium's random source is replaced: the
 * only random octets are the ones the caller passes in; asking for more aborts the call's result. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

/* this construction draws no randomness */
void randombytes_buf(void *const buf, const size_t size) { (void)buf; (void)size; abort(); }
void randombytes_stir(void) { }

int shim_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed) {
    return crypto_kx_seed_keypair(pk, sk, seed);
}

/* out = client_rx || client_tx for either role */
int shim_agree(int server, const unsigned char *sk, const unsigned char *peer, unsigned char *out) {
    unsigned char own[32];
    if (crypto_scalarmult_curve25519_base(own, sk) != 0) return -1;
    if (server) return crypto_kx_server_session_keys(out + 32, out, own, sk, peer);
    return crypto_kx_client_session_keys(out, out + 32, own, sk, peer);
}
