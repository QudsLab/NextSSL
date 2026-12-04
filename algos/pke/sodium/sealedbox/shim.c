/* NextSSL shim (not crypto, not upstream): calls of the libsodium functions. libsodium's random source is replaced: the
 * only random octets are the ones the caller passes in; asking for more aborts the call's result. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif
static NS_TLS const unsigned char *ns_p;
static NS_TLS size_t ns_left;
static NS_TLS int ns_fail;

void randombytes_buf(void *const buf, const size_t size) {
    if (size > ns_left) {
        ns_fail = 1;
        memset(buf, 0, size);
        return;
    }
    memcpy(buf, ns_p, size);
    ns_p += size;
    ns_left -= size;
}
void randombytes_stir(void) { }

int shim_keygen(const unsigned char *rnd, size_t rndlen, unsigned char *pk, unsigned char *sk) {
    int rc;
    ns_p = rnd; ns_left = rndlen; ns_fail = 0;
    rc = crypto_box_keypair(pk, sk);
    ns_p = NULL; ns_left = 0;
    return rc != 0 || ns_fail ? -1 : 0;
}

int shim_seal(const unsigned char *rnd, size_t rndlen, const unsigned char *pk, const unsigned char *m, size_t mlen,
              unsigned char *c) {
    int rc;
    ns_p = rnd; ns_left = rndlen; ns_fail = 0;
    rc = crypto_box_seal(c, m, mlen, pk);
    ns_p = NULL; ns_left = 0;
    return rc != 0 || ns_fail ? -1 : 0;
}

int shim_open(const unsigned char *sk, const unsigned char *c, size_t clen, unsigned char *m) {
    unsigned char pk[32];
    if (crypto_scalarmult_curve25519_base(pk, sk) != 0) return -1;
    return crypto_box_seal_open(m, c, clen, pk, sk);
}
