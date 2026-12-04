/* Shim (not crypto): calls of bee2 bignKeypairGen / bignKeyWrap / bignKeyUnwrap with the standard parameters.
   Random octets come from the caller's buffer; running out of them is an error. */
#include <string.h>
#include "bee2/core/err.h"
#include "bee2/crypto/bign.h"

#define NS_OID "1.2.112.0.2.0.34.101.45.3.3"

typedef struct { const unsigned char *p; size_t left; int exhausted; } ns_pool;

static void ns_rng(void *buf, size_t count, void *state) {
    ns_pool *pool = (ns_pool *)state;
    if (count > pool->left) {
        pool->exhausted = 1;
        memset(buf, 0, count);
        return;
    }
    memcpy(buf, pool->p, count);
    pool->p += count;
    pool->left -= count;
}

int shim_keygen(const unsigned char *rnd, size_t rndlen, unsigned char *sk, unsigned char *pk) {
    bign_params params;
    ns_pool pool = { rnd, rndlen, 0 };
    if (bignParamsStd(&params, NS_OID) != ERR_OK) return -1;
    if (bignKeypairGen(sk, pk, &params, ns_rng, &pool) != ERR_OK || pool.exhausted) return -1;
    return 0;
}

int shim_wrap(const unsigned char *rnd, size_t rndlen, const unsigned char *pk, const unsigned char *key, size_t len,
              const unsigned char *header, unsigned char *token) {
    bign_params params;
    ns_pool pool = { rnd, rndlen, 0 };
    if (bignParamsStd(&params, NS_OID) != ERR_OK) return -1;
    if (bignKeyWrap(token, &params, key, len, header, pk, ns_rng, &pool) != ERR_OK || pool.exhausted) return -1;
    return 0;
}

int shim_unwrap(const unsigned char *sk, const unsigned char *token, size_t len, const unsigned char *header, unsigned char *key) {
    bign_params params;
    if (bignParamsStd(&params, NS_OID) != ERR_OK) return -1;
    return bignKeyUnwrap(key, &params, token, len, header, sk) == ERR_OK ? 0 : -1;
}
