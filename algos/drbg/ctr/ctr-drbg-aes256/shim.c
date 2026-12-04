/* NextSSL shim (not crypto, not upstream): the mbed TLS CTR_DRBG context lives in a buffer of the caller; the entropy
 * callback hands out exactly the octets of the caller, and fails when they are used up (so the library can never reseed
 * from anywhere else). */
#include <stddef.h>
#include <string.h>
#include "mbedtls/ctr_drbg.h"

typedef struct {
    mbedtls_ctr_drbg_context drbg;
    const unsigned char *p1, *p2;
    size_t n1, n2;
} ns_ctx;

static int ns_entropy(void *arg, unsigned char *out, size_t len) {
    ns_ctx *c = (ns_ctx *)arg;
    if (c->n1 == 0) {
        c->p1 = c->p2;
        c->n1 = c->n2;
        c->n2 = 0;
    }
    if (len > c->n1) return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    memcpy(out, c->p1, len);
    c->p1 += len;
    c->n1 -= len;
    return 0;
}

size_t shim_size(void) { return sizeof(ns_ctx); }

int shim_seed(void *mem, size_t cap, const unsigned char *entropy, size_t elen, const unsigned char *nonce, size_t nlen,
              const unsigned char *pers, size_t plen) {
    ns_ctx *c = (ns_ctx *)mem;
    int rc;
    if (cap < sizeof(ns_ctx)) return -1;
    mbedtls_ctr_drbg_init(&c->drbg);
    c->p1 = entropy; c->n1 = elen;
    c->p2 = nonce; c->n2 = nlen;
    mbedtls_ctr_drbg_set_entropy_len(&c->drbg, elen);
    rc = mbedtls_ctr_drbg_set_nonce_len(&c->drbg, nlen);
    if (rc == 0) rc = mbedtls_ctr_drbg_seed(&c->drbg, ns_entropy, c, pers, plen);
    c->p1 = c->p2 = NULL; c->n1 = c->n2 = 0;
    return rc == 0 ? 0 : -1;
}

int shim_reseed(void *mem, const unsigned char *entropy, size_t elen, const unsigned char *add, size_t alen) {
    ns_ctx *c = (ns_ctx *)mem;
    int rc;
    c->p1 = entropy; c->n1 = elen;
    c->p2 = NULL; c->n2 = 0;
    mbedtls_ctr_drbg_set_entropy_len(&c->drbg, elen);
    rc = mbedtls_ctr_drbg_reseed(&c->drbg, add, alen);
    c->p1 = NULL; c->n1 = 0;
    return rc == 0 ? 0 : -1;
}

/* 0 = ok, 1 = reseed required (the library asked for entropy), -1 = other error */
int shim_generate(void *mem, unsigned char *out, size_t len, const unsigned char *add, size_t alen) {
    ns_ctx *c = (ns_ctx *)mem;
    int rc = mbedtls_ctr_drbg_random_with_add(&c->drbg, out, len, add, alen);
    if (rc == MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED) return 1;
    return rc == 0 ? 0 : -1;
}

void shim_free(void *mem) {
    mbedtls_ctr_drbg_free(&((ns_ctx *)mem)->drbg);
}
