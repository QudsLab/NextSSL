/* Shim (not crypto): routes the upstream's randombytes() to the caller's entropy source through a per-thread callback, exports
 * the package's own CRYPTO_*BYTES as constants (the Rust glue reads them, no size is written by hand) and thin one-shot wrappers
 * over the package's detached API (crypto_sign_signature / crypto_sign_verify; the package's sm is
 * len32le || message || signature, and the signature length varies with the opened views). Key buffers are copied to malloc'ed memory first: some
 * packages cast the key bytes to a struct pointer. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;
/* Entropy source failed: the call returns an error and its output is discarded, but the upstream may retry (rejection sampling)
 * until it gets usable bytes. Zeros would make such a loop endless, so fill with a non-repeating, non-secret counter stream. */
static NS_TLS unsigned long long ns_spent_ctr;
static void ns_spent(void *out, size_t n) {
    unsigned char *p = (unsigned char *)out;
    for (size_t i = 0; i < n; i++) {
        unsigned long long x = (++ns_spent_ctr) * 0x9E3779B97F4A7C15ULL;
        x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
        x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
        p[i] = (unsigned char)(x ^ (x >> 31));
    }
}

void nextssl__sdith_r1_threshold_cat3_gf256__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__sdith_r1_threshold_cat3_gf256__rng_failed(void) { return ns_fail; }

int randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, (size_t)n) != 0) {
        ns_spent(output, (size_t)n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

const size_t nextssl__sdith_r1_threshold_cat3_gf256__pk_bytes = CRYPTO_PUBLICKEYBYTES;
const size_t nextssl__sdith_r1_threshold_cat3_gf256__sk_bytes = CRYPTO_SECRETKEYBYTES;
/* Largest detached signature (PARAM_SIGNATURE_SIZEBYTES; CRYPTO_BYTES adds the 4-byte length prefix of sm). */
const size_t nextssl__sdith_r1_threshold_cat3_gf256__sig_bytes = CRYPTO_BYTES - sizeof(uint32_t);

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *w = (volatile unsigned char *)p;
    while (n--) *w++ = 0;
}

int nextssl__sdith_r1_threshold_cat3_gf256__nsw_keypair(unsigned char *pk, unsigned char *sk) { return crypto_sign_keypair(pk, sk) == 0 ? 0 : -1; }

int nextssl__sdith_r1_threshold_cat3_gf256__nsw_sign(unsigned char *sig, size_t *siglen, const unsigned char *m, size_t mlen, const unsigned char *sk) {
    /* sig must hold CRYPTO_BYTES - 4 bytes (the upstream writes at most PARAM_SIGNATURE_SIZEBYTES). */
    unsigned long long n = 0;
    unsigned char *skc;
    int rc = -1;
    if (mlen > ((size_t)1 << 30)) return -1;
    skc = (unsigned char *)malloc(CRYPTO_SECRETKEYBYTES);
    if (skc == NULL) return -1;
    memcpy(skc, sk, CRYPTO_SECRETKEYBYTES);
    if (crypto_sign_signature(sig, &n, m, (unsigned long long)mlen, skc) != 0) goto done;
    if (n == 0 || n > (unsigned long long)(CRYPTO_BYTES - sizeof(uint32_t))) goto done;
    *siglen = (size_t)n;
    rc = 0;
done:
    ns_wipe(skc, CRYPTO_SECRETKEYBYTES);
    free(skc);
    return rc;
}

int nextssl__sdith_r1_threshold_cat3_gf256__nsw_verify(const unsigned char *sig, size_t siglen, const unsigned char *m, size_t mlen, const unsigned char *pk) {
    unsigned char *pkc;
    int rc;
    if (siglen == 0 || siglen > CRYPTO_BYTES - sizeof(uint32_t) || mlen > ((size_t)1 << 30)) return -1;
    pkc = (unsigned char *)malloc(CRYPTO_PUBLICKEYBYTES);
    if (pkc == NULL) return -1;
    memcpy(pkc, pk, CRYPTO_PUBLICKEYBYTES);
    /* The upstream rejects any length other than the one the opened views require. */
    rc = (crypto_sign_verify(sig, (unsigned long long)siglen, m, (unsigned long long)mlen, pkc) == 0) ? 0 : 1;
    free(pkc);
    return rc;
}
