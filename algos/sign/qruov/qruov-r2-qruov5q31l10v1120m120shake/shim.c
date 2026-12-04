/* Shim (not crypto): routes the upstream's randombytes() to the caller's entropy source through a per-thread callback, exports
 * the package's own CRYPTO_*BYTES as constants (the Rust glue reads them, no size is written by hand) and thin one-shot wrappers
 * over the NIST sign API (sm = signature || message in the package). Key buffers are copied to malloc'ed memory first: some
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

void nextssl__qruov_r2_qruov5q31l10v1120m120shake__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__qruov_r2_qruov5q31l10v1120m120shake__rng_failed(void) { return ns_fail; }

int randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, (size_t)n) != 0) {
        ns_spent(output, (size_t)n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

const size_t nextssl__qruov_r2_qruov5q31l10v1120m120shake__pk_bytes = CRYPTO_PUBLICKEYBYTES;
const size_t nextssl__qruov_r2_qruov5q31l10v1120m120shake__sk_bytes = CRYPTO_SECRETKEYBYTES;
const size_t nextssl__qruov_r2_qruov5q31l10v1120m120shake__sig_bytes = CRYPTO_BYTES;

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *w = (volatile unsigned char *)p;
    while (n--) *w++ = 0;
}

int nextssl__qruov_r2_qruov5q31l10v1120m120shake__nsw_keypair(unsigned char *pk, unsigned char *sk) { return crypto_sign_keypair(pk, sk) == 0 ? 0 : -1; }

int nextssl__qruov_r2_qruov5q31l10v1120m120shake__nsw_sign(unsigned char *sig, size_t *siglen, const unsigned char *m, size_t mlen, const unsigned char *sk) {
    unsigned long long smlen = 0;
    unsigned char *sm, *skc;
    int rc = -1;
    if (mlen > ((size_t)1 << 30)) return -1;
    sm = (unsigned char *)malloc(CRYPTO_BYTES + mlen + 1);
    skc = (unsigned char *)malloc(CRYPTO_SECRETKEYBYTES);
    if (sm == NULL || skc == NULL) goto done;
    memcpy(skc, sk, CRYPTO_SECRETKEYBYTES);
    if (crypto_sign(sm, &smlen, m, (unsigned long long)mlen, skc) != 0) goto done;
    if (smlen != (unsigned long long)CRYPTO_BYTES + mlen) goto done;
    memcpy(sig, sm, CRYPTO_BYTES);
    *siglen = CRYPTO_BYTES;
    rc = 0;
done:
    if (skc != NULL) {
        ns_wipe(skc, CRYPTO_SECRETKEYBYTES);
        free(skc);
    }
    free(sm);
    return rc;
}

int nextssl__qruov_r2_qruov5q31l10v1120m120shake__nsw_verify(const unsigned char *sig, size_t siglen, const unsigned char *m, size_t mlen, const unsigned char *pk) {
    unsigned long long outlen = 0;
    unsigned char *sm, *out, *pkc;
    int rc = -1;
    if (siglen != CRYPTO_BYTES || mlen > ((size_t)1 << 30)) return -1;
    sm = (unsigned char *)malloc(CRYPTO_BYTES + mlen + 1);
    out = (unsigned char *)malloc(CRYPTO_BYTES + mlen + 1);
    pkc = (unsigned char *)malloc(CRYPTO_PUBLICKEYBYTES);
    if (sm == NULL || out == NULL || pkc == NULL) goto done;
    memcpy(sm, sig, CRYPTO_BYTES);
    if (mlen > 0) memcpy(sm + CRYPTO_BYTES, m, mlen);
    memcpy(pkc, pk, CRYPTO_PUBLICKEYBYTES);
    rc = (crypto_sign_open(out, &outlen, sm, (unsigned long long)CRYPTO_BYTES + mlen, pkc) == 0) ? 0 : 1;
done:
    free(sm);
    free(out);
    free(pkc);
    return rc;
}
