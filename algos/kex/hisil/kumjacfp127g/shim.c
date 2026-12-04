/* NextSSL shim (not crypto): aligned and zero-padded buffers for the upstream's word-wise access,
 * and the upstream's rand()/random() secret-key bytes drawn from the caller's entropy source. */
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "crypto_dh.h"

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

typedef char ns_check_pk[(CRYPTO_PUBLICKEYBYTES == 48) ? 1 : -1];
typedef char ns_check_sk[(CRYPTO_SECRETKEYBYTES == 32) ? 1 : -1];
typedef char ns_check_ss[(CRYPTO_BYTES == 48) ? 1 : -1];

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;

void nextssl__kumjacfp127g__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }

/* One uniformly random byte per call (the upstream stores each result in one secret-key byte). */
int ns_rand(void) {
    unsigned char b = 0;
    if (ns_fail || ns_fill == NULL || ns_fill(ns_ctx, &b, 1) != 0) {
        ns_fail = 1; /* sticky: the result of this call is discarded with an error */
        return 1;
    }
    return b;
}

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *v = p;
    while (n--) *v++ = 0;
}

/* 0 ok, -1 upstream rejected the computation, -3 entropy failure. */
int nextssl__kumjacfp127g__keypair(unsigned char *pk, unsigned char *sk) {
    uint64_t p[32] = {0}, s[16] = {0};
    int rc = crypto_dh_keypair((unsigned char *)p, (unsigned char *)s) != 0 ? -1 : 0;
    if (ns_fail) rc = -3;
    if (rc == 0) {
        memcpy(pk, p, 48);
        memcpy(sk, s, 32);
    }
    ns_wipe(s, sizeof s);
    return rc;
}

/* 0 ok, -1 upstream rejected the computation, -2 private key outside the form the upstream accepts.
 * The upstream masks the scalar in place, so it works on a copy. */
int nextssl__kumjacfp127g__agree(unsigned char *ss, const unsigned char *pk, const unsigned char *sk) {
    uint64_t p[32] = {0}, s[16] = {0}, o[32] = {0};
    int rc;
    memcpy(p, pk, 48);
    memcpy(s, sk, 32);
    {
        unsigned char top = ((unsigned char *)s)[31];
        if (top != ((top & 7) | 4)) { ns_wipe(s, sizeof s); return -2; }
    }
    rc = crypto_dh((unsigned char *)o, (unsigned char *)p, (unsigned char *)s) != 0 ? -1 : 0;
    if (rc == 0) memcpy(ss, o, 48);
    ns_wipe(s, sizeof s);
    ns_wipe(o, sizeof o);
    return rc;
}
