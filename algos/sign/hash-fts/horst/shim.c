/* NextSSL adapter for horst (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

/* Randomness: every byte the upstream asks for comes from the caller's entropy source, through a per-thread callback. */
typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;

void nextssl__horst__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__horst__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        /* the call is reported as failed and its output dropped; a counter stream lets rejection loops end */
        static NS_TLS uint64_t c;
        unsigned char *o = (unsigned char *)out;
        while (n--) {
            uint64_t x = ++c * 0x9E3779B97F4A7C15ull;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
            *o++ = (unsigned char)((x ^ (x >> 27)) >> 32);
        }
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "params.h"
#include "horst.h"
#include "hash.h"

static int digest(uint8_t out[64], const uint8_t *r, const uint8_t *pk, const uint8_t *m, size_t l) {
    uint8_t *t = malloc(l + 64);
    if (t == NULL) return -1;
    memcpy(t, r, 32);
    memcpy(t + 32, pk, 32);
    memcpy(t + 64, m, l);
    msg_hash(out, t, l + 64);
    free(t);
    return 0;
}
/* pk = root || 32 masks, sk = seed || pk || prf key */
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    static NS_TLS uint8_t sig[HORST_SIGBYTES];
    uint8_t h[64] = {0};
    unsigned long long n;
    if (ns_random(sk, 32) || ns_random(pk + 32, 1024) || ns_random(sk + 1088, 32)) return -1;
    horst_sign(sig, pk, &n, h, 64, sk, pk + 32, h);
    memset(sig, 0, sizeof sig);
    memcpy(sk + 32, pk, 1056);
    return 0;
}
int shim_sign(uint8_t *sig, size_t *n, const uint8_t *m, size_t l, const uint8_t *sk) {
    uint8_t h[64], root[32];
    unsigned long long sn;
    if (digest(h, sk + 1088, sk + 32, m, l)) return -1;
    memcpy(sig, h, 32);
    if (digest(h, sig, sk + 32, m, l)) return -1;
    horst_sign(sig + 32, root, &sn, m, l, sk, sk + 64, h);
    *n = 32 + (size_t)sn;
    return memcmp(root, sk + 32, 32) != 0;
}
int shim_verify(const uint8_t *sig, size_t n, const uint8_t *m, size_t l, const uint8_t *pk) {
    uint8_t h[64], root[32];
    if (n != 32 + HORST_SIGBYTES || digest(h, sig, pk, m, l)) return -1;
    return horst_verify(root, sig + 32, m, l, pk + 32, h) != 0 || memcmp(root, pk, 32) != 0;
}
