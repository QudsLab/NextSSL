/* NextSSL adapter for wots-plus (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__wots_plus__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__wots_plus__rng_failed(void) { return ns_fail; }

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
#include "wots.h"
#include "fips202.h"

/* WOTSP-SHAKE_256 of RFC 8391: n = 32, w = 16, 67 chains. */
static const xmss_params P = {.func = XMSS_SHAKE256, .n = 32, .padding_len = 32, .wots_w = 16, .wots_log_w = 4, .wots_len1 = 64, .wots_len2 = 3, .wots_len = 67, .wots_sig_bytes = 67 * 32};

static void hash3(uint8_t out[32], const uint8_t *a, size_t al, const uint8_t *b, size_t bl, const uint8_t *m, size_t l, int *bad) {
    uint8_t *t = malloc(al + bl + l + 1);
    if (t == NULL) { *bad = 1; return; }
    memcpy(t, a, al);
    memcpy(t + al, b, bl);
    memcpy(t + al + bl, m, l);
    shake256(out, 32, t, al + bl + l);
    free(t);
}
static void compress(uint8_t out[32], const uint8_t *chains, int *bad) { hash3(out, chains, 67 * 32, chains, 0, chains, 0, bad); }

/* pk = SHAKE256(chain ends) || PUB_SEED, sk = SK_SEED || pk || SK_PRF */
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    uint32_t addr[8] = {0};
    uint8_t ends[67 * 32];
    int bad = 0;
    if (ns_random(sk, 32) || ns_random(pk + 32, 32) || ns_random(sk + 96, 32)) return -1;
    wots_pkgen(&P, ends, sk, pk + 32, addr);
    compress(pk, ends, &bad);
    memcpy(sk + 32, pk, 64);
    return bad;
}
int shim_sign(uint8_t *sig, size_t *n, const uint8_t *m, size_t l, const uint8_t *sk) {
    uint32_t addr[8] = {0};
    uint8_t d[32];
    int bad = 0;
    hash3(sig, sk + 96, 32, sk + 32, 64, m, l, &bad);
    hash3(d, sig, 32, sk + 32, 64, m, l, &bad);
    if (bad) return -1;
    wots_sign(&P, sig + 32, d, sk, sk + 64, addr);
    *n = 32 + 67 * 32;
    return 0;
}
int shim_verify(const uint8_t *sig, size_t n, const uint8_t *m, size_t l, const uint8_t *pk) {
    uint32_t addr[8] = {0};
    uint8_t d[32], r[32], ends[67 * 32];
    int bad = 0;
    if (n != 32 + 67 * 32) return -1;
    hash3(d, sig, 32, pk, 64, m, l, &bad);
    if (bad) return -1;
    wots_pk_from_sig(&P, ends, sig + 32, d, pk + 32, addr);
    compress(r, ends, &bad);
    return bad || memcmp(r, pk, 32) != 0;
}
