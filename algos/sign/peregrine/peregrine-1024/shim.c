/* Generated shim (not crypto): routes the upstream's randombytes() to the caller's entropy
 * source through a per-thread callback, so every random byte comes from the nextssl EntropySource. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;
/* Entropy source failed: the call returns an error and its output is discarded, but the upstream
 * may retry (rejection sampling, invertibility loops) until it gets usable bytes. Zeros would make
 * such a loop endless, so fill with a non-repeating, non-secret counter stream (splitmix64). */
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

void nextssl__peregrine_1024__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__peregrine_1024__rng_failed(void) { return ns_fail; }

/* NextSSL shim (not upstream, no primitive): detached-signature entry points over the Peregrine library API,
 * following the encoding path of the upstream KAT harness (kat/PQCgenKAT_sign.c, test_nist_KAT) and the Falcon-style
 * open path. Randomness only through the caller's entropy callback (seed for keygen, nonce, signing seed).
 * Detached signature = len(2, big endian = 1 + comp bytes) || nonce(40) || (0x20+LOGN) || comp-encoded s2. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "inner.h"

#define LOGN 10
#define NN ((size_t)1 << LOGN)
#define PK_LEN 1793
#define SK_LEN 2305
#define SIG_MAX 1361
#define NONCELEN 40

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

/* 0 = filled from the entropy source; -1 = failed (flag set, output is the non-secret counter stream) */
static int ns_rand(void *out, size_t n) {
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        ns_spent(out, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

size_t ns_pk_bytes(void) { return PK_LEN; }
size_t ns_sk_bytes(void) { return SK_LEN; }
size_t ns_sig_bytes_max(void) { return SIG_MAX; }

int ns_keypair(unsigned char *pk, unsigned char *sk) {
    uint8_t *tmp = (uint8_t *)malloc((size_t)84 << LOGN);
    int8_t *f, *g, *F, *G;
    uint16_t *h;
    inner_shake256_context sc;
    uint8_t seed[48];
    size_t u, v;
    int rc = -1;
    if (tmp == NULL) return -1;
    f = (int8_t *)(tmp + ((size_t)72 << LOGN));
    g = f + NN;
    F = g + NN;
    G = F + NN;
    h = (uint16_t *)(G + NN);
    if (ns_rand(seed, sizeof seed) != 0) goto done;
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, seed, sizeof seed);
    inner_shake256_flip(&sc);
    Zf(keygen)(&sc, f, g, F, G, h, LOGN, tmp);
    sk[0] = 0x50 + LOGN;
    u = 1;
    v = Zf(trim_i8_encode)(sk + u, SK_LEN - u, f, LOGN, Zf(max_fg_bits)[LOGN]);
    if (v == 0) goto done;
    u += v;
    v = Zf(trim_i8_encode)(sk + u, SK_LEN - u, g, LOGN, Zf(max_fg_bits)[LOGN]);
    if (v == 0) goto done;
    u += v;
    v = Zf(trim_i8_encode)(sk + u, SK_LEN - u, F, LOGN, Zf(max_FG_bits)[LOGN]);
    if (v == 0) goto done;
    u += v;
    if (u != SK_LEN) goto done;
    pk[0] = 0x00 + LOGN;
    v = Zf(modq_encode)(pk + 1, PK_LEN - 1, h, LOGN);
    if (v != PK_LEN - 1) goto done;
    rc = 0;
done:
    ns_wipe(seed, sizeof seed);
    ns_wipe(tmp, (size_t)84 << LOGN);
    free(tmp);
    return rc;
}

int ns_sign(unsigned char *sig, size_t *siglen, const unsigned char *m, size_t mlen, const unsigned char *sk) {
    uint8_t *tmp = (uint8_t *)malloc((size_t)84 << LOGN);
    int8_t *f, *g, *F, *G;
    uint16_t *h, *hm;
    int16_t *s2;
    inner_shake256_context sc;
    uint8_t nonce[NONCELEN], seed[48];
    size_t u, v;
    int rc = -1;
    if (tmp == NULL) return -1;
    f = (int8_t *)(tmp + ((size_t)72 << LOGN));
    g = f + NN;
    F = g + NN;
    G = F + NN;
    h = (uint16_t *)(G + NN);
    hm = h + NN;
    s2 = (int16_t *)(hm + NN);
    if (sk[0] != 0x50 + LOGN) goto done;
    u = 1;
    v = Zf(trim_i8_decode)(f, LOGN, Zf(max_fg_bits)[LOGN], sk + u, SK_LEN - u);
    if (v == 0) goto done;
    u += v;
    v = Zf(trim_i8_decode)(g, LOGN, Zf(max_fg_bits)[LOGN], sk + u, SK_LEN - u);
    if (v == 0) goto done;
    u += v;
    v = Zf(trim_i8_decode)(F, LOGN, Zf(max_FG_bits)[LOGN], sk + u, SK_LEN - u);
    if (v == 0) goto done;
    u += v;
    if (u != SK_LEN) goto done;
    if (!Zf(complete_private)(G, f, g, F, LOGN, tmp)) goto done;
    if (!Zf(compute_public)(h, f, g, LOGN, tmp)) goto done;
    if (ns_rand(nonce, sizeof nonce) != 0) goto done;
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, nonce, sizeof nonce);
    inner_shake256_inject(&sc, m, mlen);
    inner_shake256_flip(&sc);
    Zf(hash_to_point_vartime)(&sc, hm, LOGN);
    if (ns_rand(seed, sizeof seed) != 0) goto done;
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, seed, sizeof seed);
    inner_shake256_flip(&sc);
    Zf(sign_dyn_peregrine)(s2, &sc, f, g, F, G, hm, h, LOGN, tmp);
    memcpy(sig + 2, nonce, NONCELEN);
    sig[2 + NONCELEN] = 0x20 + LOGN;
    /* same output bound as the upstream harness: SIG_MAX - 43 */
    u = Zf(comp_encode)(sig + 3 + NONCELEN, SIG_MAX - 3 - NONCELEN, s2, LOGN);
    if (u == 0) goto done;
    u++;
    sig[0] = (uint8_t)(u >> 8);
    sig[1] = (uint8_t)u;
    *siglen = 2 + NONCELEN + u;
    rc = 0;
done:
    ns_wipe(seed, sizeof seed);
    ns_wipe(tmp, (size_t)84 << LOGN);
    free(tmp);
    return rc;
}

/* 1 = valid, 0 = invalid, -1 = malformed input */
int ns_verify(const unsigned char *sig, size_t siglen, const unsigned char *m, size_t mlen, const unsigned char *pk) {
    uint16_t h[NN], hm[NN], tmpv[NN];
    int16_t s2[NN];
    inner_shake256_context sc;
    size_t len2;
    if (siglen < 2 + NONCELEN + 2 || siglen > SIG_MAX) return -1;
    len2 = ((size_t)sig[0] << 8) | sig[1];
    if (siglen != 2 + NONCELEN + len2) return -1; /* the length field must account for every byte */
    if (sig[2 + NONCELEN] != 0x20 + LOGN) return -1;
    if (pk[0] != 0x00 + LOGN) return -1;
    if (Zf(modq_decode)(h, LOGN, pk + 1, PK_LEN - 1) != PK_LEN - 1) return -1;
    Zf(to_ntt_monty)(h, LOGN);
    if (Zf(comp_decode)(s2, LOGN, sig + 3 + NONCELEN, len2 - 1) != len2 - 1) return -1;
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, sig + 2, NONCELEN);
    inner_shake256_inject(&sc, m, mlen);
    inner_shake256_flip(&sc);
    Zf(hash_to_point_vartime)(&sc, hm, LOGN);
    return Zf(verify_raw)(hm, s2, h, LOGN, (uint8_t *)tmpv) ? 1 : 0;
}
