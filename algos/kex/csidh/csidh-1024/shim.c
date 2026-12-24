/* NextSSL adapter for csidh-1024 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
#include <stddef.h>
#include <stdint.h>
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

void nextssl__csidh_1024__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__csidh_1024__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "csidh.h"
#include "rng.h"

void randombytes(void *x, size_t n) { (void)ns_random(x, n); }

/* Public keys and secrets are the Montgomery coefficient A, little-endian. An all-zero answer after a failed read would loop
 * in the samplers only until the callback error is seen by the caller, so failures are reported as -3. */
static void put(uint8_t *o, const uint_t *x) {
    size_t i;
    for (i = 0; i < 8 * LIMBS; i++) o[i] = (uint8_t)(x->c[i / 8] >> 8 * (i % 8));
}

int shim_keypair(uint8_t *pk, uint8_t *sk) {
    private_key k;
    public_key a;
    int r = 0;
    csidh_private(&k);
    if (!ns_fail && !csidh(&a, &base, &k)) r = 1;
    if (ns_fail) r = -3;
    if (r == 0) {
        put(pk, &a.A);
        memcpy(sk, k.e, NUM_PRIMES);
    }
    memset(&k, 0, sizeof k);
    return r;
}

int shim_agree(uint8_t *ss, const uint8_t *pk, const uint8_t *sk) {
    private_key k;
    public_key a, s;
    size_t i;
    int r = 0;
    memset(&a, 0, sizeof a);
    for (i = 0; i < 8 * LIMBS; i++) a.A.c[i / 8] |= (uint64_t)pk[i] << 8 * (i % 8);
    memcpy(k.e, sk, NUM_PRIMES);
    for (i = 0; i < NUM_PRIMES; i++)
        if (k.e[i] > MAX_EXPONENT || k.e[i] < -MAX_EXPONENT) return -2;
    if (!csidh(&s, &a, &k)) r = -1; /* csidh() validates the peer curve */
    if (ns_fail) r = -3;
    if (r == 0) put(ss, &s.A);
    memset(&k, 0, sizeof k);
    memset(&s, 0, sizeof s);
    return r;
}
