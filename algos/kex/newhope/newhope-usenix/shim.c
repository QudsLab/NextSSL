/* NextSSL adapter for newhope-usenix (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__newhope_usenix__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__newhope_usenix__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "newhope.h"

void randombytes(unsigned char *x, unsigned long long n) { (void)ns_random(x, (size_t)n); }

/* The three messages as a KEM: key pair = first message, encapsulation = second message, decapsulation = shared_a. The secret
 * polynomial (coefficients below 2^16) is stored as 1024 little-endian 16-bit words. For ephemeral keys only. */
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    poly s;
    int i;
    newhope_keygen(pk, &s);
    for (i = 0; i < PARAM_N; i++) {
        sk[2 * i] = (uint8_t)s.coeffs[i];
        sk[2 * i + 1] = (uint8_t)(s.coeffs[i] >> 8);
    }
    memset(&s, 0, sizeof s);
    return 0;
}

int shim_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    newhope_sharedb(ss, ct, pk);
    return 0;
}

int shim_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    poly s;
    int i;
    for (i = 0; i < PARAM_N; i++) s.coeffs[i] = (uint16_t)(sk[2 * i] | sk[2 * i + 1] << 8);
    newhope_shareda(ss, &s, ct);
    memset(&s, 0, sizeof s);
    return 0;
}
