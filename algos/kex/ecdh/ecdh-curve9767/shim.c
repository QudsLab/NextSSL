/* NextSSL adapter for ecdh-curve9767 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__ecdh_curve9767__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__ecdh_curve9767__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "src/curve9767.h"
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    curve9767_scalar s; uint8_t seed[32]; int r = ns_random(seed, 32);
    if (r == 0) { curve9767_ecdh_keygen(&s, pk, seed, 32); curve9767_scalar_encode(sk, &s); }
    memset(&s, 0, sizeof s); memset(seed, 0, 32);
    return r == 0 ? 0 : -3;
}
int shim_agree(uint8_t *ss, const uint8_t *pk, const uint8_t *sk) {
    curve9767_scalar s; uint32_t ok = curve9767_scalar_decode_strict(&s, sk, 32); int r;
    if (!ok || curve9767_scalar_is_zero(&s)) return -2;
    r = curve9767_ecdh_recv(ss, 32, &s, pk) ? 0 : -1; /* on -1 the upstream writes a pseudo-random value, which is not returned */
    memset(&s, 0, sizeof s);
    return r;
}
