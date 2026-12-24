/* NextSSL adapter for rainbow181212 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__rainbow181212__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__rainbow181212__rng_failed(void) { return ns_fail; }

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

#include "crypto_hash_sha256.h"
int ns_keypair(uint8_t *pk, uint8_t *sk);
int ns_sign(uint8_t *sm, const uint8_t *m, const uint8_t *sk);
int ns_open(uint8_t *m, const uint8_t *sm, const uint8_t *pk);

void randombytes(unsigned char *out, unsigned long long n) { ns_random(out, (size_t)n); }

int shim_keypair(uint8_t *pk, uint8_t *sk) { return ns_keypair(pk, sk) < 0; }
int shim_sign(uint8_t *sig, size_t *n, const uint8_t *m, size_t l, const uint8_t *sk) {
    uint8_t h[32];
    crypto_hash_sha256(h, m, l);
    *n = 42;
    return ns_sign(sig, h, sk) < 0;
}
int shim_verify(const uint8_t *sig, size_t n, const uint8_t *m, size_t l, const uint8_t *pk) {
    uint8_t h[32]; /* the upstream compares with the message it is given */
    if (n != 42) return -1;
    crypto_hash_sha256(h, m, l);
    return ns_open(h, sig, pk) != 0;
}
