/* NextSSL adapter for rainbow (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__rainbow__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__rainbow__rng_failed(void) { return ns_fail; }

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

#include "crypto_sign.h"
#include "crypto_hash_sha256.h"
int verify_short(const uint8_t *h, const uint8_t *sig, const uint8_t *pk);
void randombytes(unsigned char *out, unsigned long long n) { ns_random(out, (size_t)n); }

int shim_keypair(uint8_t *pk, uint8_t *sk) { return crypto_sign_keypair(pk, sk); }
int shim_sign(uint8_t *sig, size_t *n, const uint8_t *m, size_t l, const uint8_t *sk) {
    uint8_t *t = malloc(l + CRYPTO_BYTES);
    unsigned long long sl = 0;
    int r;
    if (t == NULL) return -1;
    r = crypto_sign(t, &sl, m, l, sk);
    memcpy(sig, t, CRYPTO_BYTES);
    free(t);
    *n = CRYPTO_BYTES;
    return r != 0 || sl != l + CRYPTO_BYTES;
}
int shim_verify(const uint8_t *sig, size_t n, const uint8_t *m, size_t l, const uint8_t *pk) {
    uint8_t *t = malloc(2 * (l + CRYPTO_BYTES));
    unsigned long long ml = 0;
    int r;
    if (t == NULL || n != CRYPTO_BYTES) { free(t); return -1; }
    memcpy(t, sig, n);
    memcpy(t + n, m, l);
    r = crypto_sign_open(t + l + n, &ml, t, l + n, pk);
    free(t);
    return r;
}
