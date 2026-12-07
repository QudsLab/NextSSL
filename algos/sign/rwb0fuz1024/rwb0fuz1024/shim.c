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

extern void nextssl_bignum_rand_set(int (*fn)(unsigned char *, size_t)); /* nextssl-bignum: mpz_probab_prime_p, mpz_nextprime, mpz_urandomb, ... */
static int ns_bn_rand(unsigned char *b, size_t n) { if (ns_fill != NULL && ns_fill(ns_ctx, b, n) == 0) return 1; ns_fail = 1; return 0; }
void nextssl__rwb0fuz1024__rng_set(ns_fill_fn f, void *ctx) {
    ns_fill = f; ns_ctx = ctx; ns_fail = 0;
    nextssl_bignum_rand_set(f != NULL ? ns_bn_rand : NULL);
}
int nextssl__rwb0fuz1024__rng_failed(void) { return ns_fail; }

/* Same type as the upstream declaration its callers see (void, unsigned long long length): a different
 * signature is a trapping call on wasm32 (rust-lld "function signature mismatch"). */
void randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        memset(output, 0, n);
        ns_fail = 1;
    }
}
