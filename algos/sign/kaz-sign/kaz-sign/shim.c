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

extern void nextssl_bignum_rand_set(int (*fn)(unsigned char *, size_t)); /* nextssl-bignum: mpz_probab_prime_p, mpz_nextprime, mpz_urandomb, ... */
static int ns_bn_rand(unsigned char *b, size_t n) { if (ns_fill != NULL && ns_fill(ns_ctx, b, n) == 0) return 1; ns_fail = 1; return 0; }
void nextssl__kaz_sign__rng_set(ns_fill_fn f, void *ctx) {
    ns_fill = f; ns_ctx = ctx; ns_fail = 0;
    nextssl_bignum_rand_set(f != NULL ? ns_bn_rand : NULL);
}
int nextssl__kaz_sign__rng_failed(void) { return ns_fail; }

int randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        memset(output, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}
