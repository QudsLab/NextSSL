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

void nextssl__preon192c__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__preon192c__rng_failed(void) { return ns_fail; }

/* After an entropy failure the call is reported as failed (ns_fail) and its output discarded by the glue. The
 * upstream asserts that every random draw succeeds (prover.c: assert(merkle_tree_compute(...) == 0)), so a -1 here
 * would abort the whole process: fill with a non-secret counter stream (splitmix64) and report success upstream. */
static NS_TLS unsigned long long ns_spent_ctr;
int randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        unsigned long long i;
        for (i = 0; i < n; i++) {
            unsigned long long x = (++ns_spent_ctr) * 0x9E3779B97F4A7C15ULL;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
            x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
            output[i] = (unsigned char)(x ^ (x >> 31));
        }
        ns_fail = 1;
        return 0;
    }
    return 0;
}
