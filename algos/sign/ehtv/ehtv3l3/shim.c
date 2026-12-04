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

/* NextSSL (not crypto): EHT seeds a deterministic AES-256-CTR-DRBG from the secret key (randombytes_init(sk)) and then
 * draws all further randomness from it (deterministic signing, key derivation). The package's rng.c supplies that DRBG
 * (its AES through nextssl-ossl-min); upstream.patches renames its two entry points to nextssl_upstream_*. Before the
 * first randombytes_init of a call every byte still comes from the caller's EntropySource; afterwards from the DRBG.
 * The DRBG state is per thread and is wiped when the call ends (rng_set(NULL)). */
#include "rng.h"
extern NS_DRBG_TLS AES256_CTR_DRBG_struct DRBG_ctx;
void nextssl_upstream_randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string, int security_strength);
int nextssl_upstream_randombytes(unsigned char *x, unsigned long long xlen);
static NS_TLS int ns_drbg;

void randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string, int security_strength) {
    nextssl_upstream_randombytes_init(entropy_input, personalization_string, security_strength);
    ns_drbg = 1;
}

static void ns_drbg_wipe(void) {
    volatile unsigned char *p = (volatile unsigned char *)&DRBG_ctx;
    for (size_t i = 0; i < sizeof DRBG_ctx; i++) p[i] = 0;
    ns_drbg = 0;
}

void nextssl__ehtv3l3__rng_set(ns_fill_fn f, void *ctx) {
    if (f == NULL) ns_drbg_wipe();
    ns_drbg = 0;
    ns_fill = f; ns_ctx = ctx; ns_fail = 0;
}
int nextssl__ehtv3l3__rng_failed(void) { return ns_fail; }

int randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return 0;
    if (ns_drbg) return nextssl_upstream_randombytes(output, n);
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        memset(output, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}
