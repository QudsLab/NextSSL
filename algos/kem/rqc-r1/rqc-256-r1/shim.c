/* NextSSL adapter for rqc-256-r1 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__rqc_256_r1__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__rqc_256_r1__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "api.h"
int randombytes(unsigned char *x, unsigned long long n); /* int, as upstream lib/rng/rng.h declares it */
int randombytes(unsigned char *x, unsigned long long n) { return ns_random(x, (size_t)n); }
_Static_assert(CRYPTO_PUBLICKEYBYTES == 1795 && CRYPTO_SECRETKEYBYTES == 1835 && CRYPTO_CIPHERTEXTBYTES == 3574 && CRYPTO_BYTES == 64, "sizes");
int shim_keypair(uint8_t *pk, uint8_t *sk) { return crypto_kem_keypair(pk, sk); }
int shim_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) { return crypto_kem_enc(ct, ss, pk); }
int shim_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { (void)crypto_kem_dec(ss, ct, sk); return 0; }
