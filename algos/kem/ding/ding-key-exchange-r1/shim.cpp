/* NextSSL shim (not crypto): routes the upstream's randombytes() to the caller's entropy source through a per-thread
 * callback, so every random byte comes from the nextssl EntropySource. */
#include <stddef.h>
#include <string.h>
#include "api.h"
/* the entry points are defined by kem.c, which the package builds with the C++ compiler */
int crypto_kem_keypair(unsigned char *, unsigned char *);
int crypto_kem_enc(unsigned char *, unsigned char *, const unsigned char *);
int crypto_kem_dec(unsigned char *, const unsigned char *, const unsigned char *);
int randombytes(unsigned char *, unsigned long long);
static_assert((CRYPTO_PUBLICKEYBYTES) == 1040 && (CRYPTO_SECRETKEYBYTES) == 1536 && (CRYPTO_CIPHERTEXTBYTES) == 1088 && (CRYPTO_BYTES) == 64, "sizes");

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS thread_local
#endif

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;
/* After an entropy failure the call is reported as failed and its output discarded; rejection loops still need varying
 * bytes to terminate, so a non-secret counter stream (splitmix64) fills the buffer. */
static NS_TLS unsigned long long ns_spent_ctr;

extern "C" void nextssl__ding_key_exchange_r1__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
extern "C" int nextssl__ding_key_exchange_r1__rng_failed(void) { return ns_fail; }

int randombytes(unsigned char *out, unsigned long long n) {
    if (n != 0 && (ns_fill == NULL || ns_fill(ns_ctx, out, (size_t)n) != 0)) {
        unsigned long long i;
        for (i = 0; i < n; i++) {
            unsigned long long x = (++ns_spent_ctr) * 0x9E3779B97F4A7C15ULL;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
            x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
            out[i] = (unsigned char)(x ^ (x >> 31));
        }
        ns_fail = 1;
        return -1;
    }
    return 0;
}

/* The Rust glue's sizes must be the upstream's on every target. */


extern "C" int nextssl__ding_key_exchange_r1__ns_kem_keypair(unsigned char *pk, unsigned char *sk) { return crypto_kem_keypair(pk, sk); }

extern "C" int nextssl__ding_key_exchange_r1__ns_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk) { return crypto_kem_enc(ct, ss, pk); }

extern "C" int nextssl__ding_key_exchange_r1__ns_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk) { return crypto_kem_dec(ss, ct, sk); }
