/* NextSSL shim (not crypto): routes the upstream's randombytes() to the caller's entropy source through a per-thread
 * callback, so every random byte comes from the nextssl EntropySource. */
#include <stddef.h>
#include <string.h>
#include <cmath>
#include <NTL/ZZ.h>
#include "fs_lwe_sign.h"
#include "sizes.h"
int randombytes(unsigned char *, unsigned long long);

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

extern "C" void nextssl__fslwe25__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
extern "C" int nextssl__fslwe25__rng_failed(void) { return ns_fail; }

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


#if defined(_WIN32)
/* POSIX random() does not exist on Windows (see compat/crypto_sign.h); the upstream's aux.cpp draws its coefficients from it. Same source as randombytes(). */
extern "C" long ns_random_win(void) {
    unsigned char b[4];
    randombytes(b, sizeof b);
    unsigned long v = ((unsigned long)b[0] << 24) | ((unsigned long)b[1] << 16) | ((unsigned long)b[2] << 8) | b[3];
    return (long)(v & 0x7fffffffUL);
}
#endif

/* The package never seeds NTL's generator (its init_random has no caller), so NTL would seed itself from the system:
 * it is seeded here, for every call, from the caller's entropy. */
static int ns_seed_ntl(void) {
    unsigned char seed[32];
    int rc = randombytes(seed, sizeof seed);
    NTL::SetSeed(NTL::ZZFromBytes(seed, sizeof seed));
    memset(seed, 0, sizeof seed);
    return rc;
}

extern "C" int nextssl__fslwe25__ns_sign_keypair(unsigned char *pk, unsigned char *sk) {
    if (ns_seed_ntl() != 0) return -1;
    return crypto_sign_keypair(pk, sk);
}

extern "C" int nextssl__fslwe25__ns_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk) {
    if (ns_seed_ntl() != 0) return -1;
    return crypto_sign(sm, smlen, m, mlen, sk);
}

extern "C" int nextssl__fslwe25__ns_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long smlen, const unsigned char *pk) {
    if (smlen < (unsigned long long)(BYTES_SIGNATUR_E + BYTES_SIGNATUR_Z)) return -1;
    return crypto_sign_open(m, mlen, sm, smlen, pk);
}
