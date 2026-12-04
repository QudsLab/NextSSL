/* NextSSL shim (not crypto): routes the upstream's randombytes() to the caller's entropy source through a per-thread
 * callback, so every random byte comes from the nextssl EntropySource. */
#include <stddef.h>
#include <string.h>
#include "api.h"
#include "sizes.h"
#include "randombytes.h"

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;
/* After an entropy failure the call is reported as failed and its output discarded; rejection loops still need varying
 * bytes to terminate, so a non-secret counter stream (splitmix64) fills the buffer. */
static NS_TLS unsigned long long ns_spent_ctr;

void nextssl__4hfe__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__4hfe__rng_failed(void) { return ns_fail; }

void randombytes(unsigned char *out, unsigned long long n) {
    if (n != 0 && (ns_fill == NULL || ns_fill(ns_ctx, out, (size_t)n) != 0)) {
        unsigned long long i;
        for (i = 0; i < n; i++) {
            unsigned long long x = (++ns_spent_ctr) * 0x9E3779B97F4A7C15ULL;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
            x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
            out[i] = (unsigned char)(x ^ (x >> 31));
        }
        ns_fail = 1;
        return;
    }
    return;
}

#include <openssl/sha.h>
#include "crypto_encrypt.h"

/* The Pke trait gives decryption no entropy source, but the root finding of the secret operation is randomised. Its
 * octets are expanded with SHA-256 (nextssl-ossl-min) from a digest of the secret key and the ciphertext. */
typedef struct {
    unsigned char seed[32 + 4];
    unsigned char block[32];
    unsigned int left, ctr;
} ns_det;

static int ns_det_fill(void *arg, unsigned char *out, size_t n) {
    ns_det *d = (ns_det *)arg;
    while (n--) {
        if (d->left == 0) {
            d->seed[32] = (unsigned char)(d->ctr >> 24); d->seed[33] = (unsigned char)(d->ctr >> 16);
            d->seed[34] = (unsigned char)(d->ctr >> 8); d->seed[35] = (unsigned char)d->ctr;
            SHA256(d->seed, sizeof d->seed, d->block);
            d->ctr++;
            d->left = 32;
        }
        *out++ = d->block[32 - d->left--];
    }
    return 0;
}

int nextssl__4hfe__decrypt(unsigned char *m, unsigned long long *mlen, const unsigned char *c, unsigned long long clen, const unsigned char *sk) {
    ns_det d;
    unsigned char two[64];
    int rc;
    SHA256(sk, CRYPTO_SECRETKEYBYTES, two);
    SHA256(c, (size_t)clen, two + 32);
    memset(&d, 0, sizeof d);
    SHA256(two, sizeof two, d.seed);
    nextssl__4hfe__rng_set(ns_det_fill, &d);
    rc = crypto_encrypt_open(m, mlen, c, clen, sk);
    nextssl__4hfe__rng_set(NULL, NULL);
    memset(&d, 0, sizeof d);
    return rc;
}

/* The Rust glue's sizes must be the upstream's on every target. */
typedef char ns_check_pk[((CRYPTO_PUBLICKEYBYTES) == 23040) ? 1 : -1];
typedef char ns_check_sk[((CRYPTO_SECRETKEYBYTES) == 8480) ? 1 : -1];
typedef char ns_check_enc[((ENCRYPTION_BYTES) == 68) ? 1 : -1];
