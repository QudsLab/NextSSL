/* Generated shim (not crypto): routes the upstream's randombytes() to the caller's entropy
 * source through a per-thread callback, so every random byte comes from the nextssl EntropySource. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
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

void nextssl__shipovnik__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__shipovnik__rng_failed(void) { return ns_fail; }

/* Upstream's randombytes() is void and aborts on error; here a failed source sets the failure flag
 * (the Rust glue turns it into an error and discards the output) and fills with the non-secret counter stream. */
void randombytes(uint8_t *output, size_t n) {
    if (n == 0) return;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        ns_spent(output, n);
        ns_fail = 1;
    }
}

/* Exact length of a signature, derived by upstream's own routines: the signature is CS_BYTES of commitments
 * followed by one block per round whose size depends on the ternary challenge b[i] (b = f(H(msg || CS))):
 * challenge 2 -> 2 * N/8 bytes, challenge 0/1 -> SIGMA_PACKED_BYTES + N/8 bytes. Returns 0 on failure. */
#include "params.h"
#include "hash.h"
#include "sign.h"
#include "multiword.h"
#include <stdlib.h>
size_t ns_shipovnik_sig_len(const uint8_t *msg, size_t msg_len, const uint8_t *cs) {
    uint8_t h[GOST512_OUTPUT_BYTES];
    uint8_t b[DELTA];
    size_t total = CS_BYTES, i;
    uint8_t *buf;
    multiword_number_t mwh;
    if (msg_len > ((size_t)-1) - CS_BYTES) return 0;
    buf = (uint8_t *)malloc(msg_len + CS_BYTES);
    if (buf == NULL) return 0;
    memcpy(buf, msg, msg_len);
    memcpy(buf + msg_len, cs, CS_BYTES);
    streebog_512_f(buf, msg_len + CS_BYTES, h);
    free(buf);
    mwh = h_3_delta_shift(h, GOST512_OUTPUT_BYTES);
    if (mwh == NULL) return 0;
    if (h_to_ternary_vec(mwh, b, DELTA)) { multiword_number_free(mwh); return 0; }
    multiword_number_free(mwh);
    for (i = 0; i < DELTA; i++) {
        if (b[i] == 2) total += 2 * SHIPOVNIK_SECRETKEYBYTES;
        else if (b[i] == 0 || b[i] == 1) total += SIGMA_PACKED_BYTES + SHIPOVNIK_SECRETKEYBYTES;
        else return 0;
    }
    return total;
}
