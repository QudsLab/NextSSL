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

void nextssl__solmae_1024__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__solmae_1024__rng_failed(void) { return ns_fail; }

/* NextSSL shim (not upstream, no primitive). Replaces upstream src/randombytes.c (a global PRNG seeded from the clock)
 * and src/nist.c (not compiled): every random byte, including the sampler's get64()/get8(), now comes from the
 * caller's entropy callback. Entry points follow nist.c's key/signature layout, with two deliberate differences:
 *  - the message must be exactly MSG_BYTES (32): upstream sign()/verify() silently use only the first 32 bytes;
 *  - verification copies the message before calling upstream verify() (nist.c's crypto_sign_open passes an
 *    uninitialised buffer), and rejects a wrong signature header byte.
 * Detached signature = nonce(SOLMAE_K/8 = 40) || (0x20+9) || s1 (D doubles) || s2 (D doubles). The header byte is 9
 * for both degrees, as in upstream nist.c. Upstream verify() never reads s2 (it recomputes it): s2 bytes are not
 * authenticated. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "inner.h"
#include "precomp.h"
#include "randombytes.h"

#define DD ((size_t)SOLMAE_D)
#define NONCE ((size_t)(SOLMAE_K / 8))
#define PK_LEN (1 + sizeof(fpr) * DD)
#define SK_LEN (1 + 4 * sizeof(fpr) * DD)
#define SIG_LEN (NONCE + 1 + 2 * sizeof(fpr) * DD)

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static int ns_rand(void *out, size_t n) {
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        ns_spent(out, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

int randombytes(uint8_t *buf, size_t n) { return ns_rand(buf, n); }
uint64_t get64(void) { uint64_t v; ns_rand(&v, sizeof v); return v; }
uint8_t get8(void) { uint8_t v; ns_rand(&v, sizeof v); return v; }
void seed_rng(void) { /* upstream seeded a global PRNG from the clock; nothing to seed here */ }

size_t ns_pk_bytes(void) { return PK_LEN; }
size_t ns_sk_bytes(void) { return SK_LEN; }
size_t ns_sig_bytes_max(void) { return SIG_LEN; }

int ns_keypair(unsigned char *pk, unsigned char *sk) {
    public_key *P = (public_key *)calloc(1, sizeof *P);
    secret_key *S = (secret_key *)calloc(1, sizeof *S);
    int rc = -1;
    if (P == NULL || S == NULL) goto done;
    keygen_full(S, P);
    pk[0] = 0x00 + 9;
    sk[0] = 0x50 + 9;
    memcpy(pk + 1, P->h.coeffs, sizeof(fpr) * DD);
    memcpy(sk + 1, S->b10.coeffs, sizeof(fpr) * DD);
    memcpy(sk + 1 + sizeof(fpr) * DD, S->b11.coeffs, sizeof(fpr) * DD);
    memcpy(sk + 1 + 2 * sizeof(fpr) * DD, S->b20.coeffs, sizeof(fpr) * DD);
    memcpy(sk + 1 + 3 * sizeof(fpr) * DD, S->b21.coeffs, sizeof(fpr) * DD);
    rc = 0;
done:
    if (S != NULL) ns_wipe(S, sizeof *S);
    free(S);
    free(P);
    return rc;
}

int ns_sign(unsigned char *sig, size_t *siglen, const unsigned char *m, size_t mlen, const unsigned char *sk) {
    secret_key *S;
    signature *s;
    int rc = -1;
    if (mlen != MSG_BYTES || sk[0] != 0x50 + 9) return -1;
    S = (secret_key *)calloc(1, sizeof *S);
    s = (signature *)calloc(1, sizeof *s);
    if (S == NULL || s == NULL) goto done;
    memcpy(S->b10.coeffs, sk + 1, sizeof(fpr) * DD);
    memcpy(S->b11.coeffs, sk + 1 + sizeof(fpr) * DD, sizeof(fpr) * DD);
    memcpy(S->b20.coeffs, sk + 1 + 2 * sizeof(fpr) * DD, sizeof(fpr) * DD);
    memcpy(S->b21.coeffs, sk + 1 + 3 * sizeof(fpr) * DD, sizeof(fpr) * DD);
    precomp_GSO(S);
    precomp_sigma(S);
    precomp_beta_hat(S);
    sign(m, S, s);
    memcpy(sig, s->r, NONCE);
    sig[NONCE] = 0x20 + 9;
    memcpy(sig + NONCE + 1, s->s1.coeffs, sizeof(fpr) * DD);
    memcpy(sig + NONCE + 1 + sizeof(fpr) * DD, s->s2.coeffs, sizeof(fpr) * DD);
    *siglen = SIG_LEN;
    rc = 0;
done:
    if (S != NULL) ns_wipe(S, sizeof *S);
    free(S);
    free(s);
    return rc;
}

/* 1 = valid, 0 = invalid, -1 = malformed input */
int ns_verify(const unsigned char *sig, size_t siglen, const unsigned char *m, size_t mlen, const unsigned char *pk) {
    public_key *P;
    signature *s;
    uint8_t mm[MSG_BYTES];
    int rc = -1;
    if (mlen != MSG_BYTES || siglen != SIG_LEN || pk[0] != 0x00 + 9 || sig[NONCE] != 0x20 + 9) return -1;
    P = (public_key *)calloc(1, sizeof *P);
    s = (signature *)calloc(1, sizeof *s);
    if (P == NULL || s == NULL) goto done;
    memcpy(P->h.coeffs, pk + 1, sizeof(fpr) * DD);
    memcpy(s->r, sig, NONCE);
    memcpy(s->s1.coeffs, sig + NONCE + 1, sizeof(fpr) * DD);
    memcpy(s->s2.coeffs, sig + NONCE + 1 + sizeof(fpr) * DD, sizeof(fpr) * DD);
    memcpy(mm, m, sizeof mm);
    rc = verify(mm, P, s) ? 1 : 0;
done:
    free(P);
    free(s);
    return rc;
}
