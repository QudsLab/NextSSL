/* NextSSL adapter for sidh-p610 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__sidh_p610__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__sidh_p610__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "P610/P610_api.h"
#include "random/random.h"

int randombytes(unsigned char *x, unsigned long long n) { return ns_random(x, (size_t)n); }

/* Alice's key pair is the KEM key pair, Bob's ephemeral public key is the ciphertext. */
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    if (random_mod_order_A_SIDHp610(sk) != 0) return 1;
    return EphemeralKeyGeneration_A_SIDHp610(sk, pk);
}

int shim_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    uint8_t b[SIDH_SECRETKEYBYTES_B];
    int r = random_mod_order_B_SIDHp610(b);
    if (r == 0) r = EphemeralKeyGeneration_B_SIDHp610(b, ct);
    if (r == 0) r = EphemeralSecretAgreement_B_SIDHp610(b, pk, ss);
    memset(b, 0, sizeof b);
    return r;
}

int shim_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { return EphemeralSecretAgreement_A_SIDHp610(sk, ct, ss); }
