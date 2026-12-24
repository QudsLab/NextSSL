/* NextSSL shim (not crypto): builds the excerpts of GNUnet's crypto_ecc.c and crypto_hpke.c (verbatim line ranges,
 * see upstream/ORIGIN.md), routes GNUnet's and libsodium's randomness to the caller's entropy source through a
 * per-thread callback, and exposes plain byte-array entry points. */
#include <sodium.h>
#include "platform.h"

#include "crypto_ecc_x25519.inc"
#include "crypto_hpke_common.inc"
#include "crypto_hpke_elligator.inc"

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif

typedef int (*ns_fill_fn)(void *ctx, unsigned char *out, size_t n);
static NS_TLS ns_fill_fn ns_fill;
static NS_TLS void *ns_ctx;
static NS_TLS int ns_fail;
/* After an entropy failure the call is reported as failed and its output discarded; the key generation loop still
 * needs varying bytes to terminate, so a non-secret counter stream (splitmix64) fills the buffer. */
static NS_TLS unsigned long long ns_spent_ctr;

void ns_rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int ns_rng_failed(void) { return ns_fail; }

void GNUNET_CRYPTO_random_block(void *buffer, size_t length) {
    unsigned char *out = (unsigned char *)buffer;
    if (length != 0 && (ns_fill == NULL || ns_fill(ns_ctx, out, length) != 0)) {
        size_t i;
        for (i = 0; i < length; i++) {
            unsigned long long x = (++ns_spent_ctr) * 0x9E3779B97F4A7C15ULL;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
            x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
            out[i] = (unsigned char)(x ^ (x >> 31));
        }
        ns_fail = 1;
    }
}

/* Referenced by libsodium's core_ed25519.c (not reached by this KEM). */
void randombytes_buf(void *const buf, const size_t size) { GNUNET_CRYPTO_random_block(buf, size); }
void sodium_misuse(void) { abort(); }

int ns_public_key(unsigned char pk[32], const unsigned char sk[32]) {
    return crypto_scalarmult_curve25519_base(pk, sk);
}

int ns_encaps(const unsigned char pk[32], unsigned char ct[32], unsigned char ss[32]) {
    struct GNUNET_CRYPTO_HpkePublicKey pkR = {0};
    struct GNUNET_CRYPTO_HpkeEncapsulation c;
    struct GNUNET_ShortHashCode s;
    GNUNET_CRYPTO_ecdhe_elligator_initialize();
    memcpy(pkR.ecdhe_key.q_y, pk, 32);
    if (GNUNET_OK != GNUNET_CRYPTO_hpke_elligator_kem_encaps(&pkR, &c, &s))
        return -1;
    memcpy(ct, c.y, 32);
    memcpy(ss, s.bits, 32);
    sodium_memzero(&s, sizeof s);
    return 0;
}

int ns_decaps(const unsigned char sk[32], const unsigned char ct[32], unsigned char ss[32]) {
    struct GNUNET_CRYPTO_HpkePrivateKey skR = {0};
    struct GNUNET_CRYPTO_HpkeEncapsulation c;
    struct GNUNET_CRYPTO_ElligatorRepresentative r;
    struct GNUNET_CRYPTO_EcdhePublicKey point, dh;
    struct GNUNET_ShortHashCode s;
    int rc = -1;
    GNUNET_CRYPTO_ecdhe_elligator_initialize();
    memcpy(skR.ecdhe_key.d, sk, 32);
    memcpy(c.y, ct, 32);
    memcpy(r.r, ct, 32);
    /* upstream asserts (aborts) when X25519 gives the all-zero value: reject that ciphertext first. */
    GNUNET_CRYPTO_ecdhe_elligator_decoding(&point, NULL, &r);
    if (GNUNET_OK == GNUNET_CRYPTO_x25519_ecdh(&skR.ecdhe_key, &point, &dh) &&
        GNUNET_OK == GNUNET_CRYPTO_hpke_elligator_kem_decaps(&skR, &c, &s)) {
        memcpy(ss, s.bits, 32);
        rc = 0;
    }
    sodium_memzero(&skR, sizeof skR);
    sodium_memzero(&dh, sizeof dh);
    sodium_memzero(&s, sizeof s);
    return rc;
}

/* For the upstream's published Elligator vectors (test_crypto_elligator.c). */
void ns_direct_map(unsigned char point[32], const unsigned char repr[32]) {
    struct GNUNET_CRYPTO_ElligatorRepresentative r;
    struct GNUNET_CRYPTO_EcdhePublicKey p = {0};
    GNUNET_CRYPTO_ecdhe_elligator_initialize();
    memcpy(r.r, repr, 32);
    GNUNET_CRYPTO_ecdhe_elligator_decoding(&p, NULL, &r);
    memcpy(point, p.q_y, 32);
}

int ns_inverse_map(unsigned char repr[32], const unsigned char point[32]) {
    struct GNUNET_CRYPTO_ElligatorRepresentative r = {0};
    struct GNUNET_CRYPTO_EcdhePublicKey p;
    bool ok;
    GNUNET_CRYPTO_ecdhe_elligator_initialize();
    memcpy(p.q_y, point, 32);
    ok = GNUNET_CRYPTO_ecdhe_elligator_encoding(0, &r, &p);
    memcpy(repr, r.r, 32);
    return ok ? 0 : -1;
}
