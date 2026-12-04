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

void nextssl__dstu4145_m163_pb_test__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__dstu4145_m163_pb_test__rng_failed(void) { return ns_fail; }

/* NextSSL shim (not upstream, no primitive): replaces upstream src/drbg.c (drbg_random: OS entropy + CTR DRBG) so that
 * every random byte used by key generation and by the signing nonce k comes from the caller's entropy callback, and
 * exposes fixed-size entry points over the uapkic DSTU 4145 API for curve DSTU4145_M163_PB_TEST (ДСТУ 4145-2002,
 * Annex B). Wire formats are those of upstream dstu4145_self_test(): d = 21 bytes little endian, public key = Qx || Qy
 * (21 + 21 bytes), signature = R || S (21 + 21 bytes), message = the hash value H (32, 48 or 64 bytes; not hashed here). */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "byte-array.h"
#include "drbg.h"
#include "ec.h"
#include "dstu4145.h"
#include "uapkic-errors.h"

int dstu4145_init_sign(EcCtx *ctx, const ByteArray *d);
int dstu4145_init_verify(EcCtx *ctx, const ByteArray *qx, const ByteArray *qy);

#define LQ 21
#define PK_LEN (2 * LQ)
#define SK_LEN LQ
#define SIG_LEN (2 * LQ)

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

/* upstream drbg_random(): fill the whole array */
int drbg_random(ByteArray *random) {
    uint8_t *buf;
    size_t n;
    if (random == NULL) return RET_INVALID_PARAM;
    buf = ba_get_buf(random);
    n = ba_get_len(random);
    if (n == 0) return RET_OK;
    if (ns_fill == NULL || ns_fill(ns_ctx, buf, n) != 0) {
        ns_spent(buf, n);
        ns_fail = 1;
        return RET_INVALID_PARAM;
    }
    return RET_OK;
}

size_t ns_pk_bytes(void) { return PK_LEN; }
size_t ns_sk_bytes(void) { return SK_LEN; }
size_t ns_sig_bytes_max(void) { return SIG_LEN; }

static int hash_len_ok(size_t n) { return n == 32 || n == 48 || n == 64; }

int ns_keypair(unsigned char *pk, unsigned char *sk) {
    EcCtx *ctx = ec_alloc_default(EC_PARAMS_ID_DSTU4145_M163_PB_TEST);
    ByteArray *d = NULL, *qx = NULL, *qy = NULL;
    uint8_t tmp[LQ];
    int rc = -1;
    if (ctx == NULL) return -1;
    if (dstu4145_generate_privkey(ctx, &d) != RET_OK) goto done;
    if (ba_get_len(d) != SK_LEN) goto done;
    if (dstu4145_get_pubkey(ctx, d, &qx, &qy) != RET_OK) goto done;
    if (ba_get_len(qx) != LQ || ba_get_len(qy) != LQ) goto done;
    if (ba_to_uint8(d, tmp, LQ) != RET_OK) goto done;
    memcpy(sk, tmp, LQ);
    if (ba_to_uint8(qx, pk, LQ) != RET_OK) goto done;
    if (ba_to_uint8(qy, pk + LQ, LQ) != RET_OK) goto done;
    rc = 0;
done:
    ns_wipe(tmp, sizeof tmp);
    ba_free_private(d);
    ba_free(qx);
    ba_free(qy);
    ec_free(ctx);
    return rc;
}

int ns_sign(unsigned char *sig, size_t *siglen, const unsigned char *m, size_t mlen, const unsigned char *sk) {
    EcCtx *ctx;
    ByteArray *d = NULL, *h = NULL, *r = NULL, *s = NULL;
    int rc = -1;
    if (!hash_len_ok(mlen)) return -1;
    ctx = ec_alloc_default(EC_PARAMS_ID_DSTU4145_M163_PB_TEST);
    if (ctx == NULL) return -1;
    d = ba_alloc_from_uint8(sk, SK_LEN);
    h = ba_alloc_from_uint8(m, mlen);
    if (d == NULL || h == NULL) goto done;
    if (dstu4145_init_sign(ctx, d) != RET_OK) goto done;
    if (dstu4145_sign(ctx, h, &r, &s) != RET_OK) goto done;
    if (ba_get_len(r) != LQ || ba_get_len(s) != LQ) goto done;
    if (ba_to_uint8(r, sig, LQ) != RET_OK || ba_to_uint8(s, sig + LQ, LQ) != RET_OK) goto done;
    *siglen = SIG_LEN;
    rc = 0;
done:
    ba_free_private(d);
    ba_free(h);
    ba_free(r);
    ba_free(s);
    ec_free(ctx);
    return rc;
}

/* 1 = valid, 0 = invalid, -1 = malformed input or internal error */
int ns_verify(const unsigned char *sig, size_t siglen, const unsigned char *m, size_t mlen, const unsigned char *pk) {
    EcCtx *ctx;
    ByteArray *qx = NULL, *qy = NULL, *h = NULL, *r = NULL, *s = NULL;
    int rc = -1, ret;
    if (siglen != SIG_LEN || !hash_len_ok(mlen)) return -1;
    ctx = ec_alloc_default(EC_PARAMS_ID_DSTU4145_M163_PB_TEST);
    if (ctx == NULL) return -1;
    qx = ba_alloc_from_uint8(pk, LQ);
    qy = ba_alloc_from_uint8(pk + LQ, LQ);
    h = ba_alloc_from_uint8(m, mlen);
    r = ba_alloc_from_uint8(sig, LQ);
    s = ba_alloc_from_uint8(sig + LQ, LQ);
    if (qx == NULL || qy == NULL || h == NULL || r == NULL || s == NULL) goto done;
    if (dstu4145_init_verify(ctx, qx, qy) != RET_OK) goto done;
    ret = dstu4145_verify(ctx, h, r, s);
    if (ret == RET_OK) rc = 1;
    else if (ret == RET_VERIFY_FAILED) rc = 0;
done:
    ba_free(qx);
    ba_free(qy);
    ba_free(h);
    ba_free(r);
    ba_free(s);
    ec_free(ctx);
    return rc;
}
