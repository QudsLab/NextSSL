/* NextSSL adapter for fors (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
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

void nextssl__fors__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__fors__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        /* the call is reported as failed and its output dropped; a counter stream lets rejection loops end */
        static NS_TLS uint64_t c;
        unsigned char *o = (unsigned char *)out;
        while (n--) {
            uint64_t x = ++c * 0x9E3779B97F4A7C15ull;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
            *o++ = (unsigned char)((x ^ (x >> 27)) >> 32);
        }
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include "params.h"
#include "fors.h"
#include "fips202.h"

/* The index string: SHAKE256(R || pk || message), as H_msg of SPHINCS+ without the tree index. */
static void digest(uint8_t *out, const uint8_t *r, const uint8_t *pk, const uint8_t *m, size_t l) {
    uint64_t s[26];
    shake256_inc_init(s);
    shake256_inc_absorb(s, r, SPX_N);
    shake256_inc_absorb(s, pk, 2 * SPX_N);
    shake256_inc_absorb(s, m, l);
    shake256_inc_finalize(s);
    shake256_inc_squeeze(out, SPX_FORS_MSG_BYTES, s);
}
/* pk = root || PK.seed, sk = SK.seed || pk || SK.prf */
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    spx_ctx ctx;
    uint32_t addr[8] = {0};
    static NS_TLS uint8_t sig[SPX_FORS_BYTES];
    uint8_t m[SPX_FORS_MSG_BYTES] = {0};
    if (ns_random(sk, SPX_N) || ns_random(sk + 3 * SPX_N, SPX_N) || ns_random(pk + SPX_N, SPX_N)) return -1;
    memcpy(ctx.sk_seed, sk, SPX_N);
    memcpy(ctx.pub_seed, pk + SPX_N, SPX_N);
    fors_sign(sig, pk, m, &ctx, addr);
    memcpy(sk + SPX_N, pk, 2 * SPX_N);
    memset(sig, 0, sizeof sig);
    memset(&ctx, 0, sizeof ctx);
    return 0;
}
int shim_sign(uint8_t *sig, size_t *n, const uint8_t *m, size_t l, const uint8_t *sk) {
    spx_ctx ctx;
    uint32_t addr[8] = {0};
    uint8_t root[SPX_N], d[SPX_FORS_MSG_BYTES];
    if (ns_random(sig, SPX_N)) return -1;
    memcpy(ctx.sk_seed, sk, SPX_N);
    memcpy(ctx.pub_seed, sk + 2 * SPX_N, SPX_N);
    digest(d, sig, sk + SPX_N, m, l);
    fors_sign(sig + SPX_N, root, d, &ctx, addr);
    memset(&ctx, 0, sizeof ctx);
    *n = SPX_N + SPX_FORS_BYTES;
    return memcmp(root, sk + SPX_N, SPX_N) != 0;
}
int shim_verify(const uint8_t *sig, size_t n, const uint8_t *m, size_t l, const uint8_t *pk) {
    spx_ctx ctx;
    uint32_t addr[8] = {0};
    uint8_t root[SPX_N], d[SPX_FORS_MSG_BYTES];
    if (n != SPX_N + SPX_FORS_BYTES) return -1;
    memset(&ctx, 0, sizeof ctx);
    memcpy(ctx.pub_seed, pk + SPX_N, SPX_N);
    digest(d, sig, pk, m, l);
    fors_pk_from_sig(root, sig + SPX_N, d, &ctx, addr);
    return memcmp(root, pk, SPX_N) != 0;
}
