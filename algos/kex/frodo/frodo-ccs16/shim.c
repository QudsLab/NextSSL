/* NextSSL adapter for frodo-ccs16 (not upstream code): argument passing, randomness and wiping only; the algorithm is upstream code. */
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

void nextssl__frodo_ccs16__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__frodo_ccs16__rng_failed(void) { return ns_fail; }

static int ns_random(void *out, size_t n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, (unsigned char *)out, n) != 0) {
        memset(out, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

#include <stdlib.h>
#include "lwe.h"
#include "lwekex.h"
int RAND_bytes(unsigned char *out, int n) { return ns_random(out, (size_t)n) == 0; }
void ns_bzero(void *p, size_t n) { volatile unsigned char *q = p; while (n--) *q++ = 0; }
#define SB (LWE_N * LWE_N_BAR * 2)
int shim_keypair(uint8_t *pk, uint8_t *sk) {
    LWE_PAIR *k = LWE_PAIR_new(); int r = -1;
    if (k == NULL) return -1;
    if (LWE_PAIR_generate_key(k, 1, NULL) == 1) { memcpy(pk, k->pub->param->seed, 16); memcpy(pk + 16, k->pub->b, LWE_PUB_LENGTH); memcpy(sk, k->s, SB); r = 0; }
    ns_bzero(k->s, SB); LWE_PAIR_free(k);
    return r;
}
int shim_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    LWE_PAIR *k = LWE_PAIR_new(); LWE_PUB *p = NULL; LWE_REC *c = LWE_REC_new(); uint8_t seed[16]; int r = -1;
    memcpy(seed, pk, 16);
    if (k && c && o2i_LWE_PUB(&p, pk + 16, LWE_PUB_LENGTH) && LWE_PAIR_generate_key(k, 0, seed) == 1 && LWEKEX_compute_key_bob(ss, 32, c, p, k, NULL) == 32) {
        memcpy(ct, k->pub->b, LWE_PUB_LENGTH); memcpy(ct + LWE_PUB_LENGTH, c->c, LWE_REC_HINT_LENGTH); r = 0;
    }
    if (k) { ns_bzero(k->s, SB); LWE_PAIR_free(k); }
    if (p) LWE_PUB_free(p);
    if (c) LWE_REC_free(c);
    return r;
}
int shim_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    LWE_PAIR *k = LWE_PAIR_new(); LWE_PUB *p = NULL; LWE_REC *c = LWE_REC_new(); int r = -1;
    if (k && c && o2i_LWE_PUB(&p, ct, LWE_PUB_LENGTH) && o2i_LWE_REC(&c, ct + LWE_PUB_LENGTH, LWE_REC_HINT_LENGTH)) { memcpy(k->s, sk, SB); r = LWEKEX_compute_key_alice(ss, 32, p, c, k, NULL) == 32 ? 0 : -1; ns_bzero(k->s, SB); }
    if (k) LWE_PAIR_free(k);
    if (p) LWE_PUB_free(p);
    if (c) LWE_REC_free(c);
    return r;
}
