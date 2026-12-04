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

void nextssl__paloma192__rng_set(ns_fill_fn f, void *ctx) { ns_fill = f; ns_ctx = ctx; ns_fail = 0; }
int nextssl__paloma192__rng_failed(void) { return ns_fail; }

int randombytes(unsigned char *output, unsigned long long n) {
    if (n == 0) return 0;
    if (ns_fill == NULL || ns_fill(ns_ctx, output, n) != 0) {
        memset(output, 0, n);
        ns_fail = 1;
        return -1;
    }
    return 0;
}

/* NextSSL bridge (not crypto): the upstream API is crypto_PALOMA_*(.., PARAM*) with a GF table set built by GF_init.
 * This exposes the NIST names crypto_kem_* expected by the Rust glue; the tables are built once per thread. */
#include "api.h"
#include "gf_table_gen.h"
/* kat/api.h declares these only in its mode-5 branch (misplaced #endif); same prototypes as PALOMA.c. */
int crypto_PALOMA_keypair(unsigned char *pk, unsigned char *sk, PARAM *p);
int crypto_PALOMA_enc(unsigned char *ct, unsigned char *key, const unsigned char *pk, PARAM *p);
int crypto_PALOMA_dec(unsigned char *key, const unsigned char *ct, const unsigned char *sk, PARAM *p);

static NS_TLS PARAM ns_param;
static NS_TLS int ns_param_ready;

static PARAM *ns_params(void) {
    if (!ns_param_ready) {
        const int n = 5568, t = 128;
        GF_init(&ns_param, n, n - 13 * t, t);
        ns_param_ready = 1;
    }
    return &ns_param;
}

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk) { return crypto_PALOMA_keypair(pk, sk, ns_params()); }
int crypto_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk) { return crypto_PALOMA_enc(ct, ss, pk, ns_params()); }
int crypto_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk) { return crypto_PALOMA_dec(ss, ct, sk, ns_params()); }
