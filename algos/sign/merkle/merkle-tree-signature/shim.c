/* NextSSL shim (not crypto): gives mls.c its SHA-256 callbacks and one call per operation. */
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include "mls.h"

#define NS_H 5            /* 2^5 = 32 byte hashes (SHA-256) */
#define NS_S 4            /* 2^4 = 16 signings per key */

static void *ns_alloc(void) { return malloc(sizeof(SHA256_CTX)); }
static void ns_init(void *c) { SHA256_Init((SHA256_CTX *)c); }
static void ns_update(void *c, const unsigned char *d, unsigned int n) { SHA256_Update((SHA256_CTX *)c, d, n); }
static void ns_final(void *c, unsigned char *out) { SHA256_Final(out, (SHA256_CTX *)c); }

static const mlsHsh_t ns_hash = { ns_alloc, ns_init, ns_update, ns_final, free, NS_H };

static mlsCtx_t ns_ctx(unsigned char *priv) {
    mlsCtx_t c;
    c.h = &ns_hash;
    c.r = priv;
    c.s = NS_S;
    return c;
}

size_t nextssl__merkle_tree_signature__priv_len(void) { mlsCtx_t c = ns_ctx(NULL); return mlsPrSz(&c); }
size_t nextssl__merkle_tree_signature__sig_len(void) { mlsCtx_t c = ns_ctx(NULL); return mlsSgSz(&c); }

/* Root of the tree of all one-time keys (the public key). 0 on success. */
int nextssl__merkle_tree_signature__public(unsigned char *priv, unsigned char pk[32]) {
    mlsCtx_t c = ns_ctx(priv);
    unsigned char *wa = malloc(mlsWaSz(&c));
    unsigned char *h;
    if (!wa) return -1;
    h = mlsHash(&c, wa);
    if (h) memcpy(pk, h, 32);
    free(wa);
    return h ? 0 : -1;
}

/* Signs SHA-256(msg) with the one-time key number `n`. 0 on success. */
int nextssl__merkle_tree_signature__sign(unsigned char *priv, unsigned int n, const unsigned char *msg, size_t mlen,
                                         unsigned char *sig) {
    mlsCtx_t c = ns_ctx(priv);
    unsigned char digest[32];
    unsigned char *wa = malloc(mlsWaSz(&c));
    unsigned char *end;
    if (!wa) return -1;
    SHA256(msg, mlen, digest);
    end = mlsSign(&c, wa, digest, sig, n);
    free(wa);
    return end ? 0 : -1;
}

/* 1 = signature of msg under pk, 0 = not, -1 = allocation failure. `len` must be the fixed signature length. */
int nextssl__merkle_tree_signature__verify(const unsigned char pk[32], const unsigned char *msg, size_t mlen,
                                           const unsigned char *sig, unsigned int len) {
    unsigned char digest[32];
    unsigned char *wa;
    unsigned char *root;
    mlsSz_t need;
    int ok;
    if (mlsEgSz(NS_H, sig, len) != len) return 0;
    need = mlsEwSz(NS_H, sig, len);
    if (!need) return 0;
    wa = malloc(need);
    if (!wa) return -1;
    SHA256(msg, mlen, digest);
    root = mlsExtract(&ns_hash, wa, digest, sig);
    ok = root != NULL && memcmp(root, pk, 32) == 0;
    free(wa);
    return ok;
}
