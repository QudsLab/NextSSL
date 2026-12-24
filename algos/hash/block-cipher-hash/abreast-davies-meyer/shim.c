/* NextSSL adapter for abreast-davies-meyer (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "safer.h"

/* Hash_Block() of safercmd.c, mode ABR, with the chaining values g = userkey_1 and h = userkey_2 as arguments */
static void hash_block(uint8_t *g, uint8_t *h, uint8_t *block) {
    safer_key_t key; safer_block_t w; int i;
    Safer_Expand_Userkey(h, block, SAFER_K128_DEFAULT_NOF_ROUNDS, 0, key);
    Safer_Encrypt_Block(g, key, w);
    Safer_Expand_Userkey(block, g, SAFER_K128_DEFAULT_NOF_ROUNDS, 0, key);
    for (i = 0; i < SAFER_BLOCK_LEN; i++) {
        g[i] ^= w[i];
        w[i] = h[i] ^ 0xFF;
    }
    Safer_Encrypt_Block(w, key, w);
    for (i = 0; i < SAFER_BLOCK_LEN; i++) h[i] ^= w[i];
}

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    (void)op; (void)k; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    uint8_t g[8] = {0}, h[8] = {0}, b[8]; uint64_t bits = (uint64_t)il * 8; size_t p, i;
    Safer_Init_Module(); /* fills the exp/log tables of this thread */
    for (p = 0; p < il; p += 8) {
        size_t m = il - p < 8 ? il - p : 8;
        memset(b, 0, 8); memcpy(b, in + p, m);
        hash_block(g, h, b);
    }
    for (i = 0; i < 8; i++) b[i] = (uint8_t)(bits >> (8 * i));
    hash_block(g, h, b);
    memcpy(out, g, 8); memcpy(out + 8, h, 8);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
