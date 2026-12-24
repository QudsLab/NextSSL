/* NextSSL adapter for btih (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "torrent.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    (void)op; (void)k; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    torrent_ctx *c = (torrent_ctx *)calloc(1, sizeof *c); int r;
    if (c == NULL) return 2;
    bt_init(c);
    bt_update(c, in, il);
    bt_final(c, out);
    r = c->error ? 2 : 0;
    bt_cleanup(c);
    free(c);
    return r;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
