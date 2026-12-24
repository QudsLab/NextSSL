/* trbdk3-yaea: line-by-line C port of the C++ source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#define NETSIZE 512
#define SHOWSIZE (NETSIZE / 2)
typedef struct { uint8_t net[NETSIZE], show[SHOWSIZE]; uint16_t in[NETSIZE + SHOWSIZE][2]; int index; } core;
/* the network is updated in place, node by node, as in the upstream */
static void fire_net(core *c) {
    int i;
    for (i = 0; i < NETSIZE; i++) c->net[i] = !(c->net[c->in[i][0]] ^ c->net[c->in[i][1]]);
    for (i = 0; i < SHOWSIZE; i++) c->show[i] = !(c->net[c->in[NETSIZE + i][0]] ^ c->net[c->in[NETSIZE + i][1]]);
}
static uint8_t get(core *c) {
    uint8_t r = 0; int i, f;
    for (i = 0; i < 8; i++) { f = (c->index + i) % SHOWSIZE; if (f == 0) fire_net(c); r |= (uint8_t)(c->show[f] << i); }
    c->index = (c->index + 8) % SHOWSIZE;
    return r;
}

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    core *c = (core *)calloc(1, sizeof *c); size_t i, b; int j;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    if (c == NULL) return 2;
    for (i = 0; i < 2 * (NETSIZE + SHOWSIZE); i++) for (j = 0; j < 9; j++) { b = 9 * i + (size_t)j; c->in[i / 2][i % 2] = (uint16_t)(c->in[i / 2][i % 2] << 1 | ((k[b / 8] >> (7 - b % 8)) & 1)); }
    fire_net(c);
    for (i = 0; i < il; i++) out[i] = in[i] ^ get(c);
    wipe(c, sizeof *c); free(c);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
