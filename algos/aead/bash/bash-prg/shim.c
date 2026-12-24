/* NextSSL adapter for bash-prg (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "bee2/crypto/bash.h"
static int differs(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t d = 0; while (n--) d |= *a++ ^ *b++; return d != 0; }
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    size_t len = op ? il - 32 : il, sz = bashPrg_keep(); uint8_t tag[32]; void *st = malloc(sz); int r = 0;
    (void)ol;
    if (st == NULL) return -1;
    bashPrgStart(st, 256, 1, n, nl, k, kl);
    bashPrgAbsorb(a, al, st);
    if (len) memcpy(out, in, len);
    if (op) bashPrgDecr(out, len, st); else bashPrgEncr(out, len, st);
    bashPrgSqueeze(tag, 32, st);
    if (op == 0) memcpy(out + len, tag, 32);
    else if (differs(tag, in + len, 32)) { wipe(out, len); r = 1; }
    wipe(st, sz); wipe(tag, 32);
    free(st);
    return r;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
