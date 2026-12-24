/* NextSSL adapter for gost28147-mesh (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "gost89.h"
/* gost_cnt_inc and gost_cnt_next of gost_crypt.c (the EVP code around them is not taken) */
static void gost_cnt_inc(unsigned char *c) {
    uint32_t g = c[0] | (uint32_t)c[1] << 8 | (uint32_t)c[2] << 16 | (uint32_t)c[3] << 24, u;
    g += 0x01010101u;
    c[0] = (unsigned char)g; c[1] = (unsigned char)(g >> 8); c[2] = (unsigned char)(g >> 16); c[3] = (unsigned char)(g >> 24);
    g = c[4] | (uint32_t)c[5] << 8 | (uint32_t)c[6] << 16 | (uint32_t)c[7] << 24; u = g;
    g += 0x01010104u;
    if (u > g) g++; /* addition modulo 2^32 - 1 */
    c[4] = (unsigned char)g; c[5] = (unsigned char)(g >> 8); c[6] = (unsigned char)(g >> 16); c[7] = (unsigned char)(g >> 24);
}
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    gost_ctx c; unsigned char iv[8], buf[8]; size_t i, count = 0;
    (void)op; (void)kl; (void)nl; (void)a; (void)al; (void)ol;
    memset(&c, 0, sizeof c);
    gost_init(&c, &Gost28147_CryptoProParamSetA);
    gost_key_nomask(&c, k);
    memcpy(iv, n, 8);
    for (i = 0; i < il; i++) {
        if (i % 8 == 0) {
            if (count == 1024) cryptopro_key_meshing(&c, iv);
            if (count == 0) { gostcrypt(&c, iv, buf); memcpy(iv, buf, 8); }
            gost_cnt_inc(iv);
            gostcrypt(&c, iv, buf);
            count = count % 1024 + 8;
        }
        out[i] = in[i] ^ buf[i % 8];
    }
    gost_destroy(&c);
    wipe(buf, 8); wipe(iv, 8);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
