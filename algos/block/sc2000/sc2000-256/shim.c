/* NextSSL adapter for sc2000-256 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define __stdcall
#define __export
#include "sc2000.c"
static uint32_t rd32(const unsigned char *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
static void wr32(unsigned char *b, uint32_t v) { b[0] = (unsigned char)(v >> 24); b[1] = (unsigned char)(v >> 16); b[2] = (unsigned char)(v >> 8); b[3] = (unsigned char)v; }

typedef struct { u32 ek[64]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) { u32 u[8]; int i; for (i = 0; i < 8; i++) u[i] = rd32(k + 4 * i); sc2000_setup(u, c->ek); }
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) {
    u32 b[4]; const u32 *ek = c->ek; int i;
#define ST b[0], b[1], b[2], b[3]
#define TO &b[0], &b[1], &b[2], &b[3]
    for (i = 0; i < 4; i++) b[i] = rd32(in + 4 * i);
    /* crypt() of the upstream stops at round key 55 (the 128-bit version); 192 and 256-bit keys have one more round, 56..63 */
    if (e) {
        sc2000_crypt(b, ek);
        R_func(ST, 0x55555555, TO); R_func(b[2], b[3], b[0], b[1], 0x55555555, TO);
        I_func(ST, ek[56], ek[57], ek[58], ek[59], TO); B_func(ST, TO); I_func(ST, ek[60], ek[61], ek[62], ek[63], TO);
    } else {
        I_func(ST, ek[60], ek[61], ek[62], ek[63], TO); Bi_func(ST, TO); I_func(ST, ek[56], ek[57], ek[58], ek[59], TO);
        R_func(ST, 0x55555555, TO); R_func(b[2], b[3], b[0], b[1], 0x55555555, TO);
        sc2000_decrypt(b, ek);
    }
    for (i = 0; i < 4; i++) wr32(out + 4 * i, b[i]);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 0); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 32) return NULL;
    c = (shim_ctx *)calloc(1, sizeof(shim_ctx));
    if (c == NULL) return NULL;
    setup(c, key);
    return c;
}

int shim_enc(const void *c, const unsigned char *in, unsigned char *out) {
    enc((const shim_ctx *)c, in, out);
    return 0;
}

int shim_dec(const void *c, const unsigned char *in, unsigned char *out) {
    dec((const shim_ctx *)c, in, out);
    return 0;
}

void shim_free(void *c) {
    if (c != NULL) {
        wipe(c, sizeof(shim_ctx));
        free(c);
    }
}
