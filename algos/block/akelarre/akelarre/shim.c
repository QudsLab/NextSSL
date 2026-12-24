/* NextSSL adapter for akelarre (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "akelarre.h"
#include "keygen.h"
#define ROUNDS 4

typedef struct { uint32_t e[13 * ROUNDS + 9], d[13 * ROUNDS + 9]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) {
    uint16_t mk[8]; int i, r;
    memcpy(mk, k, 16);
    gen_encrypt_keys(mk, c->e, ROUNDS);
    /* gen_decrypt_keys of the upstream (keygen.c) without its heap copy of the key, which it never frees */
    c->d[0] = 0u - c->e[4 + 13 * ROUNDS + 1]; c->d[1] = c->e[4 + 13 * ROUNDS + 2]; c->d[2] = c->e[4 + 13 * ROUNDS + 3]; c->d[3] = 0u - c->e[4 + 13 * ROUNDS + 4];
    for (r = 0; r < ROUNDS; r++) {
        c->d[13 * r + 4] = 0u - c->e[4 + 13 * (ROUNDS - r)];
        for (i = 5; i <= 16; i++) c->d[13 * r + i] = c->e[13 * (ROUNDS - r - 1) + i];
    }
    c->d[13 * ROUNDS + 4] = 0u - c->e[4]; c->d[13 * ROUNDS + 5] = 0u - c->e[0]; c->d[13 * ROUNDS + 6] = c->e[1]; c->d[13 * ROUNDS + 7] = c->e[2]; c->d[13 * ROUNDS + 8] = 0u - c->e[3];
}
static void run(const shim_ctx *c, const unsigned char *in, unsigned char *out, int e) {
    const uint32_t *k = e ? c->e : c->d; Word w; unsigned r;
    memcpy(&w, in, 16); input_transformation(&w, k); for (r = 0; r < ROUNDS; r++) iterate(&w, r + 1, k); output_transformation(&w, k, ROUNDS); memcpy(out, &w, 16);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 1); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { run(c, in, out, 0); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 16) return NULL;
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
