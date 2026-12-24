/* redoc-iii: line-by-line C port of the K&R C source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned char key_table[2560], mask_table[16]; } shim_ctx;
/* initialize_key_table and create_mask_table. The upstream calls the platform's rand(); here it is the rand() given as
   the example in ISO C (7.22.2.2), so the result does not depend on the C library. */
static void setup(shim_ctx *c, const unsigned char *master_key) {
    static const int prime[17] = {1, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59};
    uint32_t next, v; int data_point, pi, pii;
    memset(c, 0, sizeof *c);
    for (pi = 1; pi <= 16; ++pi) {
        next = master_key[pi - 1] | (uint32_t)master_key[pi % 16] << 8;
        data_point = 0;
        for (pii = 0; pii < 2560; ++pii) {
            data_point += prime[pi]; if (data_point > 2559) data_point -= 2560;
            next = next * 1103515245u + 12345u; v = (next / 65536) % 32768;
            c->key_table[data_point] = (unsigned char)v;
            if (data_point + 1 == 2559) c->key_table[0] = (unsigned char)(v >> 8);
            else if (data_point + 1 < 2560) c->key_table[data_point + 1] = (unsigned char)(v >> 8); /* upstream writes one byte past the table here */
        }
    }
    for (pi = 0; pi < 2560; ++pi) c->mask_table[pi % 16] ^= c->key_table[pi];
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    int pi, pii, kv; memmove(out, in, 8);
    for (pi = 0; pi < 16; ++pi) { kv = (out[pi % 8] ^ c->mask_table[pi]) * 8; for (pii = 0; pii < 8; ++pii) if (pi % 8 != pii) out[pii] ^= c->key_table[kv + pii]; }
}
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    int pi, pii, kv; memmove(out, in, 8);
    for (pi = 15; pi >= 0; --pi) { kv = (out[pi % 8] ^ c->mask_table[pi]) * 8; for (pii = 0; pii < 8; ++pii) if (pi % 8 != pii) out[pii] ^= c->key_table[kv + pii]; }
}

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
