/* NextSSL adapter for dvb-csa (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dvbcsa/dvbcsa.h"
#include "dvbcsa_pv.h"

typedef struct { struct dvbcsa_key_s k; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) { dvbcsa_key_set(k, &c->k); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { memmove(out, in, 184); dvbcsa_encrypt(&c->k, out, 184); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { memmove(out, in, 184); dvbcsa_decrypt(&c->k, out, 184); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 8) return NULL;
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
