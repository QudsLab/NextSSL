/* NextSSL adapter for cipherunicorn-a-128 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void unicorn_a_crypt(const unsigned char *eKey, unsigned char *src);
void unicorn_a_decrypt(const unsigned char *eKey, unsigned char *src);
void unicorn_a_setup(unsigned char *eKey, const unsigned char *secret);
typedef struct { union { uint32_t align[72]; unsigned char b[288]; } k; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *key) { unicorn_a_setup(c->k.b, key); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { memmove(out, in, 16); unicorn_a_crypt(c->k.b, out); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { memmove(out, in, 16); unicorn_a_decrypt(c->k.b, out); }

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
