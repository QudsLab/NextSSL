/* NextSSL adapter for mantis-5 (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* C11 Annex K memset_s is missing in most C libraries; the upstream uses it only to wipe memory. */
static void nsl_wipe_s(void *p, size_t n) { volatile unsigned char *b = (volatile unsigned char *)p; while (n--) *b++ = 0; }
#define memset_s(p, c, n) nsl_wipe_s((p), (n))
#include "mantis-cipher.c"

typedef struct { MantisKey_t e, d; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) {
    mantis_set_key(&c->e, k, MANTIS_KEY_SIZE, 5, MANTIS_ENCRYPT); mantis_set_tweak(&c->e, k + 16, MANTIS_TWEAK_SIZE);
    mantis_set_key(&c->d, k, MANTIS_KEY_SIZE, 5, MANTIS_DECRYPT); mantis_set_tweak(&c->d, k + 16, MANTIS_TWEAK_SIZE);
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { mantis_ecb_crypt(out, in, &c->e); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { mantis_ecb_crypt(out, in, &c->d); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 24) return NULL;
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
