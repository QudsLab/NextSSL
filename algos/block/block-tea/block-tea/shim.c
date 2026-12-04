/* NextSSL shim (not crypto): little-endian load/store around the printed routine. The paper assumes a 32-bit long, so
 * long is defined to int while the routine is compiled. */
#include <stdlib.h>
#include <string.h>
#define long int
#include "TEAB.h"
#undef long

#define NS_MAX_WORDS 256
typedef struct {
    unsigned int k[4];
    int n;
} ns_key;

void *shim_new(const unsigned char *key, int keylen, int words) {
    ns_key *s;
    int i;
    if (keylen != 16 || words < 2 || words > NS_MAX_WORDS) return NULL;
    s = (ns_key *)malloc(sizeof *s);
    if (s == NULL) return NULL;
    for (i = 0; i < 4; i++)
        s->k[i] = (unsigned int)key[4 * i] | (unsigned int)key[4 * i + 1] << 8 | (unsigned int)key[4 * i + 2] << 16 | (unsigned int)key[4 * i + 3] << 24;
    s->n = words;
    return s;
}

static int ns_apply(const ns_key *s, const unsigned char *in, unsigned char *out, int dir) {
    unsigned int v[NS_MAX_WORDS], k[4];
    int i, r;
    for (i = 0; i < s->n; i++)
        v[i] = (unsigned int)in[4 * i] | (unsigned int)in[4 * i + 1] << 8 | (unsigned int)in[4 * i + 2] << 16 | (unsigned int)in[4 * i + 3] << 24;
    memcpy(k, s->k, sizeof k);
    r = (int)teab((int *)v, dir * s->n, (int *)k);
    for (i = 0; i < s->n; i++) {
        out[4 * i] = (unsigned char)v[i];
        out[4 * i + 1] = (unsigned char)(v[i] >> 8);
        out[4 * i + 2] = (unsigned char)(v[i] >> 16);
        out[4 * i + 3] = (unsigned char)(v[i] >> 24);
    }
    memset(v, 0, sizeof v);
    memset(k, 0, sizeof k);
    return r == 0 ? 0 : -1;
}

int shim_enc(const void *c, const unsigned char *in, unsigned char *out) { return ns_apply((const ns_key *)c, in, out, 1); }

int shim_dec(const void *c, const unsigned char *in, unsigned char *out) { return ns_apply((const ns_key *)c, in, out, -1); }

void shim_free(void *c) {
    if (c != NULL) {
        volatile unsigned char *p = (volatile unsigned char *)c;
        size_t i;
        for (i = 0; i < sizeof(ns_key); i++) p[i] = 0;
        free(c);
    }
}
