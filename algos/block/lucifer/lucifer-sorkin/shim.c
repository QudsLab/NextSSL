/* NextSSL shim (not crypto): the upstream keeps one key schedule in globals, so it is loaded for every block. */
#include <stdlib.h>
#include <string.h>
#include "lucifer.h"

typedef struct {
    unsigned char key[16];
} ns_key;

void *shim_new(const unsigned char *key, int keylen) {
    ns_key *s;
    if (keylen != 16) return NULL;
    s = (ns_key *)malloc(sizeof *s);
    if (s != NULL) memcpy(s->key, key, 16);
    return s;
}

static int ns_apply(const void *c, const unsigned char *in, unsigned char *out, int direction) {
    unsigned char k[16], b[16], zero[16] = {0};
    memcpy(k, ((const ns_key *)c)->key, 16);
    memcpy(b, in, 16);
    loadkey(k, direction);
    lucifer(b);
    memcpy(out, b, 16);
    loadkey(zero, 0); /* overwrites the schedule */
    memset(k, 0, sizeof k);
    memset(b, 0, sizeof b);
    return 0;
}

int shim_enc(const void *c, const unsigned char *in, unsigned char *out) { return ns_apply(c, in, out, 0); }

int shim_dec(const void *c, const unsigned char *in, unsigned char *out) { return ns_apply(c, in, out, 1); }

void shim_free(void *c) {
    if (c != NULL) {
        volatile unsigned char *p = (volatile unsigned char *)c;
        size_t i;
        for (i = 0; i < sizeof(ns_key); i++) p[i] = 0;
        free(c);
    }
}
