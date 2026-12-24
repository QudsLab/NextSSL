/* NextSSL adapter for lowmc (not upstream code): byte order, key setup and wiping only; every cipher step is upstream code. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <bitset>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <new>
namespace nextssl_lowmc {
#include "LowMC.cpp"
}
using namespace nextssl_lowmc;

/* The matrices come from one never-reset generator inside the class: only the first object has the right ones. Make it once, copy it per key. */
static const LowMC &proto() { static const LowMC p(0); return p; }
struct shim_ctx { LowMC *c; };
static void setup(shim_ctx *c, const unsigned char *k) { keyblock b = 0; for (int i = 0; i < 80; i++) b[i] = (k[9 - i / 8] >> (i % 8)) & 1; c->c = new LowMC(proto()); c->c->set_key(b); }
static block get(const unsigned char *p) { block b = 0; for (int i = 0; i < 256; i++) b[i] = (p[31 - i / 8] >> (i % 8)) & 1; return b; }
static void put(const block &b, unsigned char *p) { memset(p, 0, 32); for (int i = 0; i < 256; i++) p[31 - i / 8] |= (unsigned char)(b[i] << (i % 8)); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { put(c->c->encrypt(get(in)), out); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { put(c->c->decrypt(get(in)), out); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

extern "C" void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 10) return NULL;
    c = (shim_ctx *)calloc(1, sizeof(shim_ctx));
    if (c == NULL) return NULL;
    setup(c, key);
    return c;
}

extern "C" int shim_enc(const void *c, const unsigned char *in, unsigned char *out) {
    enc((const shim_ctx *)c, in, out);
    return 0;
}

extern "C" int shim_dec(const void *c, const unsigned char *in, unsigned char *out) {
    dec((const shim_ctx *)c, in, out);
    return 0;
}

extern "C" void shim_free(void *c) {
    if (c != NULL) {
        LowMC *l = ((shim_ctx *)c)->c;
        l->set_key(0); /* overwrites the key and, in the same storage, every round key */
        delete l;
        wipe(c, sizeof(shim_ctx));
        free(c);
    }
}
