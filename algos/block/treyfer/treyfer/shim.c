/* treyfer: line-by-line C port of the Lua source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* sbox.lua holds 1..256; the code always reduces mod 256 after adding, so 256 is stored as 0 */
static const unsigned char sbox[256] = {
    203, 241, 36, 137, 227, 82, 150, 91, 120, 140, 130, 95, 155, 78, 252, 183,
    229, 64, 97, 39, 23, 240, 148, 237, 154, 118, 196, 185, 12, 147, 228, 211,
    71, 19, 165, 49, 198, 190, 230, 87, 103, 180, 27, 26, 79, 238, 88, 72,
    94, 133, 15, 30, 245, 191, 101, 239, 110, 0, 125, 74, 224, 153, 233, 136,
    13, 201, 61, 187, 3, 242, 214, 205, 60, 99, 2, 195, 184, 223, 236, 111,
    47, 107, 202, 112, 90, 189, 100, 131, 181, 167, 119, 204, 10, 123, 168, 124,
    174, 135, 164, 54, 122, 106, 117, 6, 37, 151, 134, 251, 193, 59, 144, 109,
    163, 31, 132, 35, 70, 129, 44, 105, 50, 152, 4, 40, 128, 41, 141, 182,
    177, 162, 171, 5, 92, 67, 213, 250, 149, 243, 45, 25, 220, 56, 53, 244,
    17, 178, 86, 29, 146, 104, 225, 169, 253, 210, 218, 246, 126, 248, 89, 142,
    222, 83, 145, 226, 176, 75, 102, 200, 85, 194, 32, 18, 157, 33, 81, 38,
    8, 24, 161, 66, 52, 234, 172, 48, 22, 62, 69, 9, 73, 179, 21, 206,
    254, 28, 55, 207, 231, 96, 116, 173, 68, 156, 14, 16, 115, 217, 209, 76,
    121, 114, 80, 1, 232, 57, 186, 65, 188, 138, 166, 98, 208, 77, 84, 219,
    42, 170, 197, 215, 221, 249, 11, 58, 34, 93, 160, 113, 63, 235, 199, 212,
    192, 20, 51, 139, 143, 247, 175, 43, 255, 158, 46, 216, 159, 108, 127, 7,
};
#define NUMROUNDS 32
typedef struct { unsigned char k[8]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *k) { memcpy(c->k, k, 8); }
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    unsigned char t; int i, j;
    memmove(out, in, 8); t = out[0];
    for (j = 0; j < NUMROUNDS; j++) for (i = 0; i < 8; i++) {
        t = (unsigned char)(t + c->k[i]);
        t = (unsigned char)(sbox[t] + out[(i + 1) % 8]);
        t = (unsigned char)((t << 1) | (t >> 7));
        out[(i + 1) % 8] = t;
    }
}
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) {
    unsigned char top, bottom; int i, j;
    memmove(out, in, 8);
    for (j = 0; j < NUMROUNDS; j++) for (i = 7; i >= 0; i--) {
        top = sbox[(unsigned char)(out[i] + c->k[i])];
        bottom = out[(i + 1) % 8]; bottom = (unsigned char)((bottom >> 1) | (bottom << 7));
        out[(i + 1) % 8] = (unsigned char)(bottom - top);
    }
}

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
