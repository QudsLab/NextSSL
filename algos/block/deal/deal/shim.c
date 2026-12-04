/* Shim (not crypto): runs one upstream set_key + encrypt/decrypt on a 16 byte block. The upstream keeps its schedule in statics,
 * so the Rust side holds a process-wide lock around every call. Block bytes are loaded/stored as little-endian 32 bit words
 * (Gladman's byte-string convention); the key is zero padded to 8 words and set_key gets its length in bits. */
#include <stdint.h>
#include <string.h>
#include "std_defs.h"
extern u4byte l_key[256];

static u4byte ld(const unsigned char *p) { return (u4byte)p[0] | ((u4byte)p[1] << 8) | ((u4byte)p[2] << 16) | ((u4byte)p[3] << 24); }
static void st(unsigned char *p, u4byte v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

int shim_crypt(int enc, const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned char *out) {
    u4byte kw[8], ib[4], ob[4];
    unsigned long i;
    if (keylen != 16 && keylen != 24 && keylen != 32) return -1;
    memset(kw, 0, sizeof(kw));
    for (i = 0; i < keylen / 4; i++) kw[i] = ld(key + 4 * i);
    for (i = 0; i < 4; i++) ib[i] = ld(in + 4 * i);
    set_key(kw, (u4byte)(keylen * 8));
    if (enc) encrypt(ib, ob); else decrypt(ib, ob);
    for (i = 0; i < 4; i++) st(out + 4 * i, ob[i]);
    memset(kw, 0, sizeof(kw));
    memset(ib, 0, sizeof(ib));
    memset(ob, 0, sizeof(ob));
    memset(l_key, 0, sizeof(u4byte) * 256);
    return 0;
}
