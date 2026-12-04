/* Shim (not crypto): little-endian 32-bit words in and out of the upstream's block function. */
#include <stddef.h>
#include <stdint.h>
typedef uint32_t word32;
void mmbEncrypt(word32 k[4], word32 x[4]);
void mmbDecrypt(word32 k[4], word32 x[4]);
static word32 ld(const unsigned char *p) { return (word32)p[0] | ((word32)p[1] << 8) | ((word32)p[2] << 16) | ((word32)p[3] << 24); }
static void st(unsigned char *p, word32 v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }
int shim_crypt(int enc, const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned char *out) {
    word32 k[4], x[4];
    int i;
    if (keylen != 16) return -1;
    for (i = 0; i < 4; i++) { k[i] = ld(key + 4 * i); x[i] = ld(in + 4 * i); }
    if (enc) mmbEncrypt(k, x); else mmbDecrypt(k, x);
    for (i = 0; i < 4; i++) st(out + 4 * i, x[i]);
    { volatile word32 *v = k; for (i = 0; i < 4; i++) v[i] = 0; }
    return 0;
}
