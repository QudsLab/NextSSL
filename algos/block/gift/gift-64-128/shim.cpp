/* Shim (not crypto): one-shot wrapper over the verbatim designers' reference enc64/dec64 (28 rounds; key and block are arrays of nibbles, nibble 0 = least significant).
 * The bytes handed in are the designers' printed order (most significant byte first): byte j holds nibbles [15-2j] (high) and [14-2j] (low).
 * The upstream prints a banner to std::cout on every call (and uses cout formatting state): cout's buffer is detached for the call, then restored.
 * That swap is not thread-safe, so the Rust side holds a process-wide lock around every call. The key length is checked in Rust and here. */
#include <stddef.h>
#include <iostream>

void enc64(unsigned char *, unsigned char *, int, bool);
void dec64(unsigned char *, unsigned char *, int, bool);

static void wipe(unsigned char *p, size_t n) {
    volatile unsigned char *v = p;
    while (n--) *v++ = 0;
}

extern "C" int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    unsigned char P[16], K[32];
    int i;
    if (keylen != 16) return -1;
    for (i = 0; i < 16; i++) P[i] = (i % 2 == 0) ? (in[7 - i / 2] & 0xf) : (in[7 - i / 2] >> 4);
    for (i = 0; i < 32; i++) K[i] = (i % 2 == 0) ? (key[15 - i / 2] & 0xf) : (key[15 - i / 2] >> 4);
    std::streambuf *old = std::cout.rdbuf(nullptr);
    if (enc) enc64(P, K, 28, false); else dec64(P, K, 28, false);
    std::cout.rdbuf(old);
    for (i = 0; i < 8; i++) out[7 - i] = (unsigned char)((P[2 * i] & 0xf) | ((P[2 * i + 1] & 0xf) << 4));
    wipe(P, sizeof(P));
    wipe(K, sizeof(K));
    return 0;
}
