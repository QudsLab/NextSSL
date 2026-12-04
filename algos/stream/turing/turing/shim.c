/* Shim (not crypto): Qualcomm Turing keystream (TuringKey/TuringIV/TuringGen, 20-byte blocks) XORed into the buffer.
 * The upstream keeps its state in globals (K, R, keylen), so the Rust side serialises calls with a mutex.
 * Upstream calls abort() on bad lengths; every length is checked here first. */
#include <stddef.h>
#include <string.h>
#include "Turing.h"
/* compat/nextssl_pre.h declares the prefixed names; the first (symbol probe) build pass has no prefix header,
   so declare the plain names too (pass 2 renames these to the identical prefixed prototypes). */
void TuringKey(const BYTE key[], const int keylength);
void TuringIV(const BYTE iv[], const int ivlength);
int TuringGen(BYTE *buf);

extern WORD K[MAXKEY / 4];
extern WORD R[LFSRLEN];
extern int keylen;

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

int shim_apply(const unsigned char *key, int klen, const unsigned char *iv, int ivlen, unsigned char *data, unsigned int len) {
    unsigned char block[OUTLEN];
    unsigned int off, n, i;
    if (klen < 4 || klen > MAXKEY || (klen & 3) != 0) return -1;
    if (ivlen < 0 || (ivlen & 3) != 0 || ivlen + klen > MAXKIV) return -1;
    if (len == 0) return 0;
    TuringKey(key, klen);
    TuringIV(iv, ivlen);
    for (off = 0; off < len; off += OUTLEN) {
        TuringGen(block);
        n = len - off < OUTLEN ? len - off : OUTLEN;
        for (i = 0; i < n; i++) data[off + i] ^= block[i];
    }
    wipe(block, sizeof block);
    wipe(K, sizeof K);
    wipe(R, sizeof R);
    keylen = 0;
    return 0;
}
