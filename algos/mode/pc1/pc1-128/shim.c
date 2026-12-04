/* Shim (not crypto): PC1-128 (pc1cod128.c / pc1dec128.c) as a whole-buffer encrypt/decrypt.
 * The upstream cipher functions assemble() and code() are used as they are (state in globals, so glue.rs holds a mutex).
 * The per-byte feedback of the author's main() is written out here, exactly as in pc1cod128.c and pc1dec128.c:
 *   encrypt: assemble(); r = hi(inter) ^ lo(inter); every key byte ^= plaintext byte; out = in ^ r;
 *   decrypt: assemble(); r = hi(inter) ^ lo(inter); out = in ^ r; every key byte ^= out (the recovered plaintext byte).
 * main() initialises si = x1a2 = i = 0 before the first byte; the key is exactly 16 bytes (cle[]).
 * Identifiers of the upstream globals (i, c, in, out, ...) are renamed by the build; this file uses none of them as a local. */
#include <stddef.h>
#include <string.h>

extern unsigned short si, x1a2, i, inter, cfc, cfd, x1a0[8];
extern unsigned char cle[17];
int assemble(void);
int fin(void);

/* decrypt: 0 = encrypt, otherwise decrypt. Returns 0, or -1 on a wrong key length. */
int shim_crypt(int decrypt, const unsigned char *key, size_t keylen, const unsigned char *src, unsigned char *dst, size_t len) {
    size_t pos, k;
    unsigned int val, rnd;
    if (keylen != 16) return -1;
    memset(cle, 0, sizeof cle);
    memcpy(cle, key, 16);
    memset(x1a0, 0, sizeof x1a0);
    si = 0;
    x1a2 = 0;
    i = 0;
    for (pos = 0; pos < len; pos++) {
        val = src[pos];
        (void)assemble();
        cfc = (unsigned short)(inter >> 8);
        cfd = (unsigned short)(inter & 255);
        rnd = (unsigned int)(cfc ^ cfd);
        if (!decrypt) {
            for (k = 0; k < 16; k++) cle[k] = (unsigned char)(cle[k] ^ val);
            val = val ^ rnd;
        } else {
            val = val ^ rnd;
            for (k = 0; k < 16; k++) cle[k] = (unsigned char)(cle[k] ^ val);
        }
        dst[pos] = (unsigned char)val;
    }
    (void)fin();
    memset(cle, 0, sizeof cle);
    memset(x1a0, 0, sizeof x1a0);
    return 0;
}
