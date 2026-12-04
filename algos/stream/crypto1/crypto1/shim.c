/* NextSSL shim (not crypto): one-shot keystream XOR over the upstream functions. key = 6 bytes (48-bit key, big-endian),
 * nonce = 4 bytes fed to the cipher as the first input word (in MIFARE: UID xor tag nonce). */
#include <stddef.h>
#include "crapto1.h"

int shim_apply(const unsigned char *key, int keylen, const unsigned char *iv, int ivlen, unsigned char *data, unsigned int len) {
    unsigned long long k = 0;
    struct Crypto1State *s;
    volatile unsigned char *w;
    size_t n;
    unsigned int i;
    if (keylen != 6 || ivlen != 4) return -1;
    for (i = 0; i < 6; i++) k = k << 8 | key[i];
    s = crypto1_create(k);
    if (s == NULL) return -1;
    (void)crypto1_word(s, (unsigned int)iv[0] << 24 | (unsigned int)iv[1] << 16 | (unsigned int)iv[2] << 8 | iv[3], 0);
    for (i = 0; i < len; i++) data[i] ^= crypto1_byte(s, 0, 0);
    w = (volatile unsigned char *)s;
    for (n = 0; n < sizeof(*s); n++) w[n] = 0;
    crypto1_destroy(s);
    return 0;
}
