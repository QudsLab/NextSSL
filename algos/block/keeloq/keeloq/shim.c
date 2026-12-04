/* Shim (not crypto): 528 rounds (the cipher's full round count), block and key read big-endian. */
#include <stdint.h>
#include "keeloq.h"
int shim_crypt(int enc, const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned char *out) {
    uint64_t k = 0;
    uint32_t a = 0, b = 0;
    int i;
    if (keylen != 8) return -1;
    for (i = 0; i < 8; i++) k = (k << 8) | key[i];
    for (i = 0; i < 4; i++) a = (a << 8) | in[i];
    if (enc) keeloq_encrypt(&k, &a, &b, 528); else keeloq_decrypt(&k, &b, &a, 528);
    for (i = 0; i < 4; i++) out[i] = (unsigned char)(b >> (24 - 8 * i));
    { volatile uint64_t *v = &k; *v = 0; }
    return 0;
}
