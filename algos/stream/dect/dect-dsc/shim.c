/* NextSSL shim (not crypto): XORs the upstream keystream onto the data. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "dsc.h"

int shim_apply(const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, unsigned char *data, size_t len) {
    unsigned char *ks;
    uint64_t v = 0;
    size_t i;
    if (keylen != 8 || ivlen != 5 || len > (1u << 24)) return -1;
    if (len == 0) return 0;
    ks = (unsigned char *)malloc(len);
    if (ks == NULL) return -1;
    for (i = 0; i < 5; i++) v |= (uint64_t)iv[i] << (8 * i);
    dect_dsc_keystream(v, key, ks, (unsigned int)len);
    for (i = 0; i < len; i++) data[i] ^= ks[i];
    {
        volatile unsigned char *w = ks;
        for (i = 0; i < len; i++) w[i] = 0;
    }
    free(ks);
    return 0;
}
