/* Shim (not crypto): TETRA TEA3 keystream (upstream tea3()) XORed into the buffer. nonce = 32-bit frame-number IV, big endian. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "tea3.h"

int shim_apply(const unsigned char *key, int keylen, const unsigned char *iv, int ivlen, unsigned char *data, unsigned int len) {
    uint8_t k[10];
    uint8_t *ks;
    uint32_t frame;
    unsigned int i;
    if (keylen != 10 || ivlen != 4) return -1;
    if (len == 0) return 0;
    ks = (uint8_t *)malloc(len);
    if (ks == NULL) return -1;
    memcpy(k, key, 10);
    frame = ((uint32_t)iv[0] << 24) | ((uint32_t)iv[1] << 16) | ((uint32_t)iv[2] << 8) | (uint32_t)iv[3];
    tea3(frame, k, (uint32_t)len, ks);
    for (i = 0; i < len; i++) data[i] ^= ks[i];
    memset(ks, 0, len);
    free(ks);
    memset(k, 0, sizeof k);
    return 0;
}
