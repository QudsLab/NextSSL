/* NextSSL shim (not crypto): key and result words are little-endian byte strings. */
#include <stddef.h>
#include <stdint.h>
#include "c/highwayhash.h"

int nextssl__highwayhash_64__tag(const void *key, const void *input, size_t len, void *out, size_t outlen) {
    const unsigned char *kb = key;
    const uint8_t *data = input;
    unsigned char *o = out;
    uint64_t k[4], r[4];
    size_t i;
    if (outlen != 8) return -1;
    for (i = 0; i < 4; i++) {
        size_t j;
        k[i] = 0;
        for (j = 0; j < 8; j++) k[i] |= (uint64_t)kb[8 * i + j] << (8 * j);
    }
    r[0] = HighwayHash64(data, len, k);
    for (i = 0; i < outlen; i++) o[i] = (unsigned char)(r[i / 8] >> (8 * (i % 8)));
    { volatile uint64_t *v = k; for (i = 0; i < 4; i++) v[i] = 0; }
    return 0;
}
