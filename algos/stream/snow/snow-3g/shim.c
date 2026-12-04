/* Shim (not crypto): one-shot wrapper over Initialize() + GenerateKeystream() of the ETSI SNOW 3G reference code.
 * Key and IV are 16 bytes; word i is the big-endian load of bytes 4i..4i+3 and the keystream words are serialised big endian
 * (the byte convention of CryptoMobile's pysnow.c and of the 3GPP UEA2/UIA2 test sets). The upstream keeps its state in globals
 * (the Rust glue holds a mutex around every call); after use the state is overwritten by initialising with an all-zero key and IV. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "SNOW_3G.h"

static u32 be32(const unsigned char *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

int shim_apply(const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, unsigned char *data, size_t len) {
    u32 k[4], v[4], zk[4] = {0, 0, 0, 0}, zv[4] = {0, 0, 0, 0};
    u32 *z;
    size_t n, i;
    volatile unsigned char *w;
    if (keylen != 16 || ivlen != 16 || len > ((size_t)1 << 28)) return -1;
    if (len == 0) return 0;
    n = (len + 3) / 4;
    z = (u32 *)calloc(n, sizeof(u32));
    if (z == NULL) return -1;
    for (i = 0; i < 4; i++) {
        k[i] = be32(key + 4 * i);
        v[i] = be32(iv + 4 * i);
    }
    Initialize(k, v);
    GenerateKeystream((u32)n, z);
    for (i = 0; i < len; i++) data[i] ^= (unsigned char)(z[i / 4] >> (24 - 8 * (i % 4)));
    Initialize(zk, zv);
    w = (volatile unsigned char *)z;
    for (i = 0; i < n * sizeof(u32); i++) w[i] = 0;
    w = (volatile unsigned char *)k;
    for (i = 0; i < sizeof k; i++) w[i] = 0;
    free(z);
    return 0;
}
