/* NextSSL shim (not crypto, not upstream): one SNOW 3G f8 call of the ETSI/SAGE reference code. The reference f8
 * writes whole 32-bit words past the requested length, so it runs on a zero-padded copy (whole 8-byte blocks plus one
 * spare block); the key schedule / cipher state (file-scope globals; the Rust glue holds a mutex) is reset afterwards. */
#include <stdlib.h>
#include <string.h>
#include "SNOW_3G.h"

int shim_f8(const unsigned char *key, unsigned count, unsigned bearer, unsigned dir, unsigned char *data, size_t len) {
    u8 k[16];
    unsigned char *buf;
    size_t padded = (len + 15) & ~(size_t)7;
    volatile unsigned char *w;
    size_t i;
    if (len == 0) return 0;
    if (len > ((size_t)1 << 24)) return -1;
    buf = (unsigned char *)calloc(padded, 1);
    if (buf == NULL) return -1;
    memcpy(buf, data, len);
    memcpy(k, key, 16);
    f8(k, (u32)count, (u32)bearer, (u32)dir, buf, (u32)(len * 8));
    memcpy(data, buf, len);
    { u32 zk[4] = {0, 0, 0, 0}, zv[4] = {0, 0, 0, 0}; Initialize(zk, zv); }
    w = (volatile unsigned char *)buf;
    for (i = 0; i < padded; i++) w[i] = 0;
    w = (volatile unsigned char *)k;
    for (i = 0; i < sizeof k; i++) w[i] = 0;
    free(buf);
    return 0;
}
