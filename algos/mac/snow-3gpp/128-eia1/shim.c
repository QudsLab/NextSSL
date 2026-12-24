/* NextSSL shim (not crypto, not upstream): one SNOW 3G f9 call of the ETSI/SAGE reference code on a zero-padded
 * copy of the message (the reference reads whole 64-bit blocks); f9 returns a static 4-byte buffer, copied out and
 * cleared here (the Rust glue holds a mutex: the reference also keeps its key schedule / state in globals). */
#include <stdlib.h>
#include <string.h>
#include "SNOW_3G.h"

int shim_f9(const unsigned char *key, unsigned count, unsigned fresh, unsigned dir, const unsigned char *msg, size_t len,
            unsigned char *out4) {
    u8 k[16];
    u8 *buf, *mac;
    size_t padded = (len + 15) & ~(size_t)7;
    volatile unsigned char *w;
    size_t i;
    if (len > ((size_t)1 << 24)) return -1;
    buf = (u8 *)calloc(padded, 1);
    if (buf == NULL) return -1;
    if (len) memcpy(buf, msg, len);
    memcpy(k, key, 16);
    mac = f9(k, (u32)count, (u32)fresh, (u32)dir, buf, (u64)(len * 8));
    memcpy(out4, mac, 4);
    memset(mac, 0, 4);
    { u32 zk[4] = {0, 0, 0, 0}, zv[4] = {0, 0, 0, 0}; Initialize(zk, zv); }
    w = (volatile unsigned char *)buf;
    for (i = 0; i < padded; i++) w[i] = 0;
    w = (volatile unsigned char *)k;
    for (i = 0; i < sizeof k; i++) w[i] = 0;
    free(buf);
    return 0;
}
