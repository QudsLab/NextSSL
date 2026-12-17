/* NextSSL adapter (not upstream code): one block of Random123 philox2x32-10.
   seed = 2 counter words then 1 key words, out = 2 words; every word little-endian. */
#include <stdint.h>
#include <string.h>
#include "Random123/philox.h"

static uint32_t ld(const unsigned char *p) {
    uint32_t v = 0;
    int i;
    for (i = 4 - 1; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void st(unsigned char *p, uint32_t v) {
    int i;
    for (i = 0; i < 4; i++) {
        p[i] = (unsigned char)(v & 0xff);
        v >>= 8;
    }
}

int ns_block(const unsigned char *seed, unsigned char *out) {
    philox2x32_ctr_t c, r;
    philox2x32_key_t k;
    int i;
    for (i = 0; i < 2; i++) c.v[i] = ld(seed + 4 * i);
    for (i = 0; i < 1; i++) k.v[i] = ld(seed + 4 * (2 + i));
    r = philox2x32_R(10, c, k);
    for (i = 0; i < 2; i++) st(out + 4 * i, r.v[i]);
    memset(&c, 0, sizeof c);
    memset(&k, 0, sizeof k);
    memset(&r, 0, sizeof r);
    return 0;
}
