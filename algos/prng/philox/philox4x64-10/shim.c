/* NextSSL adapter (not upstream code): one block of Random123 philox4x64-10.
   seed = 4 counter words then 2 key words, out = 4 words; every word little-endian. */
#include <stdint.h>
#include <string.h>
#include "Random123/philox.h"

static uint64_t ld(const unsigned char *p) {
    uint64_t v = 0;
    int i;
    for (i = 8 - 1; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void st(unsigned char *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) {
        p[i] = (unsigned char)(v & 0xff);
        v >>= 8;
    }
}

int ns_block(const unsigned char *seed, unsigned char *out) {
    philox4x64_ctr_t c, r;
    philox4x64_key_t k;
    int i;
    for (i = 0; i < 4; i++) c.v[i] = ld(seed + 8 * i);
    for (i = 0; i < 2; i++) k.v[i] = ld(seed + 8 * (4 + i));
    r = philox4x64_R(10, c, k);
    for (i = 0; i < 4; i++) st(out + 8 * i, r.v[i]);
    memset(&c, 0, sizeof c);
    memset(&k, 0, sizeof k);
    memset(&r, 0, sizeof r);
    return 0;
}
