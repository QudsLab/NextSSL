/* NextSSL adapter (not upstream code): Random123 threefry4x32-20 in counter mode.
   seed = 4 counter words then 4 key words; each output block = 4 words; every word little-endian. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "Random123/threefry.h"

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

/* Counter mode: block j = threefry4x32_R(20, ctr + j, key), ctr + j adds j to the multi-word counter (word 0 lowest).
   out_len bytes (any length; the last block is cut). The glue bounds out_len so the counter cannot wrap. */
int ns_gen(const unsigned char *seed, unsigned char *out, size_t out_len) {
    threefry4x32_ctr_t c, r;
    threefry4x32_key_t k;
    unsigned char blk[16];
    size_t done = 0, take;
    int i;
    for (i = 0; i < 4; i++) c.v[i] = ld(seed + 4 * i);
    for (i = 0; i < 4; i++) k.v[i] = ld(seed + 4 * (4 + i));
    while (done < out_len) {
        r = threefry4x32_R(20, c, k);
        for (i = 0; i < 4; i++) st(blk + 4 * i, r.v[i]);
        take = out_len - done < 16 ? out_len - done : 16;
        memcpy(out + done, blk, take);
        done += take;
        for (i = 0; i < 4; i++) {
            if (++c.v[i] != 0) break;
        }
    }
    memset(&c, 0, sizeof c);
    memset(&k, 0, sizeof k);
    memset(&r, 0, sizeof r);
    memset(blk, 0, sizeof blk);
    return 0;
}
