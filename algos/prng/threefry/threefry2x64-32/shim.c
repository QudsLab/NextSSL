/* NextSSL adapter (not upstream code): Random123 threefry2x64-32 in counter mode.
   seed = 2 counter words then 2 key words; each output block = 2 words; every word little-endian. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "Random123/threefry.h"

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

/* Counter mode: block j = threefry2x64_R(32, ctr + j, key), ctr + j adds j to the multi-word counter (word 0 lowest).
   out_len bytes (any length; the last block is cut). The glue bounds out_len so the counter cannot wrap. */
int ns_gen(const unsigned char *seed, unsigned char *out, size_t out_len) {
    threefry2x64_ctr_t c, r;
    threefry2x64_key_t k;
    unsigned char blk[16];
    size_t done = 0, take;
    int i;
    for (i = 0; i < 2; i++) c.v[i] = ld(seed + 8 * i);
    for (i = 0; i < 2; i++) k.v[i] = ld(seed + 8 * (2 + i));
    while (done < out_len) {
        r = threefry2x64_R(32, c, k);
        for (i = 0; i < 2; i++) st(blk + 8 * i, r.v[i]);
        take = out_len - done < 16 ? out_len - done : 16;
        memcpy(out + done, blk, take);
        done += take;
        for (i = 0; i < 2; i++) {
            if (++c.v[i] != 0) break;
        }
    }
    memset(&c, 0, sizeof c);
    memset(&k, 0, sizeof k);
    memset(&r, 0, sizeof r);
    memset(blk, 0, sizeof blk);
    return 0;
}
