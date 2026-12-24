/* css-cipher: line-by-line C port of the C source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "csstables.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    unsigned int i_t1, i_t2, i_t3, i_t4, i_t5, i_t6; uint8_t inv[256]; size_t q;
    (void)a; (void)al; (void)kl; (void)nl; (void)ol; (void)p_css_tab4;
    for (q = 0; q < 256; q++) inv[p_css_tab1[q]] = (uint8_t)q;
    /* loop of dvdcss_unscramble(); n = bytes 0x54 to 0x58 of the sector */
    i_t1 = (k[0] ^ n[0]) | 0x100;
    i_t2 = k[1] ^ n[1];
    i_t3 = ((unsigned)k[2] | ((unsigned)k[3] << 8) | ((unsigned)k[4] << 16)) ^ ((unsigned)n[2] | ((unsigned)n[3] << 8) | ((unsigned)n[4] << 16));
    i_t4 = i_t3 & 7;
    i_t3 = i_t3 * 2 + 8 - i_t4;
    i_t5 = 0;
    for (q = 0; q < il; q++) {
        i_t4 = p_css_tab2[i_t2] ^ p_css_tab3[i_t1];
        i_t2 = i_t1 >> 1;
        i_t1 = ((i_t1 & 1) << 8) ^ i_t4;
        i_t4 = p_css_tab5[i_t4];
        i_t6 = (((((((i_t3 >> 3) ^ i_t3) >> 1) ^ i_t3) >> 8) ^ i_t3) >> 5) & 0xff;
        i_t3 = (i_t3 << 8) | i_t6;
        i_t6 = p_css_tab4[i_t6];
        i_t5 += i_t6 + i_t4;
        out[q] = op ? (uint8_t)(p_css_tab1[in[q]] ^ (i_t5 & 0xff)) : inv[(in[q] ^ i_t5) & 0xff];
        i_t5 >>= 8;
    }
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
