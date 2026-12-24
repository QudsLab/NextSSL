/* NextSSL adapter for tkip (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

#include "../upstream/tkip.c"
static int differs(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t d = 0; while (n--) d |= *a++ ^ *b++; return d != 0; }
/* key = temporal key (16) || Michael key of this direction (8); nonce = PN (6, big-endian: PN5 .. PN0) || DA (6) || SA (6) || priority (1) || TA (6) */
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    union { u16 w[8]; u8 b[16]; } tk; u8 hdr[16], mic[12], *p; u16 ttak[5]; u8 rc4key[16]; size_t len = op ? il - 12 : il; int r = 0;
    (void)kl; (void)nl; (void)a; (void)al; (void)ol;
    memcpy(tk.b, k, 16); memcpy(hdr, n + 6, 12); hdr[12] = n[18] & 15; hdr[13] = hdr[14] = hdr[15] = 0;
    tkip_mixing_phase1(ttak, tk.b, n + 19, (u32)n[0] << 24 | (u32)n[1] << 16 | (u32)n[2] << 8 | n[3]);
    tkip_mixing_phase2(rc4key, tk.b, ttak, (u16)(n[4] << 8 | n[5]));
    p = malloc(len + 12);
    if (p == NULL) return -1;
    memcpy(p, in, il);
    if (op == 0) {
        michael_mic(k + 16, hdr, p, len, p + len);
        WPA_PUT_LE32(p + len + 8, ieee80211_crc32(p, len + 8));
        wep_crypt(rc4key, p, len + 12);
        memcpy(out, p, len + 12);
    } else {
        wep_crypt(rc4key, p, il);
        michael_mic(k + 16, hdr, p, len, mic);
        WPA_PUT_LE32(mic + 8, ieee80211_crc32(p, len + 8));
        if (differs(mic, p + len, 12)) r = 1; else memcpy(out, p, len);
    }
    wipe(p, len + 12); wipe(&tk, sizeof tk); wipe(rc4key, 16); wipe(ttak, sizeof ttak);
    free(p);
    return r;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
