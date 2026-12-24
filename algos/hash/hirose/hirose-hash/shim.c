/* hirose-hash: line-by-line C port of the Python source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* PRESENT-80; the 80-bit key is hi (64 bits) || lo (16 bits), as `key >> 16` and `key & 0xFFFF` in present.py */
static const uint8_t S_box[16] = {0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2};
static uint64_t present_encrypt(uint64_t hi, uint16_t lo, uint64_t state) {
    int i, j;
    for (i = 1; i < 32; i++) {
        uint64_t t = 0, u = 0, nh;
        uint16_t nl;
        state ^= hi;
        for (j = 0; j < 16; j++) t |= (uint64_t)S_box[state >> 4 * j & 15] << 4 * j;
        for (j = 0; j < 63; j++) u |= (t >> j & 1) << (j * 16 % 63);
        state = u | (t >> 63 & 1) << 63;
        /* update_key: rotate left by 61, S-box on the top nibble, round counter at bit 15 */
        nh = hi << 61 | (uint64_t)lo << 45 | hi >> 19;
        nl = (uint16_t)(hi >> 3);
        nh = (nh & 0x0FFFFFFFFFFFFFFFull) | (uint64_t)S_box[nh >> 60] << 60;
        nh ^= (uint64_t)(i >> 1);
        nl ^= (uint16_t)((i & 1) << 15);
        hi = nh;
        lo = nl;
    }
    return state ^ hi;
}
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    const uint64_t c = 0x1234567812345678ull;
    uint64_t hr = 0, hl = 0;
    size_t i;
    (void)op; (void)k; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    if (il % 2) return 2;
    for (i = 0; i < il; i += 2) {
        uint16_t m = (uint16_t)(in[i] | in[i + 1] << 8);
        uint64_t r = c ^ hl, nr = present_encrypt(hr, m, r) ^ r, nl2 = present_encrypt(hr, m, hl) ^ hl;
        hr = nr;
        hl = nl2;
    }
    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t)(hl >> (56 - 8 * i));
        out[8 + i] = (uint8_t)(hr >> (56 - 8 * i));
    }
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
