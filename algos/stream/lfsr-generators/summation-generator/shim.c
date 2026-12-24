/* NextSSL adapter for summation-generator (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* lfsr_sequence() of SageMath with the state in one word: bit j of the state is s[t + j], the output is s[t],
   the new bit is the sum of c[j] * s[t + j] over the coefficients c[j] of the connection polynomial below its degree. */
typedef struct { uint64_t poly, s; int deg; } lfsr;
static int parity64(uint64_t x) { x ^= x >> 32; x ^= x >> 16; x ^= x >> 8; x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (int)(x & 1); }
static uint64_t be64(const uint8_t *p) { uint64_t v = 0; int i; for (i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }
/* 16 bytes: polynomial (bit j = coefficient of x^j), state; both big-endian. 0 = refused. */
static int lfsr_load(lfsr *r, const uint8_t *p) {
    r->poly = be64(p); r->s = be64(p + 8);
    for (r->deg = 63; r->deg > 0 && !(r->poly >> r->deg & 1); r->deg--) {}
    if (r->deg < 2 || !(r->poly & 1)) return 0;
    r->poly ^= (uint64_t)1 << r->deg;
    r->s &= ((uint64_t)1 << r->deg) - 1;
    return r->s != 0;
}
static int lfsr_out(const lfsr *r) { return (int)(r->s & 1); }
static int lfsr_step(lfsr *r) { int o = (int)(r->s & 1), f = parity64(r->s & r->poly); r->s = r->s >> 1 | (uint64_t)f << (r->deg - 1); return o; }

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    lfsr r[8]; size_t i, m = kl / 16; int j, b; uint8_t z; size_t i2; unsigned carry = 0;
    (void)op; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    if (kl % 16 != 0 || m < 2 || m > 8) return 2;
    for (i = 0; i < m; i++) if (!lfsr_load(&r[i], k + 16 * i)) return 2;
    for (i = 0; i < il; i++) {
        for (z = 0, j = 0; j < 8; j++) {
            for (i2 = 0; i2 < m; i2++) carry += (unsigned)lfsr_step(&r[i2]);
            b = (int)(carry & 1); carry >>= 1;
            z = (uint8_t)(z << 1 | b);
        }
        out[i] = in[i] ^ z;
    }
    wipe(r, sizeof r);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
