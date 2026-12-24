/* NextSSL adapter for zipcrypto (not upstream code): argument passing and wiping only; the algorithm is upstream code. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

typedef uint32_t z_crc_t;
typedef unsigned char Byte;
#include "crypt.h"

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    unsigned long keys[3]; z_crc_t tab[256]; size_t i; int j, c, t;
    (void)n; (void)nl; (void)a; (void)al; (void)ol;
    for (i = 0; i < 256; i++) { z_crc_t v = (z_crc_t)i; for (j = 0; j < 8; j++) v = v & 1 ? v >> 1 ^ 0xEDB88320u : v >> 1; tab[i] = v; }
    init_keys("", keys, tab);
    for (i = 0; i < kl; i++) update_keys(keys, tab, k[i]);
    for (i = 0; i < il; i++) { c = in[i]; if (op == 0) out[i] = zencode(keys, tab, c, t); else { zdecode(keys, tab, c); out[i] = (uint8_t)c; } }
    wipe(keys, sizeof keys);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
