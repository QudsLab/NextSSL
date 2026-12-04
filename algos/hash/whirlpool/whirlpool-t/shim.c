/* NextSSL shim (not crypto, not upstream): one-shot digest through the sphlib whirlpool1 entry points; the context is wiped before return. */
#include <stddef.h>
#include "sph_whirlpool.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

int ns_hash(const unsigned char *data, size_t len, unsigned char *out) {
    sph_whirlpool1_context c;
    sph_whirlpool1_init(&c);
    sph_whirlpool1(&c, data, len);
    sph_whirlpool1_close(&c, out);
    wipe(&c, sizeof c);
    return 0;
}
