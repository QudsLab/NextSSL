#include <stddef.h>
#include "sph_echo.h"
/* NextSSL adapter (not upstream code): one-shot 384-bit ECHO digest; the context is wiped before return. */
int ns_digest(const void *data, size_t len, void *out) {
    sph_echo384_context c;
    volatile unsigned char *q = (volatile unsigned char *)&c;
    size_t i;
    sph_echo384_init(&c);
    sph_echo384(&c, data, len);
    sph_echo384_close(&c, out);
    for (i = 0; i < sizeof c; i++) q[i] = 0;
    return 0;
}
