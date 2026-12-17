/* NextSSL adapter (not upstream code): one-shot AICH over librhash's init/update/final. */
#include <stddef.h>
#include <string.h>
#include "aich.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* 0 on success, 1 when the upstream reported an error (AICH: its chunk table could not be allocated). */
int ns_hash(const unsigned char *data, size_t len, unsigned char *out) {
    aich_ctx c;
    int rc = 0;
    rhash_aich_init(&c);
    rhash_aich_update(&c, data, len);
    rhash_aich_final(&c, out);
    if (c.error) rc = 1;
    rhash_aich_cleanup(&c);
    wipe(&c, sizeof c);
    return rc;
}
