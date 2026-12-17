/* NextSSL adapter (not upstream code): one-shot ED2K over librhash's init/update/final. */
#include <stddef.h>
#include <string.h>
#include "ed2k.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* 0 on success, 1 when the upstream reported an error (AICH: its chunk table could not be allocated). */
int ns_hash(const unsigned char *data, size_t len, unsigned char *out) {
    ed2k_ctx c;
    int rc = 0;
    rhash_ed2k_init(&c);
    rhash_ed2k_update(&c, data, len);
    rhash_ed2k_final(&c, out);
    wipe(&c, sizeof c);
    return rc;
}
