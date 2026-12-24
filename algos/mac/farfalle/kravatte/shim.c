/* NextSSL shim (not crypto, not upstream): one-shot calls of XKCP Kravatte; byte lengths in, bit lengths to XKCP.
 * Instances are wiped before return. */
#include <stddef.h>
#include <string.h>
#include "config.h"
#include "Kravatte.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *w = (volatile unsigned char *)p;
    while (n--) *w++ = 0;
}

int shim_tag(const unsigned char *key, size_t keylen, const unsigned char *data, size_t len, unsigned char *out,
             size_t outlen) {
    Kravatte_Instance kv;
    int rc = -1;
    if (Kravatte_MaskDerivation(&kv, key, (BitLength)keylen * 8) == 0 &&
        Kravatte(&kv, data, (BitLength)len * 8, out, (BitLength)outlen * 8, KRAVATTE_FLAG_NONE) == 0)
        rc = 0;
    wipe(&kv, sizeof kv);
    return rc;
}
