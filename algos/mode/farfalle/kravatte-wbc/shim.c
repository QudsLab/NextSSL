/* NextSSL shim (not crypto, not upstream): one-shot calls of XKCP Kravatte-WBC; byte lengths in, bit lengths to XKCP.
 * Instances are wiped before return. */
#include <stddef.h>
#include <string.h>
#include "config.h"
#include "KravatteModes.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *w = (volatile unsigned char *)p;
    while (n--) *w++ = 0;
}

int shim_wbc(int enc, const unsigned char *key, size_t keylen, const unsigned char *w, size_t wlen,
             const unsigned char *in, unsigned char *out, size_t len) {
    Kravatte_Instance kv;
    int rc;
    if (Kravatte_MaskDerivation(&kv, key, (BitLength)keylen * 8) != 0) {
        wipe(&kv, sizeof kv);
        return -1;
    }
    rc = enc ? Kravatte_WBC_Encipher(&kv, in, out, (BitLength)len * 8, w, (BitLength)wlen * 8)
             : Kravatte_WBC_Decipher(&kv, in, out, (BitLength)len * 8, w, (BitLength)wlen * 8);
    wipe(&kv, sizeof kv);
    return rc == 0 ? 0 : -1;
}
