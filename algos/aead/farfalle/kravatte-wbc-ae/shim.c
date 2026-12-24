/* NextSSL shim (not crypto, not upstream): one-shot calls of XKCP Kravatte-WBC-AE; byte lengths in, bit lengths to XKCP.
 * Instances are wiped before return. */
#include <stddef.h>
#include <string.h>
#include "config.h"
#include "KravatteModes.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *w = (volatile unsigned char *)p;
    while (n--) *w++ = 0;
}

/* seal: buf holds len + 16 bytes, pt in its first len bytes (the upstream zeroes the 16 trailing bytes); out len + 16 */
int shim_seal(const unsigned char *key, size_t keylen, const unsigned char *ad, size_t adlen, unsigned char *buf,
              size_t len, unsigned char *out) {
    Kravatte_Instance kv;
    int rc = -1;
    if (Kravatte_MaskDerivation(&kv, key, (BitLength)keylen * 8) == 0 && Kravatte_WBCAE_Encipher(&kv, buf, out, (BitLength)len * 8, ad, (BitLength)adlen * 8) == 0)
        rc = 0;
    wipe(&kv, sizeof kv);
    return rc;
}

/* open: ct is len + 16 bytes; out holds len + 16 bytes (the decipherment incl. the zero check value). 1 = forgery */
int shim_open(const unsigned char *key, size_t keylen, const unsigned char *ad, size_t adlen, const unsigned char *ct,
              size_t len, unsigned char *out) {
    Kravatte_Instance kv;
    int rc;
    if (Kravatte_MaskDerivation(&kv, key, (BitLength)keylen * 8) != 0) {
        wipe(&kv, sizeof kv);
        return -1;
    }
    rc = Kravatte_WBCAE_Decipher(&kv, ct, out, (BitLength)len * 8, ad, (BitLength)adlen * 8);
    wipe(&kv, sizeof kv);
    return rc == 0 ? 0 : 1;
}
