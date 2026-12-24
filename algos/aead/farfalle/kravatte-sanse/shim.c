/* NextSSL shim (not crypto, not upstream): one-shot calls of XKCP Kravatte-SANSE; byte lengths in, bit lengths to XKCP.
 * Instances are wiped before return. */
#include <stddef.h>
#include <string.h>
#include "config.h"
#include "KravatteModes.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *w = (volatile unsigned char *)p;
    while (n--) *w++ = 0;
}

/* one-message session: out = C || T (T = 32 bytes) */
int shim_seal(const unsigned char *key, size_t keylen, const unsigned char *ad, size_t adlen, const unsigned char *pt,
              size_t len, unsigned char *out) {
    Kravatte_SANSE_Instance kv;
    int rc = -1;
    if (Kravatte_SANSE_Initialize(&kv, key, (BitLength)keylen * 8) == 0 &&
        Kravatte_SANSE_Wrap(&kv, pt, out, (BitLength)len * 8, ad, (BitLength)adlen * 8, out + len) == 0)
        rc = 0;
    wipe(&kv, sizeof kv);
    return rc;
}

/* 1 = forgery (out wiped by the upstream) */
int shim_open(const unsigned char *key, size_t keylen, const unsigned char *ad, size_t adlen, const unsigned char *in,
              size_t len, unsigned char *out) {
    Kravatte_SANSE_Instance kv;
    int rc;
    if (Kravatte_SANSE_Initialize(&kv, key, (BitLength)keylen * 8) != 0) {
        wipe(&kv, sizeof kv);
        return -1;
    }
    rc = Kravatte_SANSE_Unwrap(&kv, in, out, (BitLength)len * 8, ad, (BitLength)adlen * 8, in + len);
    if (rc != 0) wipe(out, len);
    wipe(&kv, sizeof kv);
    return rc == 0 ? 0 : 1;
}
