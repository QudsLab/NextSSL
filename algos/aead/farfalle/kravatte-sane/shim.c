/* NextSSL shim (not crypto, not upstream): one-shot calls of XKCP Kravatte-SANE; byte lengths in, bit lengths to XKCP.
 * Instances are wiped before return. */
#include <stddef.h>
#include <string.h>
#include "config.h"
#include "KravatteModes.h"

static void wipe(void *p, size_t n) {
    volatile unsigned char *w = (volatile unsigned char *)p;
    while (n--) *w++ = 0;
}

/* one-message session: out = T0 (session tag from Initialize) || C || T. tl = tag length (16). */
int shim_seal(const unsigned char *key, size_t keylen, const unsigned char *nonce, size_t noncelen,
              const unsigned char *ad, size_t adlen, const unsigned char *pt, size_t len, unsigned char *out) {
    Kravatte_SANE_Instance kv;
    int rc = -1;
    if (Kravatte_SANE_Initialize(&kv, key, (BitLength)keylen * 8, nonce, (BitLength)noncelen * 8, out) == 0 &&
        Kravatte_SANE_Wrap(&kv, pt, out + 16, (BitLength)len * 8, ad, (BitLength)adlen * 8, out + 16 + len) == 0)
        rc = 0;
    wipe(&kv, sizeof kv);
    return rc;
}

/* in = T0 || C || T with C of len bytes; 1 = forgery (session tag or message tag wrong, out wiped) */
int shim_open(const unsigned char *key, size_t keylen, const unsigned char *nonce, size_t noncelen,
              const unsigned char *ad, size_t adlen, const unsigned char *in, size_t len, unsigned char *out) {
    Kravatte_SANE_Instance kv;
    unsigned char t0[16];
    int rc = 1;
    size_t i;
    unsigned char diff = 0;
    if (Kravatte_SANE_Initialize(&kv, key, (BitLength)keylen * 8, nonce, (BitLength)noncelen * 8, t0) != 0) {
        wipe(&kv, sizeof kv);
        return -1;
    }
    for (i = 0; i < 16; i++) diff |= (unsigned char)(t0[i] ^ in[i]);
    if (diff == 0 && Kravatte_SANE_Unwrap(&kv, in + 16, out, (BitLength)len * 8, ad, (BitLength)adlen * 8, in + 16 + len) == 0)
        rc = 0;
    if (rc != 0) wipe(out, len);
    wipe(&kv, sizeof kv);
    wipe(t0, sizeof t0);
    return rc;
}
