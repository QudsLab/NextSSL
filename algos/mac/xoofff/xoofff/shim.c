/* NextSSL shim (not crypto): mask derivation and the one-shot Xoofff call of XKCP. */
#include <stddef.h>
#include <string.h>
#include "Xoofff.h"

int shim_tag(const unsigned char *key, size_t keylen, const unsigned char *data, size_t len, unsigned char *out, size_t outlen) {
    Xoofff_Instance x;
    volatile unsigned char *w = (volatile unsigned char *)&x;
    size_t i;
    int rc = -1;
    if (len > (1u << 28) || outlen > (1u << 20)) return -1;
    if (Xoofff_MaskDerivation(&x, key, (BitLength)keylen * 8) == 0 &&
        Xoofff(&x, data, (BitLength)len * 8, out, (BitLength)outlen * 8, Xoofff_FlagNone) == 0)
        rc = 0;
    for (i = 0; i < sizeof x; i++) w[i] = 0;
    return rc;
}
