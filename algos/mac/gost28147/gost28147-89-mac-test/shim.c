/* Shim (not crypto): GOST 28147-89 MAC (imitovstavka) through gost-engine gost_mac, 32-bit MAC, zero IV, the
 * substitution block fixed at build time through NS_SBOX. gost_key_nomask: no randomness needed. Only calls upstream functions. */
#include <string.h>
#include "gost89.h"

int shim_mac(const unsigned char *key, const unsigned char *data, unsigned int len, unsigned char *out) {
    gost_ctx c;
    memset(&c, 0, sizeof(c));
    gost_init(&c, &NS_SBOX);
    gost_key_nomask(&c, key);
    gost_mac(&c, 32, data, len, out);
    gost_destroy(&c);
    return 0;
}
