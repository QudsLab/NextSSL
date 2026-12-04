/* NextSSL shim (not crypto): key setup and keystream of the upstream file (it keeps its state in globals). */
#include <stddef.h>
#include <string.h>
#include "vmpc.h"

int shim_apply(const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, unsigned char *data, size_t len) {
    unsigned char k[64], v[64];
    if (keylen < 1 || keylen > 64 || ivlen < 1 || ivlen > 64 || len > 0x7fffffffu) return -1;
    memcpy(k, key, keylen);
    memcpy(v, iv, ivlen);
    VMPCInitKeyBASIC(k, v, (unsigned char)keylen, (unsigned char)ivlen);
    VMPCEncrypt(data, (unsigned int)len);
    memset(P, 0, sizeof P);
    s = n = 0;
    memset(k, 0, sizeof k);
    memset(v, 0, sizeof v);
    return 0;
}
