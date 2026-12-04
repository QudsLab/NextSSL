/* NextSSL shim (not crypto): key setup and keystream of the upstream file (it keeps its state in globals). */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "vmpcr.h"

int shim_apply(const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, unsigned char *data, size_t len) {
    unsigned char k[256], v[256];
    if (keylen < 1 || keylen > 256 || ivlen < 1 || ivlen > 256 || len > 0x7fffffffu) return -1;
    memcpy(k, key, keylen);
    memcpy(v, iv, ivlen);
    VMPCRInitKey(k, v, (int)keylen, (int)ivlen);
    /* The upstream ships VMPCREncrypt in its pseudo-random generation mode (Data[x] = keystream byte; the
     * `Data[x] ^= ...` encryption line is the commented alternative, both marked by the author). The keystream
     * goes to a separate buffer and is XORed into data here, which is exactly that encryption line. */
    if (len > 0) {
        unsigned char *ks = (unsigned char *)malloc(len);
        volatile unsigned char *w;
        size_t i;
        if (ks == NULL) {
            memset(P, 0, sizeof P);
            memset(S, 0, sizeof S);
            a = b = c = d = e = f = n = 0;
            memset(k, 0, sizeof k);
            memset(v, 0, sizeof v);
            return -1;
        }
        VMPCREncrypt(ks, (unsigned int)len);
        for (i = 0; i < len; i++) data[i] ^= ks[i];
        w = ks;
        for (i = 0; i < len; i++) w[i] = 0;
        free(ks);
    }
    memset(P, 0, sizeof P);
    memset(S, 0, sizeof S);
    a = b = c = d = e = f = n = 0;
    memset(k, 0, sizeof k);
    memset(v, 0, sizeof v);
    return 0;
}
