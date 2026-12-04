/* NextSSL shim (not crypto): one-shot authenticated encryption with the upstream file (it keeps its state in globals).
 * The scheme has no associated data; the tag is the 20 bytes the upstream writes to MAC. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "vmpcmac.h"

static int ns_start(const unsigned char *key, size_t keylen, const unsigned char *nonce) {
    unsigned char k[64], v[16];
    if (keylen < 16 || keylen > 64) return -1;
    memcpy(k, key, keylen);
    memcpy(v, nonce, 16);
    VMPCInitKey(k, v, (unsigned char)keylen, 16);
    VMPCInitMAC();
    memset(k, 0, sizeof k);
    return 0;
}

static void ns_end(void) {
    memset(P, 0, sizeof P);
    memset(MAC, 0, sizeof MAC);
    s = n = m1 = m2 = m3 = m4 = mn = 0;
}

int shim_seal(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *pt, size_t ptlen, unsigned char *out) {
    (void)aad;
    if (aadlen != 0 || ptlen > 0x7fffffffu || ns_start(key, keylen, nonce)) return -1;
    if (ptlen) {
        memcpy(out, pt, ptlen);
        VMPCEncryptMAC(out, (unsigned int)ptlen);
    }
    VMPCOutputMAC();
    memcpy(out + ptlen, MAC, 20);
    ns_end();
    return 0;
}

int shim_open(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *ct, size_t ctlen, unsigned char *pt) {
    size_t len = ctlen - 20, i;
    unsigned char diff = 0;
    (void)aad;
    if (aadlen != 0 || len > 0x7fffffffu || ns_start(key, keylen, nonce)) return -1;
    if (len) {
        memcpy(pt, ct, len);
        VMPCDecryptMAC(pt, (unsigned int)len);
    }
    VMPCOutputMAC();
    for (i = 0; i < 20; i++) diff |= (unsigned char)(MAC[i] ^ ct[len + i]);
    ns_end();
    if (diff) {
        if (len) memset(pt, 0, len);
        return -1;
    }
    return 0;
}
