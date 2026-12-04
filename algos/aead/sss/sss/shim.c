/* NextSSL shim (not crypto): one-shot calls of the upstream functions. Lengths are bytes, as in the package's tests. */
#include <stddef.h>
#include <string.h>
#include "sss.h"

static int ns_run(const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
                  const unsigned char *in, unsigned char *out, size_t len, unsigned char *mac, int decrypt) {
    sss_ctx c;
    unsigned char k[16], n[16];
    volatile unsigned char *w = (volatile unsigned char *)&c;
    size_t i;
    if (aadlen > 0x7fffffffu || len > 0x7fffffffu) return -1;
    memcpy(k, key, 16);
    memcpy(n, nonce, 16);
    memset(&c, 0, sizeof c);
    sss_key(&c, k, 16);
    sss_nonce(&c, n, 16);
    if (aadlen) sss_maconly(&c, (unsigned char *)aad, (int)aadlen);
    if (len) {
        memmove(out, in, len);
        if (decrypt) sss_decrypt(&c, out, (int)len);
        else sss_encrypt(&c, out, (int)len);
    }
    sss_finish(&c, mac, 16);
    for (i = 0; i < sizeof c; i++) w[i] = 0;
    memset(k, 0, sizeof k);
    return 0;
}

int shim_seal(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *pt, size_t ptlen, unsigned char *out) {
    if (keylen != 16) return -1;
    return ns_run(key, nonce, aad, aadlen, pt, out, ptlen, out + ptlen, 0);
}

int shim_open(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *ct, size_t ctlen, unsigned char *pt) {
    unsigned char mac[16], diff = 0;
    size_t n = ctlen - 16, i;
    if (keylen != 16 || ns_run(key, nonce, aad, aadlen, ct, pt, n, mac, 1)) return -1;
    for (i = 0; i < 16; i++) diff |= (unsigned char)(mac[i] ^ ct[n + i]);
    if (diff) {
        if (n) memset(pt, 0, n);
        return -1;
    }
    return 0;
}
