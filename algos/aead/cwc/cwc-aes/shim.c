/* NextSSL shim (not crypto): one-shot calls of the upstream CWC functions. */
#include <string.h>
#include "cwc.h"

static int ns_start(cwc_ctx *c, const unsigned char *key, size_t keylen) {
    if (keylen != 16 && keylen != 24 && keylen != 32) return -1;
    return cwc_init_and_key(key, (unsigned long)keylen, c) == RETURN_GOOD ? 0 : -1;
}

int shim_seal(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *pt, size_t ptlen, unsigned char *out) {
    cwc_ctx c[1];
    int rc;
    if (aadlen > 0x7fffffffu || ptlen > 0x7fffffffu || ns_start(c, key, keylen)) return -1;
    if (ptlen) memcpy(out, pt, ptlen);
    rc = cwc_encrypt_message(nonce, 11, aad, (unsigned long)aadlen, out, (unsigned long)ptlen, out + ptlen, 16, c);
    cwc_end(c);
    return rc == RETURN_GOOD ? 0 : -1;
}

int shim_open(const unsigned char *key, size_t keylen, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
              const unsigned char *ct, size_t ctlen, unsigned char *pt) {
    cwc_ctx c[1];
    size_t n = ctlen - 16;
    int rc;
    if (aadlen > 0x7fffffffu || n > 0x7fffffffu || ns_start(c, key, keylen)) return -1;
    if (n) memcpy(pt, ct, n);
    rc = cwc_decrypt_message(nonce, 11, aad, (unsigned long)aadlen, pt, (unsigned long)n, ct + n, 16, c);
    cwc_end(c);
    if (rc != RETURN_GOOD && n) memset(pt, 0, n);
    return rc == RETURN_GOOD ? 0 : -1;
}
