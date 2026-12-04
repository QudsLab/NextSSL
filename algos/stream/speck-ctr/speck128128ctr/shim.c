/* NextSSL shim (not crypto). The upstream casts its byte pointers to 32/64-bit word pointers, so data, key and nonce
 * are copied into aligned buffers around the call. Returns 0, or -1 when the buffer cannot be allocated. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int crypto_stream_speck128128ctr_ref_xor(unsigned char *out, const unsigned char *in, unsigned long long inlen,
                               const unsigned char *n, const unsigned char *k);

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

int nextssl__speck128128ctr__xor(unsigned char *data, size_t len, const unsigned char *nonce, size_t nonce_len,
                       const unsigned char *key, size_t key_len) {
    unsigned long long n[2] = {0, 0}, k[4] = {0, 0, 0, 0};
    unsigned long long *buf;
    size_t words;
    int rc;
    if (nonce_len > sizeof n || key_len > sizeof k) return -1;
    if (len == 0) return 0;
    words = len / 8 + 2;
    buf = (unsigned long long *)malloc(words * 8);
    if (buf == NULL) return -1;
    memset(buf, 0, words * 8);
    memcpy(buf, data, len);
    memcpy(n, nonce, nonce_len);
    memcpy(k, key, key_len);
    rc = crypto_stream_speck128128ctr_ref_xor((unsigned char *)buf, (unsigned char *)buf, (unsigned long long)len,
                                    (const unsigned char *)n, (const unsigned char *)k);
    if (rc == 0) memcpy(data, buf, len);
    ns_wipe(buf, words * 8);
    ns_wipe(k, sizeof k);
    free(buf);
    return rc == 0 ? 0 : -1;
}
