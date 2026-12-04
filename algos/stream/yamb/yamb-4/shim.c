/* Generated shim (not crypto): one-shot wrapper over the eSTREAM ECRYPT API; it only calls the upstream functions. */
#include <stdlib.h>
#include <string.h>
#include "ecrypt-sync.h"

int shim_apply(const unsigned char *key, int keylen, const unsigned char *iv, int ivlen, unsigned char *data, unsigned int len) {
    unsigned char *raw, *p;
    ECRYPT_ctx *ctx;
    volatile unsigned char *w;
    size_t n = sizeof(ECRYPT_ctx) + 64, i;
    raw = (unsigned char *)calloc(1, n);
    if (raw == NULL) return -1;
    p = raw + ((64 - ((size_t)raw & 63)) & 63);
    ctx = (ECRYPT_ctx *)p;
    ECRYPT_init();
    ECRYPT_keysetup(ctx, key, (u32)keylen * 8, (u32)ivlen * 8);
    ECRYPT_ivsetup(ctx, iv);
    /* Separate output buffer: some upstreams write the keystream to output before reading input
       (dragon, WG, YAMB: the keystream goes to output before input is read), so in-place calls are not supported. */
    if (len > 0) {
        unsigned char *out = (unsigned char *)malloc(len);
        volatile unsigned char *wo;
        unsigned int j;
        if (out == NULL) {
            w = raw;
            for (i = 0; i < n; i++) w[i] = 0;
            free(raw);
            return -1;
        }
        ECRYPT_encrypt_bytes(ctx, data, out, len);
        memcpy(data, out, len);
        wo = out;
        for (j = 0; j < len; j++) wo[j] = 0;
        free(out);
    }
    w = raw;
    for (i = 0; i < n; i++) w[i] = 0;
    free(raw);
    return 0;
}
