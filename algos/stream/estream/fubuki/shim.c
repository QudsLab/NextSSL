/* Generated shim (not crypto): one-shot wrapper over the eSTREAM ECRYPT API; it only calls the upstream functions.
   CryptMT-Fubuki is not a keystream XOR: ECRYPT_encrypt_bytes and ECRYPT_decrypt_bytes are different functions
   (hmnencode / hmndecode) over whole 16-byte blocks (4 * Tuple), so the shim takes a direction. The upstream keeps
   its key tables in globals (multi_table, add_table, the Mersenne Twister state); the Rust glue serialises calls. */
#include <stdlib.h>
#include <string.h>
#include "ecrypt-sync.h"

int shim_crypt(const unsigned char *key, int keylen, const unsigned char *iv, int ivlen, const unsigned char *in,
               unsigned char *out, unsigned int len, int decrypt) {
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
    {
        /* Some ivsetup functions read ECRYPT_MAXIVSIZE bits whatever the IV size (ASan: dicing read 32 bytes of a
         * 16-byte IV); the eSTREAM test harness passes a zero-filled buffer of that size, and so does this. */
        unsigned char ivbuf[ECRYPT_MAXIVSIZE / 8 + 64];
        memset(ivbuf, 0, sizeof ivbuf);
        if (ivlen < 0 || (size_t)ivlen > sizeof ivbuf) { free(raw); return -1; }
        if (ivlen > 0) memcpy(ivbuf, iv, (size_t)ivlen);
        ECRYPT_ivsetup(ctx, ivbuf);
        for (i = 0; i < sizeof ivbuf; i++) ((volatile unsigned char *)ivbuf)[i] = 0;
    }
    if (len > 0) {
        if (decrypt) {
            ECRYPT_decrypt_bytes(ctx, in, out, len);
        } else {
            ECRYPT_encrypt_bytes(ctx, in, out, len);
        }
    }
    w = raw;
    for (i = 0; i < n; i++) w[i] = 0;
    free(raw);
    return 0;
}
