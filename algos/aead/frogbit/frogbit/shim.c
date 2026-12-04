/* NextSSL shim (not crypto): one-shot calls of the upstream authenticated eSTREAM functions. */
#include <stddef.h>
#include <string.h>
#include <limits.h>
#include "ecrypt-sync-ae.h"

static int ns_run(const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, size_t aadlen,
                  const unsigned char *in, unsigned char *out, size_t len, unsigned char *mac, int decrypt) {
    ECRYPT_AE_ctx ctx;
    volatile unsigned char *w = (volatile unsigned char *)&ctx;
    size_t i;
    if (aadlen > 0x7fffffffu || len > 0x7fffffffu) return -1;
    memset(&ctx, 0, sizeof ctx);
    ECRYPT_init(); /* masks the generator tables (idempotent); the adapter serialises the calls */
    ECRYPT_AE_keysetup(&ctx, (const u8 *)key, 128, 128, 128);
    ECRYPT_AE_ivsetup(&ctx, (const u8 *)nonce);
    if (aadlen) ECRYPT_AE_authenticate_bytes(&ctx, (const u8 *)aad, (u32)aadlen);
    if (len) {
        if (decrypt) ECRYPT_AE_decrypt_bytes(&ctx, (const u8 *)in, (u8 *)out, (u32)len);
        else ECRYPT_AE_encrypt_bytes(&ctx, (const u8 *)in, (u8 *)out, (u32)len);
    }
    ECRYPT_AE_finalize(&ctx, (u8 *)mac);
    for (i = 0; i < sizeof ctx; i++) w[i] = 0;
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
