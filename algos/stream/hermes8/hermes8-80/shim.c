/* Generated shim (not crypto): one-shot wrapper over the eSTREAM ECRYPT API; it only calls the upstream functions. */
#include <stdlib.h>
#include <string.h>
/* ECRYPT_ctx is sized by these constants, which upstream hermes.c defines (same values) before it includes ecrypt-sync.h;
   the shim has to see the identical struct layout. */
#define K_LENGTH 32
#define S_LENGTH 37
#define P_LENGTH 8
#include "ecrypt-sync.h"

/* hermes.c keeps the state/output sizes in globals that only its test main() fills, through SetLength(algo)
   (1 = Hermes8-80, 2 = Hermes8-128); unset they are -1 (zero output, endless state indexing). */
void SetLength(int algo);

int shim_apply(const unsigned char *key, int keylen, const unsigned char *iv, int ivlen, unsigned char *data, unsigned int len) {
    unsigned char *raw, *p;
    ECRYPT_ctx *ctx;
    volatile unsigned char *w;
    size_t n = sizeof(ECRYPT_ctx) + 64, i;
    raw = (unsigned char *)calloc(1, n);
    if (raw == NULL) return -1;
    p = raw + ((64 - ((size_t)raw & 63)) & 63);
    ctx = (ECRYPT_ctx *)p;
    /* ECRYPT_init() is declared by the package header but defined nowhere in it. */
    unsigned char *buf;
    SetLength(1);
    /* ECRYPT_encrypt_bytes always writes whole output blocks (len / OUTPUTBYTES + 1 of them, up to 16 bytes each), so
       it works on a copy with room for one more block. */
    buf = (unsigned char *)calloc(1, (size_t)len + 32);
    if (buf == NULL) { free(raw); return -1; }
    memcpy(buf, data, len);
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
    if (len > 0) ECRYPT_encrypt_bytes(ctx, buf, buf, len);
    memcpy(data, buf, len);
    w = buf;
    for (i = 0; i < (size_t)len + 32; i++) w[i] = 0;
    free(buf);
    w = raw;
    for (i = 0; i < n; i++) w[i] = 0;
    free(raw);
    return 0;
}
