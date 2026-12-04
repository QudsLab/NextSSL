/* Shim (not crypto): one-shot wrapper over the verbatim dstu8845 API (Strumok, key 512 bit, IV 256 bit).
 * Key = 64 bytes, nonce (IV) = 32 bytes; both are loaded as little-endian 64 bit words key[0..7], iv[0..3] (our choice: the
 * upstream takes uint64_t arrays and defines no byte order; NOT checked against a published vector).
 * The upstream casts its in/out pointers to uint64_t* for full 128 byte blocks, so data goes through an aligned 4096 byte
 * work buffer; every chunk but the last is a multiple of 128 bytes, which keeps the keystream continuous. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "strumok.h"

#define CHUNK 4096

static void wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

int shim_apply(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen,
               unsigned char *data, unsigned long len) {
    uint64_t k[8], iv[4];
    uint64_t work[CHUNK / 8];
    Dstu8845Ctx *ctx;
    unsigned long off = 0, n;
    int i, j, rc = -1;
    if (keylen != 64 || noncelen != 32) return -1;
    for (i = 0; i < 8; i++) {
        k[i] = 0;
        for (j = 7; j >= 0; j--) k[i] = (k[i] << 8) | key[8 * i + j];
    }
    for (i = 0; i < 4; i++) {
        iv[i] = 0;
        for (j = 7; j >= 0; j--) iv[i] = (iv[i] << 8) | nonce[8 * i + j];
    }
    ctx = dstu8845_alloc();
    if (ctx == NULL) goto done;
    if (dstu8845_init(ctx, k, 64, iv) != 1) goto done;
    while (off < len) {
        n = len - off;
        if (n > CHUNK) n = CHUNK;
        memcpy(work, data + off, n);
        if (dstu8845_crypt(ctx, (const uint8_t *)work, n, (uint8_t *)work) != 1) goto done;
        memcpy(data + off, work, n);
        off += n;
    }
    rc = 0;
done:
    if (ctx != NULL) {
        /* Dstu8845Ctx is opaque here: S[16], r[2], key[8], iv[4] (uint64_t) and key_size = 248 bytes with padding. */
        wipe(ctx, 248);
        dstu8845_free(ctx);
    }
    wipe(k, sizeof(k));
    wipe(iv, sizeof(iv));
    wipe(work, sizeof(work));
    return rc;
}
