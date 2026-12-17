/* NextSSL adapter (not upstream code): owns the FELICS round keys of one key and only calls FELICS functions.
   FELICS runs RunEncryptionKeySchedule, Encrypt, then RunDecryptionKeySchedule and Decrypt on the SAME round-key
   buffer (common/main.c); most decryption schedules are empty, so the decryption keys start as a copy of the
   encryption keys. Encrypt/Decrypt take a non-const pointer, so each call works on a local copy. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "cipher.h"
#include "constants.h"

typedef struct {
    uint8_t ek[ROUND_KEYS_SIZE];
    uint8_t dk[ROUND_KEYS_SIZE];
} shim_ctx;

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    uint8_t k[KEY_SIZE];
    if (keylen != KEY_SIZE) return NULL;
    c = (shim_ctx *)calloc(1, sizeof(shim_ctx));
    if (c == NULL) return NULL;
    memcpy(k, key, KEY_SIZE);
    RunEncryptionKeySchedule(k, c->ek);
    memcpy(c->dk, c->ek, ROUND_KEYS_SIZE);
    memcpy(k, key, KEY_SIZE);
    RunDecryptionKeySchedule(k, c->dk);
    wipe(k, sizeof k);
    return c;
}

static int run(const uint8_t *rk_in, int enc, const unsigned char *in, unsigned char *out) {
    uint8_t rk[ROUND_KEYS_SIZE];
    uint8_t b[BLOCK_SIZE];
    memcpy(rk, rk_in, ROUND_KEYS_SIZE);
    memcpy(b, in, BLOCK_SIZE);
    if (enc) Encrypt(b, rk); else Decrypt(b, rk);
    memcpy(out, b, BLOCK_SIZE);
    wipe(rk, sizeof rk);
    wipe(b, sizeof b);
    return 0;
}

int shim_enc(const void *c, const unsigned char *in, unsigned char *out) {
    return run(((const shim_ctx *)c)->ek, 1, in, out);
}

int shim_dec(const void *c, const unsigned char *in, unsigned char *out) {
    return run(((const shim_ctx *)c)->dk, 0, in, out);
}

void shim_free(void *c) {
    if (c != NULL) {
        wipe(c, sizeof(shim_ctx));
        free(c);
    }
}
