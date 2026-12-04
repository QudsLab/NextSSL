/* Shim (not crypto): one-shot wrapper over the upstream NIST-API routines (cipherInit/makeKey/blockEncrypt/blockDecrypt, ECB, one block).
 * The upstream builds its S-box and permutation tables lazily on first use (unlocked statics), so the Rust side holds a process-wide lock
 * around every call. The key is handed over as upper-case hex text, which is what the upstream makeKey takes. pre.h (ours) makes `long` 32 bit. */
#include <stdint.h>
#include <string.h>
#include "loki97.h"
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    static const char hexd[] = "0123456789ABCDEF";
    char hex[MAX_KEY_SIZE + 1];
    keyInstance ki;
    cipherInstance ci;
    BYTE blk[BLOCK_SIZE], res[BLOCK_SIZE];
    size_t i;
    int rc;
    if (keylen != 16 && keylen != 24 && keylen != 32) return -1;
    memset(hex, '0', MAX_KEY_SIZE);
    hex[MAX_KEY_SIZE] = 0;
    for (i = 0; i < keylen; i++) {
        hex[2 * i] = hexd[key[i] >> 4];
        hex[2 * i + 1] = hexd[key[i] & 15];
    }
    memcpy(blk, in, BLOCK_SIZE);
    rc = cipherInit(&ci, MODE_ECB, NULL);
    if (rc == TRUE) rc = makeKey(&ki, enc ? DIR_ENCRYPT : DIR_DECRYPT, (int)(keylen * 8), hex);
    if (rc == TRUE) rc = enc ? blockEncrypt(&ci, &ki, blk, BLOCK_SIZE * 8, res) : blockDecrypt(&ci, &ki, blk, BLOCK_SIZE * 8, res);
    if (rc == TRUE) memcpy(out, res, BLOCK_SIZE);
    memset(hex, 0, sizeof(hex));
    memset(&ki, 0, sizeof(ki));
    memset(blk, 0, sizeof(blk));
    memset(res, 0, sizeof(res));
    return rc == TRUE ? 0 : -1;
}
