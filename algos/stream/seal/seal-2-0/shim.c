/* Shim (not crypto): one-shot wrapper over seal_init() + seal(). Nonce = the 32 bit SEAL position index n (4 bytes, big endian).
 * Upstream seal() produces 1024 words (4096 bytes) for one n; the words are serialised little endian and XORed into data.
 * data may be at most 4096 bytes (one n). Key = the 160 bit SEAL key (20 bytes). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef long

/* Mirror of seal_ctx of seal-2.c (the file has no header); `long` was 32 bits there (compat/pre.h), `unsigned int` here. */
typedef struct {
    unsigned int t[520];
    unsigned int s[265];
    unsigned int r[20];
    unsigned int counter;
    unsigned int ks_buf[1024];
    int ks_pos;
} seal_ctx;
int seal_init(seal_ctx *result, unsigned char *key);
int seal(seal_ctx *key, unsigned int in, unsigned int *out);

int shim_apply(const unsigned char *key, unsigned long keylen, const unsigned char *nonce, unsigned long noncelen,
               unsigned char *data, unsigned long len) {
    unsigned char kb[20];
    seal_ctx *ks;
    unsigned int w[1024];
    unsigned long i;
    unsigned int n;
    int rc = -1;
    if (keylen != 20 || noncelen != 4 || len > 4096) return -1;
    ks = (seal_ctx *)calloc(1, sizeof(seal_ctx));
    if (ks == NULL) return -1;
    memcpy(kb, key, 20);
    n = ((unsigned int)nonce[0] << 24) | ((unsigned int)nonce[1] << 16) | ((unsigned int)nonce[2] << 8) | (unsigned int)nonce[3];
    if (seal_init(ks, kb) != 0) goto done;
    if (seal(ks, n, w) != 0) goto done;
    for (i = 0; i < len; i++) data[i] ^= (unsigned char)(w[i / 4] >> (8 * (i % 4)));
    rc = 0;
done:
    memset(ks, 0, sizeof(seal_ctx));
    free(ks);
    memset(kb, 0, sizeof(kb));
    memset(w, 0, sizeof(w));
    return rc;
}
