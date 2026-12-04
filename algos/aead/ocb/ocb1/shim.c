/* Shim (not crypto): OCB1-AES-128 (ocb.c v0.9, no associated data) with a flat API. The reference code casts its byte
 * buffers to `unsigned *`, so every buffer handed to it is copied into 16-byte aligned memory (malloc / union).
 * Tag verification is done here in constant time: the upstream check is memcmp, so it is not used; the tag is
 * recomputed from the recovered plaintext (OCB encryption of the decrypted data reproduces the sender tag). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ocb.h"

typedef union { uint32_t w[4]; unsigned char b[16]; } blk16;

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* ct_out: len bytes, tag_out: 16 bytes. Returns 0, or -1 on bad arguments / allocation failure. */
int shim_seal(const unsigned char *key, const unsigned char *nonce, const unsigned char *pt, unsigned int len,
              unsigned char *ct_out, unsigned char *tag_out) {
    blk16 k, n, tag;
    unsigned char *in, *out;
    keystruct *ks;
    if (len > 0xFFFFFFF0u) return -1;
    in = (unsigned char *)malloc(len ? len : 1);
    out = (unsigned char *)malloc(len ? len : 1);
    if (in == NULL || out == NULL) { free(in); free(out); return -1; }
    memcpy(k.b, key, 16);
    memcpy(n.b, nonce, 16);
    if (len) memcpy(in, pt, len);
    ks = ocb_aes_init(k.b, 16, NULL);
    if (ks == NULL) { wipe(&k, sizeof k); wipe(in, len); free(in); free(out); return -1; }
    ocb_aes_encrypt(ks, n.b, in, len, out, tag.b);
    if (len) memcpy(ct_out, out, len);
    memcpy(tag_out, tag.b, 16);
    ocb_done(ks);
    wipe(&k, sizeof k);
    wipe(in, len);
    free(in);
    free(out);
    return 0;
}

/* pt_out: len bytes (zeroed on failure). Returns 0 = tag valid, 1 = tag invalid, -1 = bad arguments / allocation failure. */
int shim_open(const unsigned char *key, const unsigned char *nonce, const unsigned char *ct, unsigned int len,
              const unsigned char *tag_in, unsigned char *pt_out) {
    blk16 k, n, tag, tag2;
    unsigned char *in, *out, *again;
    keystruct *ks;
    unsigned int i;
    unsigned char diff = 0;
    if (len > 0xFFFFFFF0u) return -1;
    in = (unsigned char *)malloc(len ? len : 1);
    out = (unsigned char *)malloc(len ? len : 1);
    again = (unsigned char *)malloc(len ? len : 1);
    if (in == NULL || out == NULL || again == NULL) { free(in); free(out); free(again); return -1; }
    memcpy(k.b, key, 16);
    memcpy(n.b, nonce, 16);
    memcpy(tag.b, tag_in, 16);
    if (len) memcpy(in, ct, len);
    ks = ocb_aes_init(k.b, 16, NULL);
    if (ks == NULL) { wipe(&k, sizeof k); free(in); free(out); free(again); return -1; }
    /* the memcmp verdict of upstream is ignored on purpose; the tag is checked below */
    (void)ocb_aes_decrypt(ks, n.b, in, len, out, tag.b);
    ocb_aes_encrypt(ks, n.b, out, len, again, tag2.b);
    for (i = 0; i < 16; i++) diff |= (unsigned char)(tag.b[i] ^ tag2.b[i]);
    if (diff == 0) {
        if (len) memcpy(pt_out, out, len);
    } else if (len) {
        memset(pt_out, 0, len);
    }
    ocb_done(ks);
    wipe(&k, sizeof k);
    wipe(out, len);
    wipe(again, len);
    free(in);
    free(out);
    free(again);
    return diff == 0 ? 0 : 1;
}
