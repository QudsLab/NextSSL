/* NextSSL compat header (not upstream code): the CTR call of OpenSSL over the AES of PQClean (compat/aes.c, verbatim). The upstream only encrypts zero bytes, 8 at a time. */
#ifndef NS_OPENSSL_AES_H
#define NS_OPENSSL_AES_H
#include <string.h>
#include "../aes.h"
#define AES_BLOCK_SIZE 16
typedef struct { unsigned char key[16]; } AES_KEY;
static inline int AES_set_encrypt_key(const unsigned char *key, int bits, AES_KEY *k) { if (bits != 128) return -2; memcpy(k->key, key, 16); return 0; }
static inline void AES_ctr128_encrypt(const unsigned char *in, unsigned char *out, size_t len, const AES_KEY *key, unsigned char ivec[16], unsigned char ecount[16], unsigned int *num) {
    size_t i;
    for (i = 0; i < len; i++) {
        if (*num == 0) {
            aes128ctx c;
            int j;
            aes128_ecb_keyexp(&c, key->key);
            aes128_ecb(ecount, ivec, 1, &c);
            aes128_ctx_release(&c);
            for (j = 15; j >= 0 && ++ivec[j] == 0; j--) {}
        }
        out[i] = in[i] ^ ecount[*num];
        *num = (*num + 1) % 16;
    }
}
#endif
