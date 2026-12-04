/* NextSSL shim (not crypto): owns one upstream cipher object and calls the upstream functions. */
#include <stdlib.h>
#include <string.h>
#include "speck.h"

void *shim_new(const unsigned char *key, int keylen) {
    SimSpk_Cipher *c;
    unsigned char k[32] = {0};
    enum cipher_config_t cfg;
    if (keylen == 12) cfg = cfg_96_96;
    else if (keylen == 18) cfg = cfg_144_96;
    else return NULL;
    c = (SimSpk_Cipher *)calloc(1, sizeof(SimSpk_Cipher));
    if (c == NULL) return NULL;
    memcpy(k, key, (size_t)keylen);
    if (Speck_Init(c, cfg, ECB, k, NULL, NULL) != 0) {
        free(c);
        c = NULL;
    }
    memset(k, 0, sizeof k);
    return c;
}

int shim_enc(const void *c, const unsigned char *in, unsigned char *out) {
    return Speck_Encrypt(*(const SimSpk_Cipher *)c, in, out) == 0 ? 0 : -1;
}

int shim_dec(const void *c, const unsigned char *in, unsigned char *out) {
    return Speck_Decrypt(*(const SimSpk_Cipher *)c, in, out) == 0 ? 0 : -1;
}

void shim_free(void *c) {
    if (c != NULL) {
        volatile unsigned char *p = (volatile unsigned char *)c;
        size_t i;
        for (i = 0; i < sizeof(SimSpk_Cipher); i++) p[i] = 0;
        free(c);
    }
}
