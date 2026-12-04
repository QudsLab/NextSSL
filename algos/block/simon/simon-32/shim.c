/* Shim (not crypto): one Simon32/64 block through the verbatim upstream Simon_Init / Simon_Encrypt / Simon_Decrypt (cfg_64_32).
 * Block and key bytes are passed as the library defines them (little-endian 16 bit words), same as its tests.c.
 * Buffers are 4 byte aligned locals: the upstream casts them to uint16_t*. The key schedule lives in the local
 * cipher object and is wiped before return. */
#include <stdint.h>
#include <string.h>
#include "simon.h"

int shim_crypt(int enc, const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned char *out) {
    SimSpk_Cipher cipher;
    uint32_t kb[2], ib, ob;
    volatile unsigned char *w;
    unsigned long i;
    int rc = 0;
    if (keylen != 8) return -1;
    memcpy(kb, key, 8);
    memcpy(&ib, in, 4);
    memset(&cipher, 0, sizeof(cipher));
    if (Simon_Init(&cipher, cfg_64_32, ECB, kb, NULL, NULL) != 0) {
        rc = -2;
    } else if (enc) {
        if (Simon_Encrypt(cipher, &ib, &ob) != 0) rc = -3;
    } else {
        if (Simon_Decrypt(cipher, &ib, &ob) != 0) rc = -3;
    }
    if (rc == 0) memcpy(out, &ob, 4);
    w = (volatile unsigned char *)&cipher;
    for (i = 0; i < sizeof(cipher); i++) w[i] = 0;
    w = (volatile unsigned char *)kb;
    for (i = 0; i < sizeof(kb); i++) w[i] = 0;
    return rc;
}
