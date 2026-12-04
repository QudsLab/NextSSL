/* Shim (not crypto): calls of bee2 brngHMACStart / brngHMACStepR. */
#include "bee2/crypto/brng.h"

int shim_start(void *state, size_t cap, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen) {
    /* iv longer than 64 bytes would be kept by reference */
    if (brngHMAC_keep() > cap || ivlen > 64) return -1;
    brngHMACStart(state, key, keylen, iv, ivlen);
    return 0;
}

void shim_generate(void *state, unsigned char *buf, size_t len) {
    brngHMACStepR(buf, len, state);
}
