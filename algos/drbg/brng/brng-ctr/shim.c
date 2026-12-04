/* Shim (not crypto): calls of bee2 brngCTRStart / brngCTRStepR. */
#include "bee2/crypto/brng.h"

int shim_start(void *state, size_t cap, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen) {
    if (brngCTR_keep() > cap || keylen != 32 || ivlen != 32) return -1;
    brngCTRStart(state, key, iv);
    return 0;
}

void shim_generate(void *state, unsigned char *buf, size_t len) {
    brngCTRStepR(buf, len, state);
}
