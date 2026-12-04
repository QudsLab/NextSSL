/* Shim (not crypto): copies the block (the upstream encrypts it in place). */
#include <stdint.h>
#include <string.h>
void zorroCompleteEnc(uint8_t *state, uint8_t *key);
void zorroCompleteDec(uint8_t *state, uint8_t *key);
int shim_crypt(int enc, const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned char *out) {
    uint8_t k[16], s[16];
    int i;
    if (keylen != 16) return -1;
    memcpy(k, key, 16);
    memcpy(s, in, 16);
    if (enc) zorroCompleteEnc(s, k); else zorroCompleteDec(s, k);
    memcpy(out, s, 16);
    { volatile uint8_t *v = k; for (i = 0; i < 16; i++) v[i] = 0; }
    return 0;
}
