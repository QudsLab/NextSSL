/* Shim (not crypto): one hierocrypt-l1 block via upstream setup(key) / crypt(in) / decrypt(in) (in place, global key schedule). */
#undef long
#undef __stdcall
#undef __export
#include <string.h>
typedef unsigned char u8;
void setup(u8 *key);
void crypt(u8 *in);
void decrypt(u8 *in);
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    u8 k[16];
    if (keylen != 16) return -1;
    memcpy(k, key, 16);
    setup(k);
    memcpy(out, in, 8);
    if (enc) crypt(out); else decrypt(out);
    memset(k, 0, sizeof k);
    return 0;
}
