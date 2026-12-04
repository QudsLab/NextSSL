/* NextSSL shim (not crypto, not upstream): one-shot wrapper over the upstream's encrypt()/decrypt(), which work on the
 * file-level globals B0..B7 (block) and Key[15]. The Rust side holds a process-wide lock around every call; every global
 * is wiped before return. The upstream is built with `char` unsigned (build.rs), the shim sees the same type. */
#include <string.h>

extern char B0, B1, B2, B3, B4, B5, B6, B7;
extern char Key[15];
int encrypt();
int decrypt();

int shim_crypt(int enc, const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned char *out) {
    unsigned char kb[15];
    unsigned i;
    if (keylen != 15) return -1;
    for (i = 0; i < 15; i++) Key[i] = (char)key[i];
    B0 = (char)in[0]; B1 = (char)in[1]; B2 = (char)in[2]; B3 = (char)in[3];
    B4 = (char)in[4]; B5 = (char)in[5]; B6 = (char)in[6]; B7 = (char)in[7];
    if (enc) encrypt(); else decrypt();
    out[0] = (unsigned char)B0; out[1] = (unsigned char)B1; out[2] = (unsigned char)B2; out[3] = (unsigned char)B3;
    out[4] = (unsigned char)B4; out[5] = (unsigned char)B5; out[6] = (unsigned char)B6; out[7] = (unsigned char)B7;
    B0 = B1 = B2 = B3 = B4 = B5 = B6 = B7 = 0;
    {
        volatile char *k = Key;
        for (i = 0; i < 15; i++) k[i] = 0;
    }
    memset(kb, 0, sizeof(kb));
    return 0;
}
