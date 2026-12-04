/* Shim (not crypto): one Rijndael block of 24 bytes via libmcrypt's rijndael-192 module (set_key/encrypt/decrypt in place). */
#include <string.h>
#include <libdefs.h>
#include "rijndael.h"
int rijndael_192_LTX__mcrypt_set_key(RI *rinst, byte *key, int nk);
void rijndael_192_LTX__mcrypt_encrypt(RI *rinst, byte *buff);
void rijndael_192_LTX__mcrypt_decrypt(RI *rinst, byte *buff);
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    RI ri;
    byte k[32];
    if (keylen != 16 && keylen != 24 && keylen != 32) return -1;
    memcpy(k, key, keylen);
    rijndael_192_LTX__mcrypt_set_key(&ri, k, (int)keylen);
    memcpy(out, in, 24);
    if (enc) rijndael_192_LTX__mcrypt_encrypt(&ri, out); else rijndael_192_LTX__mcrypt_decrypt(&ri, out);
    memset(&ri, 0, sizeof ri);
    memset(k, 0, sizeof k);
    return 0;
}
