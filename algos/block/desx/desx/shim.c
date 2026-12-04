/* NextSSL shim (not crypto): one DESX block = OpenSSL DES_xcbc_encrypt over 8 bytes with an all-zero IV.
 * Key layout: DES key || input whitening || output whitening. The schedule is wiped. */
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/des.h>

int shim_crypt(int enc, const unsigned char *key, unsigned long keylen, const unsigned char *in, unsigned char *out) {
    DES_key_schedule ks;
    DES_cblock k, iv, inw, outw;
    if (keylen != 24) return -1;
    memcpy(k, key, 8);
    memcpy(inw, key + 8, 8);
    memcpy(outw, key + 16, 8);
    memset(iv, 0, sizeof iv);
    DES_set_key_unchecked(&k, &ks);
    DES_xcbc_encrypt(in, out, 8, &ks, &iv, &inw, &outw, enc ? DES_ENCRYPT : DES_DECRYPT);
    OPENSSL_cleanse(&ks, sizeof ks);
    OPENSSL_cleanse(k, sizeof k);
    OPENSSL_cleanse(inw, sizeof inw);
    OPENSSL_cleanse(outw, sizeof outw);
    return 0;
}
