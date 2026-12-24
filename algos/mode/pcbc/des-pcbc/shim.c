/* NextSSL shim (not crypto): DES-PCBC with OpenSSL DES_pcbc_encrypt (compiled here, verbatim) over the DES of
 * nextssl-ossl-min. The key is used as given (parity bits ignored, DES_set_key_unchecked); the schedule is wiped. */
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/des.h>

/* len: a non-zero multiple of 8 (checked in glue.rs) */
int shim_crypt(int enc, const unsigned char *key, const unsigned char *iv, const unsigned char *in, unsigned char *out,
               long len) {
    DES_key_schedule ks;
    DES_cblock k, v;
    memcpy(k, key, 8);
    memcpy(v, iv, 8);
    DES_set_key_unchecked(&k, &ks);
    DES_pcbc_encrypt(in, out, len, &ks, &v, enc ? DES_ENCRYPT : DES_DECRYPT);
    OPENSSL_cleanse(&ks, sizeof ks);
    OPENSSL_cleanse(k, sizeof k);
    return 0;
}
