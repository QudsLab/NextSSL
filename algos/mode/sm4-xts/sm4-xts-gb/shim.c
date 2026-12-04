/* NextSSL shim (not crypto): SM4 key schedules + the OpenSSL XTS mode. The structure and prototypes below are the
 * declarations of OpenSSL's internal headers crypto/sm4.h and crypto/modes.h (same pin). */
#include <stddef.h>
#include <stdint.h>
#include <openssl/crypto.h>
#include <openssl/modes.h>

typedef struct SM4_KEY_st {
    uint32_t rk[32];
} SM4_KEY;
int ossl_sm4_set_key(const uint8_t *key, SM4_KEY *ks);
void ossl_sm4_encrypt(const uint8_t *in, uint8_t *out, const SM4_KEY *ks);
void ossl_sm4_decrypt(const uint8_t *in, uint8_t *out, const SM4_KEY *ks);
struct xts128_context {
    void *key1, *key2;
    block128_f block1, block2;
};
int ossl_crypto_xts128gb_encrypt(const struct xts128_context *ctx, const unsigned char iv[16], const unsigned char *inp,
    unsigned char *out, size_t len, int enc);
int ns_xts(int enc, const unsigned char *key, const unsigned char *tweak, unsigned char *data, size_t len) {
    SM4_KEY k1, k2;
    struct xts128_context c;
    int rc;
    ossl_sm4_set_key(key, &k1);
    ossl_sm4_set_key(key + 16, &k2);
    c.key1 = &k1;
    c.key2 = &k2;
    c.block1 = (block128_f)(enc ? ossl_sm4_encrypt : ossl_sm4_decrypt);
    c.block2 = (block128_f)ossl_sm4_encrypt;
    rc = ossl_crypto_xts128gb_encrypt(&c, tweak, data, data, len, enc);
    OPENSSL_cleanse(&k1, sizeof k1);
    OPENSSL_cleanse(&k2, sizeof k2);
    return rc;
}
