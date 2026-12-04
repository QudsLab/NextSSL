/* NextSSL compat (not upstream code): the AES-256 ECB calls of liboqs, done with nextssl-ossl-min. */
#ifndef NS_OQS_AES
#define NS_OQS_AES
#include <stdlib.h>
#include <openssl/aes.h>
#include <openssl/crypto.h>
static inline void OQS_AES256_ECB_load_schedule(const uint8_t *key, void **schedule, int for_encryption) {
    AES_KEY *k = (AES_KEY *)malloc(sizeof(AES_KEY));
    (void)for_encryption;
    if (k == NULL || AES_set_encrypt_key(key, 256, k) != 0) abort();
    *schedule = k;
}
static inline void OQS_AES256_ECB_enc_sch(const uint8_t *in, size_t len, const void *schedule, uint8_t *out) {
    size_t i;
    for (i = 0; i + 16 <= len; i += 16) AES_encrypt(in + i, out + i, (const AES_KEY *)schedule);
}
static inline void OQS_AES256_free_schedule(void *schedule) {
    if (schedule != NULL) {
        OPENSSL_cleanse(schedule, sizeof(AES_KEY));
        free(schedule);
    }
}
#endif
