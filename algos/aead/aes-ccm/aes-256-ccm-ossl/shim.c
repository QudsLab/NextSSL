/*
 * NextSSL glue for the OpenSSL x86_64 assembly of this crate (not cryptographic code).
 *
 * OPENSSL_ia32cap_P and OPENSSL_cpuid_setup are what crypto/cpuid.c of OpenSSL 3.5.6 defines for
 * x86_64 (the OPENSSL_ia32cap environment override is left out: NextSSL takes no settings from the
 * environment). The body of OPENSSL_cpuid_setup is OpenSSL's path without that variable, copied
 * line by line. nextssl_ossl_aesni_capable is OpenSSL's AESNI_CAPABLE test (include/crypto/aes_platform.h).
 * Every global here and in the assembly is renamed by build.rs to nextssl__aes_256_ccm_ossl__<name>.
 */
#include <stdint.h>

#define OPENSSL_IA32CAP_P_MAX_INDEXES 10
typedef uint64_t IA32CAP;

unsigned int OPENSSL_ia32cap_P[OPENSSL_IA32CAP_P_MAX_INDEXES];

IA32CAP OPENSSL_ia32_cpuid(unsigned int *);

void OPENSSL_cpuid_setup(void)
{
    static int trigger = 0;
    IA32CAP vec;

    if (trigger)
        return;

    trigger = 1;
    vec = OPENSSL_ia32_cpuid(OPENSSL_ia32cap_P);

    /*
     * |(1<<10) sets a reserved bit to signal that variable
     * was initialized already... This is to avoid interference
     * with cpuid snippets in ELF .init segment.
     */
    OPENSSL_ia32cap_P[0] = (unsigned int)vec | (1 << 10);
    OPENSSL_ia32cap_P[1] = (unsigned int)(vec >> 32);
}

int nextssl_ossl_aesni_capable(void)
{
    OPENSSL_cpuid_setup();
    return (OPENSSL_ia32cap_P[1] & (1 << (57 - 32))) != 0;
}

/*
 * AES-256-CCM with a 12-byte nonce (L = 3) and a 16-byte tag, driven as OpenSSL's AES-NI CCM provider does
 * (providers/implementations/ciphers/cipher_aes_ccm_hw_aesni.inc + ccm_generic_auth_encrypt/decrypt): CCM128
 * context over aesni_encrypt, aesni_ccm64_encrypt_blocks / aesni_ccm64_decrypt_blocks for the payload.
 */
#include <openssl/crypto.h>
#include "crypto/modes.h"

void aesni_encrypt(const unsigned char *in, unsigned char *out, const void *key);
void aesni_ccm64_encrypt_blocks(const unsigned char *in, unsigned char *out, size_t blocks, const void *key,
    const unsigned char ivec[16], unsigned char cmac[16]);
void aesni_ccm64_decrypt_blocks(const unsigned char *in, unsigned char *out, size_t blocks, const void *key,
    const unsigned char ivec[16], unsigned char cmac[16]);

/* 0 on success, -1 when the message is too long for L = 3 (2^24 - 1 bytes). in == out is allowed. */
int nextssl_ccm_seal(const void *ks, const unsigned char nonce[12], const unsigned char *aad, size_t alen,
    const unsigned char *in, unsigned char *out, size_t len, unsigned char tag[16])
{
    CCM128_CONTEXT c;
    int rc = -1;

    CRYPTO_ccm128_init(&c, 16, 3, (void *)ks, (block128_f)aesni_encrypt);
    if (CRYPTO_ccm128_setiv(&c, nonce, 12, len) == 0) {
        CRYPTO_ccm128_aad(&c, aad, alen);
        if (CRYPTO_ccm128_encrypt_ccm64(&c, in, out, len, aesni_ccm64_encrypt_blocks) == 0
            && CRYPTO_ccm128_tag(&c, tag, 16) == 16)
            rc = 0;
    }
    OPENSSL_cleanse(&c, sizeof(c));
    return rc;
}

/*
 * 0 when `tag` authenticates (out then holds the plaintext); -1 otherwise, and out is wiped. in == out is
 * allowed. The tag comparison is CRYPTO_memcmp (constant time), as in OpenSSL's provider.
 */
int nextssl_ccm_open(const void *ks, const unsigned char nonce[12], const unsigned char *aad, size_t alen,
    const unsigned char *in, unsigned char *out, size_t len, const unsigned char tag[16])
{
    CCM128_CONTEXT c;
    unsigned char t[16];
    int rc = -1;

    CRYPTO_ccm128_init(&c, 16, 3, (void *)ks, (block128_f)aesni_encrypt);
    if (CRYPTO_ccm128_setiv(&c, nonce, 12, len) == 0) {
        CRYPTO_ccm128_aad(&c, aad, alen);
        if (CRYPTO_ccm128_decrypt_ccm64(&c, in, out, len, aesni_ccm64_decrypt_blocks) == 0
            && CRYPTO_ccm128_tag(&c, t, 16) == 16
            && CRYPTO_memcmp(t, tag, 16) == 0)
            rc = 0;
    }
    if (rc != 0)
        OPENSSL_cleanse(out, len);
    OPENSSL_cleanse(t, sizeof(t));
    OPENSSL_cleanse(&c, sizeof(c));
    return rc;
}
