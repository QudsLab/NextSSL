/*
 * NextSSL glue for the OpenSSL x86_64 assembly of this crate (not cryptographic code).
 *
 * OPENSSL_ia32cap_P and OPENSSL_cpuid_setup are what crypto/cpuid.c of OpenSSL 3.5.6 defines for
 * x86_64 (the OPENSSL_ia32cap environment override is left out: NextSSL takes no settings from the
 * environment). The body of OPENSSL_cpuid_setup is OpenSSL's path without that variable, copied
 * line by line. nextssl_ossl_aesni_capable is OpenSSL's AESNI_CAPABLE test (include/crypto/aes_platform.h).
 * Every global here and in the assembly is renamed by build.rs to nextssl__aes_256_cfb_ossl__<name>.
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
 * OpenSSL's AES-NI key schedule and single-block encryption (aesni-x86_64.pl) as the block function of OpenSSL's
 * CFB driver (crypto/modes/cfb128.c), as OpenSSL's provider runs AES-CFB with AES-NI (cipher_aes_hw.c:
 * CRYPTO_cfb128_encrypt over aesni_encrypt). ivec and num carry the state from one call to the next. in == out is allowed.
 */
#include "crypto/modes.h"
struct aes_key_st;
int aesni_set_encrypt_key(const unsigned char *userKey, int bits, struct aes_key_st *key);
void aesni_encrypt(const unsigned char *in, unsigned char *out, const struct aes_key_st *key);

void nextssl_ossl_aes_cfb(const unsigned char *in, unsigned char *out, size_t len, const void *key,
    unsigned char ivec[16], int *num,
    int enc)
{
    CRYPTO_cfb128_encrypt(in, out, len, key, ivec, num, enc, (block128_f)aesni_encrypt);
}
