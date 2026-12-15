/*
 * NextSSL glue for the OpenSSL x86_64 assembly of this crate (not cryptographic code).
 *
 * OPENSSL_ia32cap_P and OPENSSL_cpuid_setup are what crypto/cpuid.c of OpenSSL 3.5.6 defines for
 * x86_64 (the OPENSSL_ia32cap environment override is left out: NextSSL takes no settings from the
 * environment). The body of OPENSSL_cpuid_setup is OpenSSL's path without that variable, copied
 * line by line. nextssl_ossl_aesni_capable is OpenSSL's AESNI_CAPABLE test (include/crypto/aes_platform.h).
 * Every global here and in the assembly is renamed by build.rs to nextssl__aes_256_ctr_ossl__<name>.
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

/* OpenSSL's AES-NI key schedule and CTR routine (aesni-x86_64.pl) and CTR driver (crypto/modes/ctr128.c). */
#include "crypto/modes.h"
struct aes_key_st;
int aesni_set_encrypt_key(const unsigned char *userKey, int bits, struct aes_key_st *key);
void aesni_ctr32_encrypt_blocks(const unsigned char *in, unsigned char *out, size_t blocks,
    const void *key, const unsigned char *ivec);

/*
 * One CTR pass over len bytes from a fresh counter block (num = 0, so no keystream carries over), as OpenSSL's
 * provider runs it for AES-NI (cipher_aes_hw_aesni.inc: ctr = aesni_ctr32_encrypt_blocks; ciphercommon_hw.c:
 * CRYPTO_ctr128_encrypt_ctr32). in == out is allowed. ivec is updated to the next counter block.
 */
void nextssl_ossl_aes_ctr(const unsigned char *in, unsigned char *out, size_t len, const void *key,
    unsigned char ivec[16])
{
    unsigned char ecount[16] = { 0 };
    unsigned int num = 0;

    CRYPTO_ctr128_encrypt_ctr32(in, out, len, key, ivec, ecount, &num,
        (ctr128_f)aesni_ctr32_encrypt_blocks);
    memset(ecount, 0, sizeof(ecount));
}

/*
 * Streaming form, as OpenSSL's provider runs AES-CTR for EVP_EncryptUpdate on one context (ciphercommon_hw.c,
 * ossl_cipher_hw_generic_ctr): ivec, ecount (the unused keystream of a cut block) and num persist between
 * calls. The caller zeroizes ecount when the stream ends.
 */
void nextssl_ossl_aes_ctr_stream(const unsigned char *in, unsigned char *out, size_t len, const void *key,
    unsigned char ivec[16], unsigned char ecount[16], unsigned int *num)
{
    CRYPTO_ctr128_encrypt_ctr32(in, out, len, key, ivec, ecount, num,
        (ctr128_f)aesni_ctr32_encrypt_blocks);
}
