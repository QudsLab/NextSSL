/*
 * NextSSL glue for OpenSSL's x86_64 SHA-512 assembly (not cryptographic code).
 *
 * OPENSSL_ia32cap_P and OPENSSL_cpuid_setup are what crypto/cpuid.c of OpenSSL 3.5.6 defines for x86_64 (the
 * OPENSSL_ia32cap environment override is left out: NextSSL takes no settings from the environment); the body of
 * OPENSSL_cpuid_setup is OpenSSL's path without that variable, copied line by line. sha512_block_data_order (the
 * assembly) picks its SSSE3 / AVX / AVX2 path from OPENSSL_ia32cap_P. Every global here and in the assembly
 * is renamed by build.rs to nextssl__sha512_ossl__<name>.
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
