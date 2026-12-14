/*
 * NextSSL stub of <openssl/crypto.h> (not cryptographic code): the functions and allocation macros these sources
 * use. OPENSSL_cleanse and CRYPTO_memcmp are defined by the x86_64cpuid.pl assembly; OPENSSL_zalloc / OPENSSL_free
 * map to the C library, as OpenSSL's default allocator does.
 */
#ifndef NEXTSSL_OSSL_CRYPTO_H
#define NEXTSSL_OSSL_CRYPTO_H
#include <stddef.h>
#include <stdlib.h>
void OPENSSL_cleanse(void *ptr, size_t len);
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);
#define OPENSSL_zalloc(num) calloc(1, (num))
#define OPENSSL_free(addr) free(addr)
#endif
