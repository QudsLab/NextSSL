/*
 * NextSSL stand-in for <openssl/crypto.h> (not cryptographic code): the two functions shim.c uses. Both are
 * defined by the x86_64cpuid.pl assembly (OpenSSL's own OPENSSL_cleanse and constant-time CRYPTO_memcmp).
 */
#ifndef NEXTSSL_OSSL_CRYPTO_H
#define NEXTSSL_OSSL_CRYPTO_H
#include <stddef.h>
void OPENSSL_cleanse(void *ptr, size_t len);
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);
#endif
