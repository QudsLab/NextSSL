/* NextSSL stub of <openssl/crypto.h>: the two functions these sources use (x86_64cpuid.pl assembly defines both). */
#ifndef NEXTSSL_OSSL_CRYPTO_H
#define NEXTSSL_OSSL_CRYPTO_H
#include <stddef.h>
void OPENSSL_cleanse(void *ptr, size_t len);
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);
#endif
