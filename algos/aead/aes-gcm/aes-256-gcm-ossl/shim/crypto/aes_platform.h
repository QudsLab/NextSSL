/*
 * NextSSL stub of OpenSSL's include/crypto/aes_platform.h (not cryptographic code): only the AES-NI key schedule
 * prototype the VAES GCM code calls (aesni-x86_64.pl).
 */
#ifndef NEXTSSL_OSSL_AES_PLATFORM_H
#define NEXTSSL_OSSL_AES_PLATFORM_H
#include <openssl/aes.h>
int aesni_set_encrypt_key(const unsigned char *userKey, int bits, AES_KEY *key);
#endif
