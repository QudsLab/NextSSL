/* NextSSL compat (not upstream, not crypto): the two bc-crypto-base functions bc-shamir uses. */
#ifndef NEXTSSL_BC_CRYPTO_BASE_H
#define NEXTSSL_BC_CRYPTO_BASE_H
#include <stddef.h>
#include <stdint.h>
/* HMAC-SHA-256 of msg under key (any key length), 32 bytes into digest. */
void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t *digest);
/* Wipe that the compiler may not remove. */
void memzero(void *p, size_t n);
#endif
