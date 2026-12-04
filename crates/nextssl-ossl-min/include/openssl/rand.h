/* NextSSL compat header (NOT upstream code): the random source is the caller's entropy callback, never an
 * OpenSSL DRBG. Install it with nextssl_ossl_min_rng_set() (per thread). Without a callback every RAND_* request
 * FAILS (returns 0); there is no fallback source. See glue/ns_ossl_rand.c. */
#ifndef OPENSSL_RAND_H
#define OPENSSL_RAND_H
#pragma once
#include <stddef.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*nextssl_ossl_min_fill_fn)(void *ctx, unsigned char *out, size_t n); /* 0 = success */
void nextssl_ossl_min_rng_set(nextssl_ossl_min_fill_fn fill, void *ctx);
int nextssl_ossl_min_rng_failed(void); /* 1 if a request failed since the last _rng_set */

int RAND_bytes(unsigned char *buf, int num);
int RAND_priv_bytes(unsigned char *buf, int num);
int RAND_status(void);                              /* 1 only while a callback is installed */
void RAND_seed(const void *buf, int num);           /* no-op: the callback owns all entropy */
void RAND_add(const void *buf, int num, double randomness); /* no-op, same reason */

#ifdef __cplusplus
}
#endif
#endif
