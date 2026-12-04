/* NextSSL compat header (NOT upstream code): the slice of OpenSSL's crypto.h the copied files and legacy callers use.
 * OPENSSL_cleanse and CRYPTO_memcmp are upstream's own (crypto/mem_clr.c, crypto/cpuid.c). Allocation is the C
 * library's malloc through glue/ns_ossl_mem.c. */
#ifndef OPENSSL_CRYPTO_H
#define OPENSSL_CRYPTO_H
#pragma once

#include <stddef.h>
#include <stdlib.h>
#include <openssl/e_os2.h>
#include <openssl/opensslconf.h>
#include <openssl/opensslv.h>

#ifdef __cplusplus
extern "C" {
#endif

/* upstream: crypto/mem_clr.c */
void OPENSSL_cleanse(void *ptr, size_t len);
/* Failed internal assertion (internal/common.h ossl_assert): aborts, as upstream does. */
void OPENSSL_die(const char *assertion, const char *file, int line);
/* upstream: crypto/cpuid.c (constant time: returns 0 iff the len bytes are equal) */
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len);

/* glue/ns_ossl_mem.c */
void *CRYPTO_malloc(size_t num, const char *file, int line);
void *CRYPTO_zalloc(size_t num, const char *file, int line);
void CRYPTO_free(void *ptr, const char *file, int line);
void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line);

/* glue/ns_ossl_mem.c: plain string helper used by upstream des/ecb_enc.c (DES_options) */
size_t OPENSSL_strlcpy(char *dst, const char *src, size_t siz);

#define OPENSSL_malloc(num) CRYPTO_malloc(num, __FILE__, __LINE__)
#define OPENSSL_zalloc(num) CRYPTO_zalloc(num, __FILE__, __LINE__)
#define OPENSSL_free(addr) CRYPTO_free(addr, __FILE__, __LINE__)
#define OPENSSL_clear_free(addr, num) CRYPTO_clear_free(addr, num, __FILE__, __LINE__)

/* There is no FIPS module here. FIPS_mode() is 0; FIPS_mode_set(0) succeeds (already off); FIPS_mode_set(1) FAILS. */
static inline int FIPS_mode(void) { return 0; }
static inline int FIPS_mode_set(int on) { return on ? 0 : 1; }

/* Nothing is initialised lazily, so there is nothing to tear down. */
static inline void OPENSSL_cleanup(void) {}
static inline void CRYPTO_cleanup_all_ex_data(void) {}

#ifdef __cplusplus
}
#endif
#endif
