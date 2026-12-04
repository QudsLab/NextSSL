/* NextSSL compat header (not upstream code): no-op OpenSSL housekeeping calls (error queue, config, FIPS switch).
 * No OpenSSL is linked; these calls have no cryptographic effect in the callers. */
#ifndef NS_OSSL_MISC_H
#define NS_OSSL_MISC_H
#include <stdio.h>
#include <stddef.h>
#ifndef OPENSSL_VERSION_NUMBER
#define OPENSSL_VERSION_NUMBER 0x30000000L
#endif
static inline void ERR_print_errors_fp(FILE *f) { (void)f; }
static inline unsigned long ERR_get_error(void) { return 0; }
static inline void ERR_load_crypto_strings(void) {}
static inline void ERR_free_strings(void) {}
static inline void OPENSSL_add_all_algorithms_noconf(void) {}
static inline void OPENSSL_config(const char *c) { (void)c; }
static inline void EVP_cleanup(void) {}
static inline void OPENSSL_cleanse(void *p, size_t n) { volatile unsigned char *q = (volatile unsigned char *)p; while (n--) *q++ = 0; }
static inline int FIPS_mode_set(int on) { (void)on; return 0; }
#endif
