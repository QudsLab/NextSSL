/* NextSSL compat header (not upstream code): FIPS_mode_set is only called by prng_utils.c's openssl_prng_bytes, which is
 * reachable only when the user-source length happens to be 2 (userrand_source_file is never called here). No FIPS mode exists. */
#ifndef NS_OPENSSL_CRYPTO_H
#define NS_OPENSSL_CRYPTO_H
static inline int FIPS_mode_set(int on) { (void)on; return 0; }
#endif
