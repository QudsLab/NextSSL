/* NextSSL compat layer, routes to libtommath.
 *
 * Randomness hook shared by the gmp.h and openssl/bn.h layers. libtommath draws random bases (primality tests)
 * and our BN_rand/BN_rand_range draw random bytes from ONE source. Default: the operating system CSPRNG that
 * libtommath selects (getrandom, /dev/urandom, BCrypt, arc4random). On targets without one (wasm32) the default
 * fails and every function that needs randomness reports an error; install a source with this call.
 * `fn` fills buf with len random bytes and returns 1 on success (RAND_bytes convention), anything else on failure.
 * Passing NULL restores the default. Not thread safe: set it once at start-up.
 */
#ifndef NEXTSSL_BIGNUM_H
#define NEXTSSL_BIGNUM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void nextssl_bignum_rand_set(int (*fn)(unsigned char *buf, size_t len));

#ifdef __cplusplus
}
#endif
#endif
