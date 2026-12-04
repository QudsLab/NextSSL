/* NextSSL compat (not upstream code): bn_gf2m.c refers to BN_rand from its quadratic solver, which BIKE never calls: it fails. */
#include <openssl/bn.h>
int BN_rand(BIGNUM *rnd, int bits, int top, int bottom) {
    (void)rnd;
    (void)bits;
    (void)top;
    (void)bottom;
    return 0;
}
