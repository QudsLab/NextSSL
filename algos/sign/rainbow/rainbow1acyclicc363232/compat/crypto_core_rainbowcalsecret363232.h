/* NextSSL compat header (not upstream code). SUPERCOP's crypto_sign/rainbow1acyclicc363232 calls the crypto_core
 * primitive crypto_core_rainbowcalsecret363232, which SUPERCOP builds from crypto_core/rainbowcalsecret363232/ref.
 * That is the same source as upstream/ref/rainbow_keypair_computation.c: in this tree it defines the primitive as
 * crypto_core() (its crypto_core.h include is commented out in the sign copy). This header only maps the SUPERCOP name to it. */
#ifndef NS_COMPAT_CORE_RAINBOWCALSECRET363232
#define NS_COMPAT_CORE_RAINBOWCALSECRET363232
int crypto_core(unsigned char *, const unsigned char *, const unsigned char *, const unsigned char *);
#define crypto_core_rainbowcalsecret363232 crypto_core
#endif
