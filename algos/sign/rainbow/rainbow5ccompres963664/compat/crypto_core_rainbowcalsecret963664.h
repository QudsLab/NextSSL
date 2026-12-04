/* NextSSL compat header (not upstream code). SUPERCOP's crypto_sign/rainbow5ccompres963664 calls the crypto_core
 * primitive crypto_core_rainbowcalsecret963664, which SUPERCOP builds from crypto_core/rainbowcalsecret963664/ref.
 * That is the same source as upstream/ref/rainbow_keypair_computation.c: in this tree it defines the primitive as
 * crypto_core() (its crypto_core.h include is commented out in the sign copy). This header only maps the SUPERCOP name to it. */
#ifndef NS_COMPAT_CORE_RAINBOWCALSECRET963664
#define NS_COMPAT_CORE_RAINBOWCALSECRET963664
int crypto_core(unsigned char *, const unsigned char *, const unsigned char *, const unsigned char *);
#define crypto_core_rainbowcalsecret963664 crypto_core
#endif
