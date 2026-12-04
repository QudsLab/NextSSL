/* NextSSL compat header (not upstream code): SUPERCOP lib crypto_onetimeauth_poly1305 built from onetimeauth_poly1305/api.h (implementation ref). */
#ifndef NS_CRYPTO_ONETIMEAUTH_POLY1305_H
#define NS_CRYPTO_ONETIMEAUTH_POLY1305_H
#define crypto_onetimeauth_poly1305_BYTES 16
#define crypto_onetimeauth_poly1305_KEYBYTES 32

#ifndef crypto_onetimeauth_poly1305_IMPLEMENTATION
#define crypto_onetimeauth_poly1305_IMPLEMENTATION "ref"
#endif
int crypto_onetimeauth_poly1305(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *);
int crypto_onetimeauth_poly1305_verify(const unsigned char *,const unsigned char *,unsigned long long,const unsigned char *);
#endif
