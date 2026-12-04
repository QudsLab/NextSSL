/* NextSSL compat header (not upstream code): SUPERCOP AEAD prototypes (names mapped by the build preamble). */
#ifndef NS_COMPAT_AEAD
#define NS_COMPAT_AEAD
int crypto_aead_encrypt(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *,const unsigned char *);
int crypto_aead_decrypt(unsigned char *,unsigned long long *,unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#endif
