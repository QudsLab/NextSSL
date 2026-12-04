/* NextSSL compat header (not upstream code). With NS_SUP_NAME defined (support wrapper unit) it maps crypto_onetimeauth onto that SUPERCOP lib. */
#ifdef NS_SUP_NAME
#define crypto_onetimeauth NS_SUP_NAME
#define crypto_onetimeauth_verify NS_SUP_PFX(verify)
#define crypto_onetimeauth_verify NS_SUP_PFX(verify)
#define crypto_onetimeauth_BYTES NS_SUP_PFX(BYTES)
#define crypto_onetimeauth_KEYBYTES NS_SUP_PFX(KEYBYTES)
int crypto_onetimeauth(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *);
int crypto_onetimeauth_verify(const unsigned char *,const unsigned char *,unsigned long long,const unsigned char *);
#else
#endif
