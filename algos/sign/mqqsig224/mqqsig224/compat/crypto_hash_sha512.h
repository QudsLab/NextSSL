/* NextSSL compat header (not upstream code): stand-in for the header SUPERCOP's build generates. */
#ifndef NS_HASH_SHA512
#define NS_HASH_SHA512
#define crypto_hash_sha512_BYTES 64
int crypto_hash_sha512(unsigned char *,const unsigned char *,unsigned long long);
#endif
