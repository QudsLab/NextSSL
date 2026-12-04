/* NextSSL compat header (not upstream code): stand-in for the header SUPERCOP's build generates. */
#ifndef NS_HB_SHA512
#define NS_HB_SHA512
#define crypto_hashblocks_sha512_STATEBYTES 64
#define crypto_hashblocks_sha512_BLOCKBYTES 128
int crypto_hashblocks_sha512(unsigned char *,const unsigned char *,unsigned long long);
#endif
