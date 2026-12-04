/* NextSSL compat header (not upstream code): SUPERCOP lib crypto_hashblocks_rfsb509 built from hashblocks_rfsb509/api.h (implementation ref). */
#ifndef NS_CRYPTO_HASHBLOCKS_RFSB509_H
#define NS_CRYPTO_HASHBLOCKS_RFSB509_H
#define crypto_hashblocks_rfsb509_STATEBYTES 64
#define crypto_hashblocks_rfsb509_BLOCKBYTES 48

#ifndef crypto_hashblocks_rfsb509_IMPLEMENTATION
#define crypto_hashblocks_rfsb509_IMPLEMENTATION "ref"
#endif
int crypto_hashblocks_rfsb509(unsigned char *,const unsigned char *,unsigned long long);
#endif
