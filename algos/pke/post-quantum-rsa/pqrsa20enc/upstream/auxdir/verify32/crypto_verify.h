/* NextSSL header (not upstream code): SUPERCOP's crypto_verify.h for the 32-byte comparison; the symbol is named crypto_verify_32. */
#ifndef NS_AUX_VERIFY32
#define NS_AUX_VERIFY32
#define crypto_verify_BYTES 32
#define crypto_verify crypto_verify_32
int crypto_verify_32(const unsigned char *,const unsigned char *);
#endif
