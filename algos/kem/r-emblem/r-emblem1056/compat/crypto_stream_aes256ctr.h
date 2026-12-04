/* NextSSL compat (not upstream code): SUPERCOP prototypes of the sibling stream. */
#ifndef NS_COMPAT_AES256CTR
#define NS_COMPAT_AES256CTR
int crypto_stream_aes256ctr(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
int crypto_stream_aes256ctr_xor(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
#endif
