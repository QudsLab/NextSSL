/* NextSSL compat header (not upstream code): SUPERCOP prototype of crypto_stream_aes256ctr,
 * provided by ns_aes256ctr.c on top of the verbatim PQClean aes.c. */
#ifndef NS_CRYPTO_STREAM_AES256CTR_H
#define NS_CRYPTO_STREAM_AES256CTR_H
#define crypto_stream_aes256ctr_KEYBYTES 32
#define crypto_stream_aes256ctr_NONCEBYTES 16
int crypto_stream_aes256ctr(unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
#endif
