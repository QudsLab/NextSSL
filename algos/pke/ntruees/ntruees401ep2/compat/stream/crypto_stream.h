#define crypto_stream crypto_stream_salsa20
#define crypto_stream_xor crypto_stream_salsa20_xor
int crypto_stream_salsa20(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
int crypto_stream_salsa20_xor(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
