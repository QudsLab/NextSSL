/* NextSSL compat (not upstream code) for the sibling stream.c. */
int crypto_stream(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
int crypto_stream_xor(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);
#define crypto_stream_KEYBYTES 32
#define crypto_stream_NONCEBYTES 16
