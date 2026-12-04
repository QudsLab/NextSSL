/* NextSSL wrapper (not upstream code). */
#define crypto_stream crypto_stream_aes256ctr
#define crypto_stream_xor crypto_stream_aes256ctr_xor
#include "stream.c"
