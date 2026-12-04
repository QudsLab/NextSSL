/* NextSSL compat (not upstream code): the word-size choice that OpenSSL's Configure writes. */
#ifndef NS_OPENSSLCONF
#define NS_OPENSSLCONF
#define OPENSSL_NO_INLINE_ASM
#if defined(_WIN64)
#define SIXTY_FOUR_BIT
#elif defined(__LP64__) || defined(_LP64)
#define SIXTY_FOUR_BIT_LONG
#else
#define THIRTY_TWO_BIT
#define BN_LLONG
#endif
/* bn.h (OpenSSL 1.0 tree) names these types in prototypes; the calls themselves are not compiled. */
#ifndef NS_BIKE_OSSL_TYPES
#define NS_BIKE_OSSL_TYPES
typedef struct crypto_threadid_st { void *ptr; unsigned long val; } CRYPTO_THREADID;
#endif
#endif
