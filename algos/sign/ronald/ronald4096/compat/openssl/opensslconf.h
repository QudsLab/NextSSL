/* NextSSL compat (not upstream code): the configuration OpenSSL's Configure writes. */
#ifndef NS_OPENSSLCONF
#define NS_OPENSSLCONF
#define OPENSSL_NO_INLINE_ASM
#define OPENSSL_NO_ENGINE
#define OPENSSL_NO_BIO
/* OPENSSL_NO_BIO leaves bio.h out, but asn1.h still names these types in prototypes (never called here). */
typedef struct bio_st BIO;
typedef struct bio_method_st BIO_METHOD;
#define OPENSSL_NO_FP_API
#define OPENSSL_NO_STDIO
#define DECLARE_DEPRECATED(f) f;
#if defined(_WIN64)
#define SIXTY_FOUR_BIT
#elif defined(__LP64__) || defined(_LP64)
#define SIXTY_FOUR_BIT_LONG
#else
#define THIRTY_TWO_BIT
#define BN_LLONG
#endif
#endif
