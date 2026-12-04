/* NextSSL compat header (not upstream code): XKCP's SimpleFIPS202 one-shot API mapped onto liboqs' plain C SHA-3/SHAKE
 * (verbatim under upstream/liboqs/). SHA3_224 is not in liboqs and is deliberately not declared. */
#ifndef NS_SIMPLEFIPS202_H
#define NS_SIMPLEFIPS202_H
#include <stddef.h>
#include <oqs/sha3.h>
static inline int SHAKE128(unsigned char *o, size_t ol, const unsigned char *i, size_t il) { OQS_SHA3_shake128(o, ol, i, il); return 0; }
static inline int SHAKE256(unsigned char *o, size_t ol, const unsigned char *i, size_t il) { OQS_SHA3_shake256(o, ol, i, il); return 0; }
static inline int SHA3_256(unsigned char *o, const unsigned char *i, size_t il) { OQS_SHA3_sha3_256(o, i, il); return 0; }
static inline int SHA3_384(unsigned char *o, const unsigned char *i, size_t il) { OQS_SHA3_sha3_384(o, i, il); return 0; }
static inline int SHA3_512(unsigned char *o, const unsigned char *i, size_t il) { OQS_SHA3_sha3_512(o, i, il); return 0; }
#endif
