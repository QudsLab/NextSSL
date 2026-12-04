/* NextSSL compat header (not upstream code): SUPERCOP crypto_hash_sha384 one-shot over liboqs' plain C SHA-2. */
#ifndef NS_COMPAT_HASH_SHA384
#define NS_COMPAT_HASH_SHA384
#include <stddef.h>
#include <oqs/sha2.h>
static inline int crypto_hash_sha384(unsigned char *out, const unsigned char *in, unsigned long long inlen) {
    OQS_SHA2_sha384(out, in, (size_t)inlen);
    return 0;
}
#endif
