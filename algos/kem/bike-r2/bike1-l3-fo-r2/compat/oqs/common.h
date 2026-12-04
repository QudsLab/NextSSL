/* NextSSL compat (not upstream code): the pieces of liboqs' common.h the BIKE code uses. */
#ifndef NS_OQS_COMMON
#define NS_OQS_COMMON
#include <stddef.h>
#include <stdint.h>
#include <openssl/crypto.h>
typedef int OQS_STATUS;
#define OQS_SUCCESS 0
#define OQS_ERROR -1
#define OQS_MEM_cleanse(p, n) OPENSSL_cleanse((p), (n))
#endif
