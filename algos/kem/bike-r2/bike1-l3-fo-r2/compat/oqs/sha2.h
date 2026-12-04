/* NextSSL compat (not upstream code): SHA-384 of nextssl-ossl-min. */
#include <openssl/sha.h>
#define OQS_SHA2_sha384(out, in, n) SHA384((in), (n), (out))
