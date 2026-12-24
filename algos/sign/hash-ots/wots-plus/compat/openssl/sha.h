/* NextSSL compat header (not upstream code): this build only uses the SHAKE instances, so the SHA-2 branches of hash.c end the program. */
#ifndef NS_OPENSSL_SHA_H
#define NS_OPENSSL_SHA_H
#include <stdlib.h>
#define SHA256(m, l, o) ((void)(m), (void)(l), (void)(o), abort())
#define SHA512(m, l, o) ((void)(m), (void)(l), (void)(o), abort())
#endif
