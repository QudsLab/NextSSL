/* NextSSL compat (not upstream code): the parts of crypto/cryptlib.h the BIGNUM files use. */
#ifndef NS_CRYPTLIB
#define NS_CRYPTLIB
#include <assert.h>
#include <stdio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#define OPENSSL_assert(e) ((e) ? (void)0 : abort())
#endif
