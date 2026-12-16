/* NextSSL stub of <openssl/e_os2.h> (not cryptographic code): types and keywords the files in upstream/ use. */
#ifndef NEXTSSL_OSSL_E_OS2_H
#define NEXTSSL_OSSL_E_OS2_H
#include <stddef.h>
#include <stdint.h>
#if defined(_MSC_VER)
#define ossl_inline __inline
#else
#define ossl_inline inline
#endif
#if defined(__GNUC__) || defined(__clang__)
#define ossl_unused __attribute__((unused))
#else
#define ossl_unused
#endif
#define __owur
#endif
