/* NextSSL compat header (NOT upstream code). Version identity of the OpenSSL tree the files in upstream/ come from
 * (commit a957a4bfc0b9691b20c9036b6ecc110f89f8d15c, 4.2.0-dev). Same macros as opensslv.h.in. */
#ifndef OPENSSL_OPENSSLV_H
#define OPENSSL_OPENSSLV_H
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#define OPENSSL_VERSION_MAJOR 4
#define OPENSSL_VERSION_MINOR 2
#define OPENSSL_VERSION_PATCH 0
#define OPENSSL_VERSION_PRE_RELEASE "-dev"
#define OPENSSL_VERSION_BUILD_METADATA ""
#define OPENSSL_SHLIB_VERSION 4

#define OPENSSL_VERSION_PREREQ(maj, min) \
    ((OPENSSL_VERSION_MAJOR << 16) + OPENSSL_VERSION_MINOR >= ((maj) << 16) + (min))

#define OPENSSL_VERSION_STR "4.2.0"
#define OPENSSL_FULL_VERSION_STR "4.2.0-dev"
#define OPENSSL_RELEASE_DATE ""
#define OPENSSL_VERSION_TEXT "OpenSSL 4.2.0-dev (nextssl-ossl-min subset)"

#define OPENSSL_VERSION_NUMBER \
    ((OPENSSL_VERSION_MAJOR << 28) | (OPENSSL_VERSION_MINOR << 20) | (OPENSSL_VERSION_PATCH << 4) | 0x0L)

#ifdef __cplusplus
}
#endif

#include <openssl/macros.h>
#ifndef OPENSSL_NO_DEPRECATED_3_0
#define HEADER_OPENSSLV_H
#endif

#endif /* OPENSSL_OPENSSLV_H */
