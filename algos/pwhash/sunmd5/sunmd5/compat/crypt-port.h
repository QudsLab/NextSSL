/* NextSSL compat header (not upstream code): the small part of libxcrypt's lib/crypt-port.h that crypt-sunmd5.c and alg-md5.c use. */
#ifndef NS_CRYPT_PORT_H
#define NS_CRYPT_PORT_H 1
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define INCLUDE_md5crypt 1
#define INCLUDE_sunmd5 1
#if defined(__GNUC__)
#define ARG_UNUSED(x) x __attribute__((__unused__))
#else
#define ARG_UNUSED(x) x
#endif
/* The crypt(3) base-64 alphabet (libxcrypt: lib/crypt-common.c, _crypt_ascii64). */
static const unsigned char ascii64[65] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
#define itoa64 ascii64
/* Apple's <string.h> has no explicit_bzero; compat/ns_explicit_bzero.c defines it, so declare it there. */
#if defined(__APPLE__)
void explicit_bzero(void *p, size_t n);
#endif
#endif
