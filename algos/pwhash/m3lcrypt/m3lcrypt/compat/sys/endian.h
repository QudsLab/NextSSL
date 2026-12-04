/* NextSSL compat header (not upstream code): <sys/endian.h> (BSD) as used by Gladman's Sha2.c: BYTE_ORDER, LITTLE_ENDIAN, BIG_ENDIAN
 * and the fixed-width integer types. glibc/musl/Apple define the byte-order macros themselves; this only fills the gap (MSVC, wasi). */
#ifndef NS_COMPAT_SYS_ENDIAN_H
#define NS_COMPAT_SYS_ENDIAN_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>
#ifndef BYTE_ORDER
#define LITTLE_ENDIAN 1234
#define BIG_ENDIAN 4321
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define BYTE_ORDER BIG_ENDIAN
#else
#define BYTE_ORDER LITTLE_ENDIAN
#endif
#endif
#endif
