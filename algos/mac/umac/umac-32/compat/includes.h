/* NextSSL portability header (not upstream code): stands in for OpenSSH's includes.h/config.h for umac.c and
   rijndael.c. Only types, byte order and the two zeroing helpers OpenSSH takes from openbsd-compat. */
#ifndef NEXTSSL_UMAC_INCLUDES_H
#define NEXTSSL_UMAC_INCLUDES_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#if defined(_WIN32)
typedef unsigned char u_char;
typedef unsigned int u_int;
typedef uint8_t u_int8_t;
typedef uint16_t u_int16_t;
typedef uint32_t u_int32_t;
typedef uint64_t u_int64_t;
#else
#include <sys/types.h>
#endif
#ifndef LITTLE_ENDIAN
#define LITTLE_ENDIAN 1234
#endif
#ifndef BIG_ENDIAN
#define BIG_ENDIAN 4321
#endif
#ifndef BYTE_ORDER
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define BYTE_ORDER BIG_ENDIAN
#else
#define BYTE_ORDER LITTLE_ENDIAN /* MSVC targets, x86, arm64, wasm32: all little-endian */
#endif
#endif
void explicit_bzero(void *p, size_t n);
void freezero(void *p, size_t n);
#endif
