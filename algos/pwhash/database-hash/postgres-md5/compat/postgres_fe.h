/* NextSSL compat (not upstream): stands in for PostgreSQL's postgres.h / postgres_fe.h: only the types and macros that
   src/common/md5.c, md5_common.c and common/md5.h use. */
#ifndef NSL_POSTGRES_H
#define NSL_POSTGRES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t uint8;
typedef uint16_t uint16;
typedef uint32_t uint32;
typedef uint64_t uint64;
#define _(x) (x)
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define WORDS_BIGENDIAN 1
#endif
#endif
