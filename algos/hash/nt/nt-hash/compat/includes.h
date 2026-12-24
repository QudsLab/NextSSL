/* NextSSL compat (ours, not upstream): stands in for hostap src/utils/includes.h, which also pulls in socket
 * and POSIX headers (sys/socket.h, unistd.h) that the crypto files never use and wasm32 does not have. */
#ifndef INCLUDES_H
#define INCLUDES_H

#ifdef _MSC_VER
/* common.h's MSVC integer types (UINT64 ...) come from windows.h via winsock.h on native Windows builds */
#ifndef CONFIG_NATIVE_WINDOWS
#define CONFIG_NATIVE_WINDOWS
#endif
#endif

#if !defined(__linux__) && !defined(__GLIBC__) && !defined(__APPLE__) && !defined(__FreeBSD__) && \
    (defined(_WIN32) || defined(__wasm__))
/* little-endian targets without <endian.h>: the byte order common.h would otherwise read from it */
#ifndef __LITTLE_ENDIAN
#define __LITTLE_ENDIAN 1234
#endif
#ifndef __BIG_ENDIAN
#define __BIG_ENDIAN 4321
#endif
#ifndef __BYTE_ORDER
#define __BYTE_ORDER __LITTLE_ENDIAN
#endif
#endif

#if defined(__wasm__) && !defined(bswap_32)
/* <byteswap.h> is glibc-only: common.h's be/le macros call these on little-endian targets */
#define bswap_16(x) __builtin_bswap16(x)
#define bswap_32(x) __builtin_bswap32(x)
#define bswap_64(x) __builtin_bswap64(x)
#endif

#include "build_config.h"

#include <stdlib.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>

#endif /* INCLUDES_H */
