/* NextSSL compat (not upstream, not crypto): the few John the Ripper arch.h names the format plugins use. Scalar (non-SIMD)
   build only: SIMD_COEF_32 is deliberately not defined, so every plugin takes its plain SHA-1 / DES path. */
#ifndef NSL_JTR_ARCH_H
#define NSL_JTR_ARCH_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define ARCH_LITTLE_ENDIAN 0
#else
#define ARCH_LITTLE_ENDIAN 1
#endif
#define ARCH_BITS 64
#define ARCH_BITS_STR "64"
#define ARCH_ALLOWS_UNALIGNED 0
#define ARCH_INDEX(x) ((unsigned int)(unsigned char)(x))
#define MEM_ALIGN_NONE 1
#define MEM_ALIGN_WORD 4
#define MEM_ALIGN_SIMD 16
#define JTR_ALIGN(n)
#define SHA1_ALGORITHM_NAME "32/" ARCH_BITS_STR
#define SHA_BUF_SIZ 16
#endif
