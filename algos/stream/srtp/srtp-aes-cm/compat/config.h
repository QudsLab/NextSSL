/* NextSSL compat (not upstream code): stands in for libsrtp's configure-generated config.h. Portable C AES
 * (CPU_RISC byte-wise tables), no OpenSSL/NSS/mbedTLS backend, no debug output. libsrtp takes htons/ntohl from
 * <netinet/in.h> or <winsock2.h>; neither is included here, so the two byte swaps are macros on little-endian
 * targets and the identity on big-endian ones. */
#ifndef NEXTSSL_SRTP_CONFIG_H
#define NEXTSSL_SRTP_CONFIG_H
#include <stdint.h>

#define HAVE_STDINT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_STDLIB_H 1
#define CPU_RISC 1

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define WORDS_BIGENDIAN 1
#define htons(x) ((uint16_t)(x))
#define ntohl(x) ((uint32_t)(x))
#else
#define htons(x) ((uint16_t)((((uint16_t)(x)) << 8) | (((uint16_t)(x)) >> 8)))
#define ntohl(x) ((uint32_t)((((uint32_t)(x)) << 24) | ((((uint32_t)(x)) & 0xff00u) << 8) | \
                             ((((uint32_t)(x)) >> 8) & 0xff00u) | (((uint32_t)(x)) >> 24)))
#endif

#endif
