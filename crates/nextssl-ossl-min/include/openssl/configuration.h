/* NextSSL compat header (NOT upstream code). Replaces OpenSSL's Perl-generated configuration.h.in for the
 * minimal build of nextssl-ossl-min: C only, no assembly, no engines, no providers, no error queue. */
#ifndef OPENSSL_CONFIGURATION_H
#define OPENSSL_CONFIGURATION_H
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* C only: every copied file must take its portable path. */
#ifndef OPENSSL_NO_ASM
#define OPENSSL_NO_ASM
#endif
#ifndef OPENSSL_NO_INLINE_ASM
#define OPENSSL_NO_INLINE_ASM
#endif
#ifndef OPENSSL_NO_ENGINE
#define OPENSSL_NO_ENGINE
#endif
#ifndef OPENSSL_NO_DYNAMIC_ENGINE
#define OPENSSL_NO_DYNAMIC_ENGINE
#endif
#ifndef OPENSSL_NO_COMP
#define OPENSSL_NO_COMP
#endif
#ifndef OPENSSL_NO_COMP_ALG
#define OPENSSL_NO_COMP_ALG
#endif
#ifndef OPENSSL_NO_SIV
#define OPENSSL_NO_SIV /* AES-SIV needs EVP_MAC, which the minimal build does not have */
#endif
#ifndef OPENSSL_NO_SOCK
#define OPENSSL_NO_SOCK
#endif
#ifndef OPENSSL_NO_THREADS
#define OPENSSL_NO_THREADS
#endif

/* The configured API level is the full current one (4.2), so no old API is hidden. Deprecation warnings are
 * silenced here because this layer exists to serve legacy callers (NIST/SUPERCOP/CAESAR code). */
#define OPENSSL_CONFIGURED_API 40200
#ifndef OPENSSL_SUPPRESS_DEPRECATED
#define OPENSSL_SUPPRESS_DEPRECATED
#endif


/* Word size macros of the generated file (used by bn/des style code; harmless for the files copied here). */
#undef I386_ONLY
#if !defined(OPENSSL_SYS_UEFI)
#undef BN_LLONG
#undef SIXTY_FOUR_BIT_LONG
#undef SIXTY_FOUR_BIT
#undef THIRTY_TWO_BIT
#if defined(__LP64__) || defined(_LP64) || (defined(__SIZEOF_LONG__) && __SIZEOF_LONG__ == 8)
#define SIXTY_FOUR_BIT_LONG
#elif defined(_WIN64) || defined(__x86_64__) || defined(__aarch64__) || defined(_M_X64) || defined(_M_ARM64)
#define SIXTY_FOUR_BIT
#else
#define THIRTY_TWO_BIT
#define BN_LLONG
#endif
#endif

#define RC4_INT unsigned int

#ifdef __cplusplus
}
#endif

/* NextSSL: every OpenSSL external name of this subset is renamed nextssl_ossl_* (symbol rule; generated list). */
#include <openssl/nextssl_ossl_rename.h>

#endif /* OPENSSL_CONFIGURATION_H */
