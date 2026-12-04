/* NextSSL compat header (NOT upstream code), build-only. Stands in for OpenSSL's internal/cryptlib.h, which drags in
 * BIO, ASN1, the error system and the library context. The copied files that include it (gcm128.c, sha512.c,
 * hmac.c, cpuid.c) need only the items below. */
#ifndef OSSL_INTERNAL_CRYPTLIB_H
#define OSSL_INTERNAL_CRYPTLIB_H
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/byteorder.h>
#include "internal/common.h"

void OPENSSL_cpuid_setup(void);

#if defined(__i386) || defined(__i386__) || defined(_M_IX86) || defined(__x86_64) || defined(__x86_64__) || defined(_M_AMD64) || defined(_M_X64)
#define OPENSSL_IA32CAP_P_MAX_INDEXES 10
extern unsigned int OPENSSL_ia32cap_P[];
#endif

uint32_t OPENSSL_rdtsc(void);
size_t OPENSSL_instrument_bus(unsigned int *, size_t);
size_t OPENSSL_instrument_bus2(unsigned int *, size_t, size_t);

#endif
