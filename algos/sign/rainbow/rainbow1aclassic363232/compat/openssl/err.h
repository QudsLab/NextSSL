/* NextSSL compat header (not upstream code): rng.c prints OpenSSL's error queue before abort(); there is none here. */
#ifndef NS_OPENSSL_ERR_H
#define NS_OPENSSL_ERR_H
#include <stdio.h>
static inline void ERR_print_errors_fp(FILE *f) { fputs("AES error\n", f); }
#endif
