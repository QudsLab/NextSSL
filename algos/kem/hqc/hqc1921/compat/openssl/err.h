/* NextSSL compat (not upstream): stand-in for <openssl/err.h>; see evp.h. */
#ifndef NEXTSSL_COMPAT_OPENSSL_ERR_H
#define NEXTSSL_COMPAT_OPENSSL_ERR_H
#include <stdio.h>
static inline void ERR_print_errors_fp(FILE *fp) { (void)fp; }
#endif
