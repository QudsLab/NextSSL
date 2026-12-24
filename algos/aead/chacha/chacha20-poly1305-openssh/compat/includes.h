/* NextSSL compat (ours, not upstream): stands in for openssh-portable includes.h (config.h, defines.h and the
 * platform headers of the whole program). Only what the ChaCha20-Poly1305 files use. */
#ifndef NEXTSSL_OPENSSH_INCLUDES_H
#define NEXTSSL_OPENSSH_INCLUDES_H

#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32) || defined(__wasm__)
typedef unsigned char u_char;
typedef unsigned int u_int;
#endif

/* OpenBSD's __bounded__ checker attributes: defines.h removes them where the compiler lacks them */
#if defined(_MSC_VER) && !defined(__clang__)
#define __attribute__(x)
#endif

#if defined(_WIN32) || defined(__wasm__)
/* bzero() is BSD/POSIX; openbsd-compat/explicit_bzero.c takes its address */
static void nextssl_bzero(void *p, size_t n) { memset(p, 0, n); }
#define bzero nextssl_bzero
#endif

/* the openbsd-compat helpers the files call (openbsd-compat.h, reached through includes.h in the original) */
void explicit_bzero(void *p, size_t n);
void freezero(void *ptr, size_t sz);
int timingsafe_bcmp(const void *b1, const void *b2, size_t n);

#endif /* NEXTSSL_OPENSSH_INCLUDES_H */
