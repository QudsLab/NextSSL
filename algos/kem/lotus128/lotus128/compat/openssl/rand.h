/* NextSSL compat header (not upstream code): RAND_bytes is the caller's entropy source (shim.c randombytes). */
#ifndef NS_OPENSSL_RAND_H
#define NS_OPENSSL_RAND_H
int randombytes(unsigned char *, unsigned long long);
static inline int RAND_bytes(unsigned char *b, int n) { return n >= 0 && randombytes(b, (unsigned long long)n) == 0; }
#endif
