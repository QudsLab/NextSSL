/* NextSSL compat (not upstream code): SUPERCOP prototype; implemented by shim.c. */
#ifndef NS_COMPAT_RANDOMBYTES
#define NS_COMPAT_RANDOMBYTES
#define randombytes nextssl__less_252_192_r2__randombytes
void randombytes(unsigned char *, unsigned long long);
#endif
