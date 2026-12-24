/* NextSSL compat (not upstream code): SUPERCOP prototype; implemented by shim.c. */
#ifndef NS_COMPAT_RANDOMBYTES
#define NS_COMPAT_RANDOMBYTES
void randombytes(unsigned char *, unsigned long long);
#endif
