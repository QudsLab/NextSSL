/* NextSSL compat (not upstream code): SUPERCOP's randombytes, the caller's entropy (shim.c). */
#ifndef NS_RB
#define NS_RB
#ifdef __cplusplus
extern "C" {
#endif
void randombytes(unsigned char *, unsigned long long);
#ifdef __cplusplus
}
#endif
#endif
