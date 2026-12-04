/* NextSSL compat (not upstream code): errors are reported by return values only. */
#ifndef NS_OSSL_ERR
#define NS_OSSL_ERR
#define BNerr(f, r) ((void)0)
#endif
