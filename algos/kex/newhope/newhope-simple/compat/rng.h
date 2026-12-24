/* NextSSL compat: the prototype of the upstream rng.h without its OpenSSL-based generator. */
int randombytes(unsigned char *x, unsigned long long xlen);
