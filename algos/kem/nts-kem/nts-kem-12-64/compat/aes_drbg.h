/* NextSSL compat header (not upstream code): random.c is built with NIST_DRBG_AES so that it does not define randombytes()
 * itself (the stock one reads /dev/urandom). randombytes() is provided by shim.c from the caller's entropy source. */
#ifndef NS_AES_DRBG_H
#define NS_AES_DRBG_H
int randombytes(unsigned char *x, unsigned long long xlen);
void randombytes_init(const unsigned char *entropy_input, const unsigned char *personalization_string, int security_strength);
#endif
