/* the two OpenSSL functions gost_keywrap.c and gost89.c use */
#include <stddef.h>
static inline int CRYPTO_memcmp(const void *a, const void *b, size_t n) {
    const volatile unsigned char *x = (const volatile unsigned char *)a, *y = (const volatile unsigned char *)b;
    unsigned char d = 0;
    while (n--) d |= *x++ ^ *y++;
    return d;
}
static inline void OPENSSL_cleanse(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}
