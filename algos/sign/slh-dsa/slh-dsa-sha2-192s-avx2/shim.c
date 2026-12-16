/*
 * NextSSL: sign.c of sphincsplus refers to randombytes() in its entry points that draw their own randomness. NextSSL
 * never calls those (seeds and the hedging randomness come from the caller), so reaching this is a bug: stop.
 */
#include <stdlib.h>

void randombytes(unsigned char *x, unsigned long long xlen);

void randombytes(unsigned char *x, unsigned long long xlen)
{
    (void)x;
    (void)xlen;
    abort();
}
