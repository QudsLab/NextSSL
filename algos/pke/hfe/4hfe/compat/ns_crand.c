/* NextSSL compat (not upstream code): rand() of the reference code, from the caller's entropy through randombytes(). */
#include <stdlib.h>
#include "randombytes.h"

int nextssl_crand(void) {
    unsigned char b[4];
    unsigned int v;
    randombytes(b, 4);
    v = (unsigned int)b[0] | ((unsigned int)b[1] << 8) | ((unsigned int)b[2] << 16) | ((unsigned int)b[3] << 24);
    return (int)(v & (unsigned int)RAND_MAX);
}
