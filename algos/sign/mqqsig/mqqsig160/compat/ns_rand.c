/* NextSSL (not upstream code): the upstream draws its key material from libc rand() seeded with time().
 * Every call is answered from the caller's entropy source instead. After an entropy failure the shim has
 * set its sticky failure flag; a counter sequence is returned so the retry loops still terminate and the
 * result is discarded with an error. */
#include "randombytes.h"
int ns_rand(void) {
    static unsigned int dead;
    unsigned char b[4];
    if (randombytes(b, 4) != 0) {
        dead += 0x9E3779B9u;
        return (int)((dead ^ (dead >> 15)) & 0x7fffffffu);
    }
    return (int)(((unsigned)b[0] | (unsigned)b[1] << 8 | (unsigned)b[2] << 16 | (unsigned)b[3] << 24) & 0x7fffffffu);
}
