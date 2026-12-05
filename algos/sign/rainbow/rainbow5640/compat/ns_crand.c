/* NextSSL compat (not upstream code): rand() of the reference code, from the caller's entropy through randombytes(). */
#include <stdlib.h>
#include "randombytes.h"

int nextssl_crand(void) {
    unsigned char b[4];
    unsigned int v;
    randombytes(b, 4);
    v = (unsigned int)b[0] | ((unsigned int)b[1] << 8) | ((unsigned int)b[2] << 16) | ((unsigned int)b[3] << 24);
    /* 31 bits on every platform, as glibc rand() (RAND_MAX 2^31-1), which the reference code was written and
     * tested against: it fills whole 32-bit lanes with one rand() each (_mm_set_epi32(rand(), ...)), so the
     * 15-bit RAND_MAX of the Windows CRT left the upper bytes zero and binary-field Rainbow signed wrongly.
     * No caller here divides by RAND_MAX. Same values on Linux, macOS, Windows and wasm. */
    return (int)(v & 0x7FFFFFFFu);
}
