/* gost89.c asks for a random blinding mask; a zero mask gives the same cipher (only the unmasked path) */
#include <string.h>
static inline int RAND_priv_bytes(unsigned char *p, int n) {
    memset(p, 0, (size_t)n);
    return 1;
}
