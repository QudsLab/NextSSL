/* NextSSL compat (not upstream code): set_prng_seed() is never called (it asserts after this call); the
 * generator is the caller's entropy. */
#include <stdlib.h>
void randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string, int security_strength) {
    (void)entropy_input;
    (void)personalization_string;
    (void)security_strength;
    abort();
}
