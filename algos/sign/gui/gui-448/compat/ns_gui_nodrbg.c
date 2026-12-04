/* NextSSL (not upstream code): randombytes_init belongs to the uncompiled NIST rng.c. Only prng_seed() calls it and
 * the NIST sign API never calls prng_seed(); it does nothing (all randomness is the caller's). */
void randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string, int security_strength) {
    (void)entropy_input;
    (void)personalization_string;
    (void)security_strength;
}
