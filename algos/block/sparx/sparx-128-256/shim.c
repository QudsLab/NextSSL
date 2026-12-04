/* Shim (not crypto): selects sparx-128-256, renames the reference test program's main(), includes the verbatim sparx.c and
 * wraps one block. 16-bit words are loaded little endian from the byte arrays. */
#include <stdint.h>
#include <string.h>
#define SPARX_INSTANCE SPARX_128_256
#define main nextssl_sparx_128_256_reference_main
#include "sparx.c"
#undef main

int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *in, unsigned char *out) {
    uint16_t k[2 * K_SIZE]; /* master key: 2*K_SIZE 16-bit words (sparx.c initialize_test_vectors) */
    uint16_t x[2 * N_BRANCHES];
    uint16_t sk[N_BRANCHES * N_STEPS + 1][2 * ROUNDS_PER_STEPS];
    size_t i;
    if (keylen != 4 * K_SIZE) return -1;
    for (i = 0; i < 2 * K_SIZE; i++) k[i] = (uint16_t)(key[2 * i] | (key[2 * i + 1] << 8));
    for (i = 0; i < 2 * N_BRANCHES; i++) x[i] = (uint16_t)(in[2 * i] | (in[2 * i + 1] << 8));
    key_schedule(sk, k);
    if (enc) sparx_encrypt(x, sk); else sparx_decrypt(x, sk);
    for (i = 0; i < 2 * N_BRANCHES; i++) { out[2 * i] = (unsigned char)(x[i] & 0xff); out[2 * i + 1] = (unsigned char)(x[i] >> 8); }
    memset(k, 0, sizeof k);
    memset(sk, 0, sizeof sk);
    memset(x, 0, sizeof x);
    return 0;
}
