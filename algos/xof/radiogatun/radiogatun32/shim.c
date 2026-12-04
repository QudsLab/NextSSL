/* NextSSL shim (not crypto): seeds the upstream generator with the input and writes its words in the byte order of the
 * RadioGatun test vectors (the byte swap of the example program in the same file). */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define main ns_upstream_main
#include "miniBinAPI.c"
#undef main

int shim_squeeze(const unsigned char *in, size_t len, unsigned char *out, size_t outlen) {
    uint32_t belt[40], mill[19], j = 0, phase = 2;
    char dummy = 0;
    char *copy = &dummy;
    size_t i;
    if (len > 0xffffffffu) return -1;
    if (len) {
        copy = (char *)malloc(len);
        if (copy == NULL) return -1;
        memcpy(copy, in, len);
    }
    rg32_seed(mill, belt, copy, (uint32_t)len);
    for (i = 0; i < outlen; i++) {
        if (i % 4 == 0) j = rg32_rand32(mill, belt, &phase);
        out[i] = (unsigned char)(j >> (8 * (i % 4)));
    }
    if (len) {
        memset(copy, 0, len);
        free(copy);
    }
    memset(belt, 0, sizeof belt);
    memset(mill, 0, sizeof mill);
    return 0;
}
