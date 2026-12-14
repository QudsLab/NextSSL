/*
 * NextSSL shim (not crypto, not upstream): the libsodium BLAKE2b entry points this crate calls, and the two
 * functions of other libsodium files that the compiled ones refer to. BLAKE2b draws no randomness, so
 * randombytes_buf (used only by utils.c's guarded allocator, never called here) aborts; sodium_misuse aborts as
 * libsodium's does when no handler is set (the glue checks every length first, so it is never reached).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "blake2.h"
#include "runtime.h"

void randombytes_buf(void *const buf, const size_t size)
{
    (void)buf;
    (void)size;
    abort();
}

void sodium_misuse(void)
{
    abort();
}

/* libsodium's sodium_init steps for BLAKE2b: probe the CPU, then pick the compression function. Called once. */
void nextssl_b2b_setup(void)
{
    _sodium_runtime_get_cpu_features();
    blake2b_pick_best_implementation();
}

/* BLAKE2b with a 64-byte digest of in[0..inlen], keyed when keylen > 0 (keylen <= 64). 0 on success. */
int nextssl_b2b(uint8_t out[64], const uint8_t *in, size_t inlen, const uint8_t *key, size_t keylen)
{
    if (keylen > BLAKE2B_KEYBYTES)
        return -1;
    return blake2b(out, in, keylen ? key : NULL, BLAKE2B_OUTBYTES, (uint64_t)inlen, (uint8_t)keylen);
}

/* Which compression function the probe picked: 3 = AVX2, 2 = SSE4.1, 1 = SSSE3, 0 = portable (tests only). */
int nextssl_b2b_level(void)
{
    if (sodium_runtime_has_avx2())
        return 3;
    if (sodium_runtime_has_sse41())
        return 2;
    if (sodium_runtime_has_ssse3())
        return 1;
    return 0;
}
