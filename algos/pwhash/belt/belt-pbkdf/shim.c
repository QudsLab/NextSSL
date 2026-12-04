/* Shim (not crypto): bee2 beltPBKDF2 (STB 34.101.45 annex Y / PKCS#5 PBKDF2 with HMAC[belt-hash]); output is 32 bytes.
 * `spec` is unused (one fixed algorithm). Returns 0 = ok, -1 = error. */
#include "bee2/crypto/belt.h"
#include "bee2/core/err.h"

int nextssl__belt_pbkdf__pwhash(const char *spec, size_t iterations, unsigned char *out, size_t outlen, const unsigned char *pw,
                          size_t pwlen, const unsigned char *salt, size_t saltlen) {
    (void)spec;
    if (outlen != 32) return -1;
    return beltPBKDF2(out, pw, pwlen, iterations, salt, saltlen) == ERR_OK ? 0 : -1;
}
