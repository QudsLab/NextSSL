/* NextSSL shim (not crypto): the upstream file is included so that its static salt encoder can be called. */
#include <stddef.h>
#include <string.h>
#include "crypt_private.c"

/* salt: 6 raw bytes, written as the 8 salt characters of the hash string; out: 34 characters. The password must not hold
 * a zero byte (checked by the caller). */
int shim_hash(const unsigned char *password, size_t len, const unsigned char *salt, int cost, unsigned char *out) {
    char setting[13];
    char pw[1025];
    char *r;
    unsigned char raw[6];
    int rc = -1;
    if (len > 1024 || cost < 7 || cost > 30) return -1;
    memcpy(raw, salt, 6);
    memcpy(setting, "$P$", 3);
    setting[3] = itoa64[cost];
    encode64(setting + 4, raw, 6);
    setting[12] = 0;
    memcpy(pw, password, len);
    pw[len] = 0;
    r = crypt_private(pw, setting);
    if (r[0] == '$' && strlen(r) == 34) {
        memcpy(out, r, 34);
        rc = 0;
    }
    memset(pw, 0, sizeof pw);
    return rc;
}

/* recomputes the hash for the setting of `expected` (34 characters); out: 34 characters */
int shim_rehash(const unsigned char *password, size_t len, const unsigned char *expected, unsigned char *out) {
    char setting[35];
    char pw[1025];
    char *r;
    int rc = -1;
    if (len > 1024) return -1;
    memcpy(setting, expected, 34);
    setting[34] = 0;
    memcpy(pw, password, len);
    pw[len] = 0;
    r = crypt_private(pw, setting);
    if (r[0] == '$' && strlen(r) == 34) {
        memcpy(out, r, 34);
        rc = 0;
    }
    memset(pw, 0, sizeof pw);
    return rc;
}

/* cost of a hash string: position of its fourth character in the upstream alphabet, or -1 */
int shim_cost(const unsigned char *hash) {
    const char *p = hash[3] ? strchr(itoa64, hash[3]) : NULL;
    return p ? (int)(p - itoa64) : -1;
}
