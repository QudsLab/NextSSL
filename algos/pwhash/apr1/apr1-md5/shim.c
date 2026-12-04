/* NextSSL shim (not crypto): calls apr_md5_encode with the caller's password and salt. */
#include <stddef.h>
#include <string.h>
#include "apu.h"
#include "apr_md5.h"

/* salt: saltlen (0..8) characters; out: receives the whole hash string; returns its length or -1 */
int shim_hash(const unsigned char *password, size_t len, const unsigned char *salt, size_t saltlen, unsigned char *out) {
    char pw[1025], s[9], r[64];
    size_t n;
    if (len > 1024 || saltlen > 8) return -1;
    memcpy(pw, password, len);
    pw[len] = 0;
    memcpy(s, salt, saltlen);
    s[saltlen] = 0;
    memset(r, 0, sizeof r);
    if (apr_md5_encode(pw, s, r, sizeof r) != 0) return -1;
    memset(pw, 0, sizeof pw);
    n = strlen(r);
    if (n != 6 + saltlen + 1 + 22) return -1;
    memcpy(out, r, n);
    return (int)n;
}
