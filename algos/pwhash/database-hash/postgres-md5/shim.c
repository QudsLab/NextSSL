/* NextSSL shim (not crypto, not upstream): PostgreSQL pg_md5_encrypt() (src/common/md5_common.c): "md5" + hex(MD5(password ||
   user name)), 35 characters. pg_md5_encrypt takes the password as a C string; the caller guarantees no zero byte. The password
   copy is wiped. */
#include <stdlib.h>
#include <string.h>
#include "postgres_fe.h"
#include "common/md5.h"

static void nsl_wipe(void *p, size_t n) { volatile unsigned char *v = (volatile unsigned char *)p; size_t i; for (i = 0; i < n; i++) v[i] = 0; }

int shim_encrypt(const unsigned char *pw, size_t pwlen, const unsigned char *user, size_t userlen, unsigned char *out35) {
    char buf[MD5_PASSWD_LEN + 1];
    const char *err = NULL;
    char *p;
    int rc = -1;
    p = (char *)malloc(pwlen + 1);
    if (p == NULL) abort();
    if (pwlen) memcpy(p, pw, pwlen);
    p[pwlen] = 0;
    if (strlen(p) == pwlen && pg_md5_encrypt(p, (const char *)user, userlen, buf, &err) && strlen(buf) == MD5_PASSWD_LEN) {
        memcpy(out35, buf, MD5_PASSWD_LEN);
        rc = 0;
    }
    nsl_wipe(p, pwlen + 1);
    free(p);
    nsl_wipe(buf, sizeof buf);
    return rc;
}
