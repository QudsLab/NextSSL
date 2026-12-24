/* NextSSL shim (not crypto, not upstream): the MySQL 3.23 OLD_PASSWORD hash via MariaDB hash_password(); the two
   31-bit words are written big-endian, i.e. the bytes of the 16-hex-digit string MySQL stores. */
#include "mariadb.h"
void hash_password(ulong *result, const char *password, uint password_len);

int shim_digest(const unsigned char *pw, size_t pwlen, unsigned char *out8) {
    ulong r[2];
    int i;
    if (pwlen > 0xffffffffu) return -1;
    hash_password(r, (const char *)pw, (uint)pwlen);
    for (i = 0; i < 4; i++) {
        out8[i] = (unsigned char)(r[0] >> (24 - 8 * i));
        out8[4 + i] = (unsigned char)(r[1] >> (24 - 8 * i));
    }
    return 0;
}
