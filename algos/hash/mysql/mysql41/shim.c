/* NextSSL shim (not crypto, not upstream): the MySQL 4.1+ PASSWORD() hash via MariaDB my_make_scrambled_password()
   ('*' + hex of SHA1(SHA1(password))) and get_salt_from_password() (that hex back to the 20 bytes). The text buffer,
   which my_make_scrambled_password also uses as scratch for hash_stage1, is wiped. */
#include "mariadb.h"
void my_make_scrambled_password(char *to, const char *password, size_t pass_len);
void get_salt_from_password(uint8 *hash_stage2, const char *password);

int shim_digest(const unsigned char *pw, size_t pwlen, unsigned char *out20) {
    char text[SCRAMBLED_PASSWORD_CHAR_LENGTH + 1];
    my_make_scrambled_password(text, (const char *)pw, pwlen);
    text[SCRAMBLED_PASSWORD_CHAR_LENGTH] = 0;
    get_salt_from_password(out20, text);
    { volatile char *v = text; size_t i; for (i = 0; i < sizeof text; i++) v[i] = 0; }
    return 0;
}
