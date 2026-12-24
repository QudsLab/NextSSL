/* NextSSL shim (not crypto, not upstream): drives the John the Ripper mssql (SQL Server 2000 upper-case half) plugin, included
   so that its static state is reachable: set_salt -> set_key (upper-cases, widens to UTF-16LE) -> crypt_all, then the 20-byte
   SHA-1(UTF-16LE upper-case password || salt) is read from crypt_key. The Rust side only passes ASCII. The caller serializes
   calls (the plugin keeps static state). */
#include "mssql-old_fmt_plug.c"
static void nsl_wipe(void *p, size_t n) { volatile unsigned char *v = (volatile unsigned char *)p; size_t i; for (i = 0; i < n; i++) v[i] = 0; }

int shim_upper(const unsigned char *pw, size_t pwlen, const unsigned char *salt, unsigned char *out20) {
    static int inited;
    char key[PLAINTEXT_LENGTH + 1];
    int count = 1;
    if (pwlen > PLAINTEXT_LENGTH) return -1;
    if (pwlen) memcpy(key, pw, pwlen);
    key[pwlen] = 0;
    if (strlen(key) != pwlen) { nsl_wipe(key, sizeof key); return -1; }
    if (!inited) { init(&fmt_mssql); inited = 1; }
    set_salt((void *)salt);
    set_key(key, 0);
    crypt_all(&count, NULL);
    memcpy(out20, crypt_key, DIGEST_SIZE);
    nsl_wipe(key, sizeof key);
    nsl_wipe(saved_key, sizeof saved_key);
    key_length = 0;
    return 0;
}
