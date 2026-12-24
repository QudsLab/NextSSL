/* NextSSL shim (not crypto, not upstream): drives the John the Ripper mssql05 plugin (included so that its static state is
   reachable). One password, one salt: set_salt -> set_key -> crypt_all, then the 20-byte SHA-1(UTF-16LE password || salt)
   is read from crypt_key. The plugin runs in its plain ISO-8859-1 mode (options.target_enc = ENC_RAW); the Rust side only
   passes ASCII. The password copies are wiped. The caller serializes calls (the plugin keeps static state). */
#include "mssql05_fmt_plug.c"
static void nsl_wipe(void *p, size_t n) { volatile unsigned char *v = (volatile unsigned char *)p; size_t i; for (i = 0; i < n; i++) v[i] = 0; }

int shim_digest(const unsigned char *pw, size_t pwlen, const unsigned char *salt, unsigned char *out20) {
    static int inited;
    char key[PLAINTEXT_LENGTH + 1];
    int count = 1;
    if (pwlen > PLAINTEXT_LENGTH) return -1;
    if (pwlen) memcpy(key, pw, pwlen);
    key[pwlen] = 0;
    if (strlen(key) != pwlen) { nsl_wipe(key, sizeof key); return -1; }
    if (!inited) { init(&fmt_mssql05); inited = 1; }
    set_salt((void *)salt);
    set_key(key, 0);
    crypt_all(&count, NULL);
    memcpy(out20, crypt_key, DIGEST_SIZE);
    nsl_wipe(key, sizeof key);
    nsl_wipe(saved_key, PLAINTEXT_LENGTH * 2 + 1 + SALT_SIZE);
    key_length = 0;
    return 0;
}
