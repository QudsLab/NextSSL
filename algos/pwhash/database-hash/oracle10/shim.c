/* NextSSL shim (not crypto, not upstream): drives the John the Ripper oracle plugin (included so that its static state is
   reachable). The salt is the user name: it is put into the plugin's `O$USER#HASH` ciphertext form and run through the
   plugin's own get_salt(), then set_salt -> oracle_set_key -> crypt_all; the 8-byte DES result is read from crypt_key[0].
   ASCII only (checked by the caller; the plugin's case mapping is replaced by an ASCII one in compat/). The password
   copies are wiped. The caller serializes calls (the plugin keeps static state). */
#include "oracle_fmt_plug.c"
static void nsl_wipe(void *p, size_t n) { volatile unsigned char *v = (volatile unsigned char *)p; size_t i; for (i = 0; i < n; i++) v[i] = 0; }

int shim_digest(const unsigned char *pw, size_t pwlen, const unsigned char *user, size_t userlen, unsigned char *out8) {
    static int inited;
    char key[PLAINTEXT_LENGTH + 1];
    char ct[FORMAT_TAG_LEN + MAX_USERNAME_LEN + 1 + CIPHERTEXT_LENGTH + 1];
    int count = 1;
    size_t i;
    if (pwlen > PLAINTEXT_LENGTH || userlen < 1 || userlen > MAX_USERNAME_LEN) return -1;
    for (i = 0; i < pwlen; i++) if (pw[i] == 0 || pw[i] >= 0x80) return -1;
    for (i = 0; i < userlen; i++) if (user[i] == 0 || user[i] >= 0x80) return -1;
    if (pwlen) memcpy(key, pw, pwlen);
    key[pwlen] = 0;
    memcpy(ct, FORMAT_TAG, FORMAT_TAG_LEN);
    memcpy(ct + FORMAT_TAG_LEN, user, userlen);
    ct[FORMAT_TAG_LEN + userlen] = '#';
    memset(ct + FORMAT_TAG_LEN + userlen + 1, '0', CIPHERTEXT_LENGTH);
    ct[FORMAT_TAG_LEN + userlen + 1 + CIPHERTEXT_LENGTH] = 0;
    if (!inited) { init(&fmt_oracle); inited = 1; }
    set_salt(get_salt(ct));
    oracle_set_key(key, 0);
    crypt_all(&count, NULL);
    memcpy(out8, crypt_key[0], 8);
    nsl_wipe(key, sizeof key);
    nsl_wipe(cur_key[0], sizeof cur_key[0]);
    nsl_wipe(plain_key[0], sizeof plain_key[0]);
    key_length[0] = 0;
    return 0;
}
