/* NextSSL adapter (not upstream code): includes the verbatim crypt_blowfish.c to reach its static bcrypt base64
 * decoder, builds a "$2x$" setting with the upstream salt encoder and returns the MCF string and the 23 raw hash bytes.
 * All local buffers are wiped. */
#include "crypt_blowfish.c"

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* key: NUL-terminated password; mcf: 61 bytes (60 + NUL); raw: 23 bytes. Returns 0 on success. */
int ns_bcrypt_2x(const char *key, unsigned int cost, const unsigned char *salt16, char *mcf, unsigned char *raw) {
    char setting[7 + 22 + 1], out[7 + 22 + 31 + 1];
    BF_word words[6];
    int rc = -1;
    memset(setting, 0, sizeof setting);
    memset(out, 0, sizeof out);
    memset(words, 0, sizeof words);
    /* the upstream salt generator only emits $2a$/$2b$/$2y$: generate "$2a$", then select the $2x$ mode */
    if (_crypt_gensalt_blowfish_rn("$2a$", cost, (const char *)salt16, 16, setting, (int)sizeof setting)) {
        setting[2] = 'x';
        if (_crypt_blowfish_rn(key, setting, out, (int)sizeof out) &&
            !BF_decode(words, out + 7 + 22, 23)) {
            memcpy(mcf, out, 60);
            mcf[60] = 0;
            memcpy(raw, words, 23);
            rc = 0;
        }
    }
    ns_wipe(out, sizeof out);
    ns_wipe(words, sizeof words);
    return rc;
}
