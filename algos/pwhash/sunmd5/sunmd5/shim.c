/* Generated shim (not crypto): calls libxcrypt's crypt_sunmd5_rn with a stack scratch area and reports 0 on success.
 * `setting` is NUL-terminated. The scratch (MD5 context and digest) is wiped before returning. */
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern void crypt_sunmd5_rn(const char *phrase, size_t phr_size, const char *setting, size_t set_size, uint8_t *output,
                            size_t out_size, void *scratch, size_t scr_size);

int nextssl__sunmd5__derive(const void *pw, size_t pwlen, const char *setting, uint8_t *out, size_t outlen) {
    union {
        uint64_t align;
        unsigned char b[512];
    } scratch;
    volatile unsigned char *w = scratch.b;
    size_t i;
    int rc;
    memset(&scratch, 0, sizeof scratch);
    memset(out, 0, outlen);
    errno = 0;
    crypt_sunmd5_rn((const char *)pw, pwlen, setting, strlen(setting), out, outlen, scratch.b, sizeof scratch.b);
    rc = (errno != 0 || out[0] == 0) ? -1 : 0;
    for (i = 0; i < sizeof scratch.b; i++) w[i] = 0;
    return rc;
}
