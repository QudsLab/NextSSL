/* Generated shim (not crypto): builds the upstream settings string with pf_gensalt, runs pufferfish() in raw mode and copies `outlen` bytes. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern char *pf_gensalt(const unsigned char *salt, size_t saltlen, unsigned int t_cost, unsigned int m_cost);
extern void *pufferfish(const char *pass, size_t passlen, char *settings, size_t outlen, int raw);

int nextssl__pufferfish__derive(const void *pw, size_t pwlen, const void *salt, size_t saltlen,
                                uint32_t t_cost, uint32_t m_cost, void *out, size_t outlen) {
    /* pf_gensalt(NULL, ..) would draw its own salt from /dev/urandom: the salt must be the caller's. */
    if (salt == NULL) return -1;
    char *settings = pf_gensalt((const unsigned char *)salt, saltlen, (unsigned int)t_cost, (unsigned int)m_cost);
    if (settings == NULL) return -1;
    unsigned char *raw = (unsigned char *)pufferfish((const char *)pw, pwlen, settings, outlen, 1);
    free(settings);
    if (raw == NULL) return -1;
    memcpy(out, raw, outlen);
    {
        volatile unsigned char *p = raw;
        size_t i;
        for (i = 0; i < outlen; i++) p[i] = 0;
    }
    free(raw);
    return 0;
}
