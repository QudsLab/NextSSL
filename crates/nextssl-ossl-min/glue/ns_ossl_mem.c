/* NextSSL glue (NOT upstream code, not crypto): OpenSSL's allocation entry points on top of the C library.
 * OpenSSL's own crypto/mem.c needs its error system and secure heap; none of that is part of the minimal build.
 * OPENSSL_cleanse is upstream's (crypto/mem_clr.c). */
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

void *CRYPTO_malloc(size_t num, const char *file, int line)
{
    (void)file;
    (void)line;
    if (num == 0)
        return NULL;
    return malloc(num);
}

void *CRYPTO_zalloc(size_t num, const char *file, int line)
{
    void *p = CRYPTO_malloc(num, file, line);

    if (p != NULL)
        memset(p, 0, num);
    return p;
}

void CRYPTO_free(void *ptr, const char *file, int line)
{
    (void)file;
    (void)line;
    free(ptr);
}

void CRYPTO_clear_free(void *ptr, size_t num, const char *file, int line)
{
    if (ptr == NULL)
        return;
    if (num != 0)
        OPENSSL_cleanse(ptr, num);
    CRYPTO_free(ptr, file, line);
}

/* Same contract as OpenSSL's OPENSSL_strlcpy (crypto/o_str.c): copies at most siz-1 bytes, always NUL-terminates
 * when siz != 0, returns strlen(src). */
size_t OPENSSL_strlcpy(char *dst, const char *src, size_t siz)
{
    size_t l = 0;

    for (; siz > 1 && *src; siz--) {
        *dst++ = *src++;
        l++;
    }
    if (siz != 0)
        *dst = '\0';
    return l + strlen(src);
}

/* A failed upstream assertion is a programming error: stop, never continue. */
void OPENSSL_die(const char *assertion, const char *file, int line)
{
    (void)assertion;
    (void)file;
    (void)line;
    abort();
}
