/* NextSSL compat (not upstream, not crypto): the support code the John the Ripper format plugins link against
   (misc.c / memory.c / formats.c / unicode.c in JtR). Scalar, single-byte (ASCII) only; see unicode.h. Allocation failure aborts. */
#include "misc.h"
#include "options.h"
#include "unicode.h"
#include "params.h"
#include "formats.h"

const char nsl_atoi16[0x100] = {
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F,
    0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F
};

struct nsl_options_main nsl_options = { ENC_RAW, ENC_RAW };
const UTF16 nsl_CP_to_Unicode[0x100] = { 0 };
int fmt_raw_len = 0;

char *nsl_strnzcpy(char *dst, const char *src, size_t size) {
    size_t i;
    if (size == 0) return dst;
    for (i = 0; i + 1 < size && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
    return dst;
}
/* Copies at most size-1 bytes, NUL-terminates, returns the number of bytes copied. */
int nsl_strnzcpyn(char *dst, const char *src, int size) {
    if (size <= 0) return 0;
    nsl_strnzcpy(dst, src, (size_t)size);
    return (int)strlen(dst);
}
char *nsl_strlwr(char *s) {
    char *p;
    for (p = s; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 'a' - 'A';
    return s;
}
char *nsl_strupr(char *s) {
    char *p;
    for (p = s; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 'a' - 'A';
    return s;
}
int nsl_ishex(const char *q) {
    const char *p = q;
    if (*p == 0) return 0;
    while (*p) {
        if (nsl_atoi16[ARCH_INDEX(*p)] == 0x7F) return 0;
        p++;
    }
    return 1;
}
void *nsl_mem_alloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) abort();
    return p;
}
void *nsl_mem_calloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) abort();
    return p;
}
void *nsl_mem_alloc_tiny(size_t n, size_t align) {
    (void)align;
    return nsl_mem_calloc(1, n);
}
char *nsl_str_alloc_copy(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)nsl_mem_alloc(n);
    memcpy(p, s, n);
    return p;
}

void nsl_initUnicode(int type) { (void)type; }
static int ascii_only(const UTF8 *s, int n) {
    int i;
    for (i = 0; i < n; i++) if (s[i] >= 0x80) return 0;
    return 1;
}
/* Upper-cases ASCII into dst (NUL-terminated). Returns the length, or its negative when dst was too small (truncated). */
int nsl_enc_uc(UTF8 *dst, int dst_bufsize, const UTF8 *src, int src_len) {
    int i, n = src_len, trunc = 0;
    if (dst_bufsize <= 0 || !ascii_only(src, src_len)) abort();
    if (n > dst_bufsize - 1) { n = dst_bufsize - 1; trunc = 1; }
    for (i = 0; i < n; i++) dst[i] = (src[i] >= 'a' && src[i] <= 'z') ? (UTF8)(src[i] - 32) : src[i];
    dst[n] = 0;
    return trunc ? -n : n;
}
void nsl_enc_strupper(char *s) {
    nsl_strupr(s);
}
/* ASCII to UTF-16 (host order, NUL-terminated). Returns the number of characters, or its negative when truncated. */
int nsl_enc_to_utf16(UTF16 *dst, unsigned int maxdstlen, const UTF8 *src, unsigned int srclen) {
    unsigned int i, n = srclen, trunc = 0;
    if (!ascii_only(src, (int)srclen)) abort();
    if (n > maxdstlen) { n = maxdstlen; trunc = 1; }
    for (i = 0; i < n; i++) dst[i] = src[i];
    dst[n] = 0;
    return trunc ? -(int)n : (int)n;
}
/* Like enc_to_utf16, each unit stored big-endian (high byte in the low byte of the host unit). */
int nsl_enc_to_utf16_be(UTF16 *dst, unsigned int maxdstlen, const UTF8 *src, unsigned int srclen) {
    unsigned int i, n = srclen, trunc = 0;
    if (!ascii_only(src, (int)srclen)) abort();
    if (n > maxdstlen) { n = maxdstlen; trunc = 1; }
    for (i = 0; i < n; i++)
#if ARCH_LITTLE_ENDIAN
        dst[i] = (UTF16)(src[i] << 8);
#else
        dst[i] = (UTF16)src[i];
#endif
    dst[n] = 0;
    return trunc ? -(int)n : (int)n;
}
/* Narrows to the low byte of each unit (ISO-8859-1), into a static buffer; only used by get_key(), which the crates never call. */
UTF8 *nsl_utf16_to_enc(const UTF16 *source) {
    static UTF8 out[0x400];
    unsigned int i;
    for (i = 0; source[i] && i + 1 < sizeof out; i++) out[i] = (UTF8)source[i];
    out[i] = 0;
    return out;
}
int nsl_utf16_uc(UTF16 *dst, unsigned int dst_len, const UTF16 *src, unsigned int src_len) {
    unsigned int i, n = src_len, trunc = 0;
    if (n > dst_len) { n = dst_len; trunc = 1; }
    for (i = 0; i < n; i++) {
        if (src[i] >= 0x80) abort();
        dst[i] = (src[i] >= 'a' && src[i] <= 'z') ? (UTF16)(src[i] - 32) : src[i];
    }
    dst[n] = 0;
    return trunc ? -(int)n : (int)n;
}
int nsl_strlen16(const UTF16 *str) {
    int n = 0;
    while (str[n]) n++;
    return n;
}
/* Only reached when options.target_enc is UTF-8, which this build never sets. */
int nsl_utf8_to_utf16(UTF16 *dst, unsigned int maxdstlen, const UTF8 *src, unsigned int srclen) {
    (void)dst; (void)maxdstlen; (void)src; (void)srclen;
    abort();
}

void fmt_default_done(void) {}
void fmt_default_reset(struct db_main *db) { (void)db; }
char *fmt_default_prepare(char *fields[10], struct fmt_main *self) { (void)self; return fields[1]; }
char *fmt_default_source(char *source, void *binary) { (void)binary; return source; }
void fmt_default_clear_keys(void) {}
int fmt_default_binary_hash_0(void *binary) { return *(uint32_t *)binary & PH_MASK_0; }
int fmt_default_binary_hash_1(void *binary) { return *(uint32_t *)binary & PH_MASK_1; }
int fmt_default_binary_hash_2(void *binary) { return *(uint32_t *)binary & PH_MASK_2; }
int fmt_default_binary_hash_3(void *binary) { return *(uint32_t *)binary & PH_MASK_3; }
int fmt_default_binary_hash_4(void *binary) { return *(uint32_t *)binary & PH_MASK_4; }
int fmt_default_binary_hash_5(void *binary) { return *(uint32_t *)binary & PH_MASK_5; }
int fmt_default_binary_hash_6(void *binary) { return *(uint32_t *)binary & PH_MASK_6; }
