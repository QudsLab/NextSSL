/* NextSSL compat (not upstream): the John the Ripper unicode.h functions the format plugins call. They exist only to
   compile the plugins; the crates run the plugins in single-byte mode and refuse non-ASCII input in Rust, so the
   codepage/UTF-8 paths (set_key_CP / set_key_utf8) are never reached. The ASCII helpers below are exact for ASCII. */
#ifndef NSL_JTR_UNICODE_H
#define NSL_JTR_UNICODE_H
#include "misc.h"
#include "options.h"
#define UNICODE_MS_OLD 1
void nsl_initUnicode(int type);
#define initUnicode nsl_initUnicode
int nsl_enc_uc(UTF8 *dst, int dst_bufsize, const UTF8 *src, int src_len);
int nsl_enc_to_utf16(UTF16 *dst, unsigned int maxdstlen, const UTF8 *src, unsigned int srclen);
int nsl_utf16_uc(UTF16 *dst, unsigned int dst_len, const UTF16 *src, unsigned int src_len);
int nsl_strlen16(const UTF16 *str);
void nsl_enc_strupper(char *s);
int nsl_enc_to_utf16_be(UTF16 *dst, unsigned int maxdstlen, const UTF8 *src, unsigned int srclen);
UTF8 *nsl_utf16_to_enc(const UTF16 *source);
#define enc_uc nsl_enc_uc
#define enc_to_utf16 nsl_enc_to_utf16
#define utf16_uc nsl_utf16_uc
#define strlen16 nsl_strlen16
#define enc_strupper nsl_enc_strupper
#define enc_to_utf16_be nsl_enc_to_utf16_be
#define utf16_to_enc nsl_utf16_to_enc
extern const UTF16 nsl_CP_to_Unicode[0x100];
#define CP_to_Unicode nsl_CP_to_Unicode
int nsl_utf8_to_utf16(UTF16 *dst, unsigned int maxdstlen, const UTF8 *src, unsigned int srclen);
#define utf8_to_utf16 nsl_utf8_to_utf16
#endif
