/* NextSSL compat (not upstream code): memory, locks, extra data, errors and the random generator of libcrypto: single-threaded use (the adapter serialises calls), randomness from the caller. */
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include "randombytes.h"
void *CRYPTO_malloc(int n, const char *f, int l) { (void)f; (void)l; return n > 0 ? malloc((size_t)n) : NULL; }
void *CRYPTO_realloc(void *p, int n, const char *f, int l) { (void)f; (void)l; return n > 0 ? realloc(p, (size_t)n) : NULL; }
void CRYPTO_free(void *p) { free(p); }
void CRYPTO_free_locked(void *p) { free(p); }
void *CRYPTO_malloc_locked(int n, const char *f, int l) { (void)f; (void)l; return n > 0 ? malloc((size_t)n) : NULL; }
void OPENSSL_cleanse(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}
void OpenSSLDie(const char *f, int l, const char *a) { (void)f; (void)l; (void)a; abort(); }
void CRYPTO_lock(int mode, int type, const char *file, int line) { (void)mode; (void)type; (void)file; (void)line; }
int CRYPTO_add_lock(int *pointer, int amount, int type, const char *file, int line) { (void)type; (void)file; (void)line; return *pointer += amount; }
int CRYPTO_new_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad) { (void)class_index; (void)obj; if (ad != NULL) memset(ad, 0, sizeof *ad); return 1; }
void CRYPTO_free_ex_data(int class_index, void *obj, CRYPTO_EX_DATA *ad) { (void)class_index; (void)obj; (void)ad; }
int CRYPTO_get_ex_new_index(int class_index, long argl, void *argp, CRYPTO_EX_new *n, CRYPTO_EX_dup *d, CRYPTO_EX_free *f) { (void)class_index; (void)argl; (void)argp; (void)n; (void)d; (void)f; return -1; }
int CRYPTO_set_ex_data(CRYPTO_EX_DATA *ad, int idx, void *val) { (void)ad; (void)idx; (void)val; return 0; }
void *CRYPTO_get_ex_data(const CRYPTO_EX_DATA *ad, int idx) { (void)ad; (void)idx; return NULL; }
void CRYPTO_THREADID_current(CRYPTO_THREADID *id) { memset(id, 0, sizeof *id); }
int CRYPTO_THREADID_cmp(const CRYPTO_THREADID *a, const CRYPTO_THREADID *b) { return memcmp(a, b, sizeof *a); }
void CRYPTO_THREADID_cpy(CRYPTO_THREADID *d, const CRYPTO_THREADID *s) { memcpy(d, s, sizeof *d); }
void ERR_put_error(int lib, int func, int reason, const char *file, int line) { (void)lib; (void)func; (void)reason; (void)file; (void)line; }
void ERR_clear_error(void) {}
unsigned long ERR_peek_last_error(void) { return 0; }
int RAND_bytes(unsigned char *buf, int num) { return num >= 0 && randombytes(buf, (unsigned long long)num) == 0 ? 1 : 0; }
int RAND_pseudo_bytes(unsigned char *buf, int num) { return RAND_bytes(buf, num); }
void RAND_add(const void *buf, int num, double entropy) { (void)buf; (void)num; (void)entropy; }
int RAND_status(void) { return 1; }
#include <openssl/rsa.h>
/* OAEP is not part of ronald and rsa_oaep.c is not compiled: the two calls of rsa_eay.c fail. */
int RSA_padding_add_PKCS1_OAEP(unsigned char *to, int tlen, const unsigned char *f, int fl, const unsigned char *p, int pl) { (void)to; (void)tlen; (void)f; (void)fl; (void)p; (void)pl; return 0; }
int RSA_padding_check_PKCS1_OAEP(unsigned char *to, int tlen, const unsigned char *f, int fl, int rsa_len, const unsigned char *p, int pl) { (void)to; (void)tlen; (void)f; (void)fl; (void)rsa_len; (void)p; (void)pl; return -1; }
