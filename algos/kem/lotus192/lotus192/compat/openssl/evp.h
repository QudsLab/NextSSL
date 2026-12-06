/* NextSSL compat header (not upstream code): the slice of the OpenSSL EVP API that NIST/SUPERCOP reference code calls,
 * mapped onto liboqs' plain C SHA-2, SHA-3/SHAKE and AES (copied verbatim under upstream/liboqs/). No OpenSSL is linked.
 * Digests: the context collects the message and Final hashes it in one call (no partial-state logic here).
 * Ciphers: AES-128/192/256-ECB (encrypt only) and AES-128/192/256-CTR (encrypt = decrypt; 192-CTR is the ECB-192
 * block function over a big-endian 128-bit counter, liboqs has no AES-192 CTR). Anything else (GCM, CBC, ECB
 * decrypt) is deliberately not declared, so code that needs it fails to compile instead of silently misbehaving. */
#ifndef NS_OPENSSL_EVP_H
#define NS_OPENSSL_EVP_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/sha2.h>
#include <oqs/sha3.h>
#include <oqs/aes.h>
#include "ns_ossl_misc.h"

typedef struct ENGINE ENGINE;

/* ---------------------------------------------------------------- digests */
typedef struct { int id; int outlen; } EVP_MD;
enum { NS_MD_SHA256 = 1, NS_MD_SHA384, NS_MD_SHA512, NS_MD_SHA3_256, NS_MD_SHA3_384, NS_MD_SHA3_512, NS_MD_SHAKE128, NS_MD_SHAKE256 };
static const EVP_MD ns_md_tab[] = { {0, 0}, {NS_MD_SHA256, 32}, {NS_MD_SHA384, 48}, {NS_MD_SHA512, 64}, {NS_MD_SHA3_256, 32},
                                    {NS_MD_SHA3_384, 48}, {NS_MD_SHA3_512, 64}, {NS_MD_SHAKE128, 16}, {NS_MD_SHAKE256, 32} };
static inline const EVP_MD *EVP_sha256(void) { return &ns_md_tab[NS_MD_SHA256]; }
static inline const EVP_MD *EVP_sha384(void) { return &ns_md_tab[NS_MD_SHA384]; }
static inline const EVP_MD *EVP_sha512(void) { return &ns_md_tab[NS_MD_SHA512]; }
static inline const EVP_MD *EVP_sha3_256(void) { return &ns_md_tab[NS_MD_SHA3_256]; }
static inline const EVP_MD *EVP_sha3_384(void) { return &ns_md_tab[NS_MD_SHA3_384]; }
static inline const EVP_MD *EVP_sha3_512(void) { return &ns_md_tab[NS_MD_SHA3_512]; }
static inline const EVP_MD *EVP_shake128(void) { return &ns_md_tab[NS_MD_SHAKE128]; }
static inline const EVP_MD *EVP_shake256(void) { return &ns_md_tab[NS_MD_SHAKE256]; }
static inline int EVP_MD_size(const EVP_MD *md) { return md ? md->outlen : -1; }

typedef struct { const EVP_MD *md; unsigned char *buf; size_t len, cap; } EVP_MD_CTX;

static inline EVP_MD_CTX *EVP_MD_CTX_new(void) { return (EVP_MD_CTX *)calloc(1, sizeof(EVP_MD_CTX)); }
static inline EVP_MD_CTX *EVP_MD_CTX_create(void) { return EVP_MD_CTX_new(); }
static inline void ns_md_wipe(EVP_MD_CTX *c) {
    if (c->buf) { memset(c->buf, 0, c->cap); free(c->buf); }
    c->buf = NULL; c->len = 0; c->cap = 0;
}
static inline void EVP_MD_CTX_free(EVP_MD_CTX *c) { if (c) { ns_md_wipe(c); free(c); } }
static inline void EVP_MD_CTX_destroy(EVP_MD_CTX *c) { EVP_MD_CTX_free(c); }
static inline int EVP_MD_CTX_reset(EVP_MD_CTX *c) { if (c) { ns_md_wipe(c); c->md = NULL; } return 1; }
static inline int EVP_DigestInit_ex(EVP_MD_CTX *c, const EVP_MD *md, ENGINE *e) {
    (void)e;
    if (c == NULL || md == NULL || md->id == 0) return 0;
    ns_md_wipe(c); c->md = md; return 1;
}
static inline int EVP_DigestInit(EVP_MD_CTX *c, const EVP_MD *md) { return EVP_DigestInit_ex(c, md, NULL); }
static inline int EVP_DigestUpdate(EVP_MD_CTX *c, const void *d, size_t n) {
    if (c == NULL || c->md == NULL) return 0;
    if (n == 0) return 1;
    if (n > ((size_t)-1) / 2 - c->len) abort();
    if (c->len + n > c->cap) {
        size_t nc = c->cap ? c->cap : 256;
        unsigned char *p;
        while (nc < c->len + n) nc *= 2;
        p = (unsigned char *)malloc(nc);
        if (p == NULL) abort();
        if (c->buf) { memcpy(p, c->buf, c->len); memset(c->buf, 0, c->cap); free(c->buf); }
        c->buf = p; c->cap = nc;
    }
    memcpy(c->buf + c->len, d, n);
    c->len += n;
    return 1;
}
static inline int ns_md_out(EVP_MD_CTX *c, unsigned char *out, size_t outlen) {
    static const unsigned char z = 0;
    const unsigned char *in = c->buf ? c->buf : &z;
    switch (c->md->id) {
    case NS_MD_SHA256: OQS_SHA2_sha256(out, in, c->len); break;
    case NS_MD_SHA384: OQS_SHA2_sha384(out, in, c->len); break;
    case NS_MD_SHA512: OQS_SHA2_sha512(out, in, c->len); break;
    case NS_MD_SHA3_256: OQS_SHA3_sha3_256(out, in, c->len); break;
    case NS_MD_SHA3_384: OQS_SHA3_sha3_384(out, in, c->len); break;
    case NS_MD_SHA3_512: OQS_SHA3_sha3_512(out, in, c->len); break;
    case NS_MD_SHAKE128: OQS_SHA3_shake128(out, outlen, in, c->len); break;
    case NS_MD_SHAKE256: OQS_SHA3_shake256(out, outlen, in, c->len); break;
    default: return 0;
    }
    ns_md_wipe(c);
    return 1;
}
static inline int EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *out, unsigned int *outlen) {
    if (c == NULL || c->md == NULL) return 0;
    if (outlen) *outlen = (unsigned int)c->md->outlen;
    return ns_md_out(c, out, (size_t)c->md->outlen);
}
static inline int EVP_DigestFinal(EVP_MD_CTX *c, unsigned char *out, unsigned int *outlen) { return EVP_DigestFinal_ex(c, out, outlen); }
static inline int EVP_DigestFinalXOF(EVP_MD_CTX *c, unsigned char *out, size_t outlen) {
    if (c == NULL || c->md == NULL || (c->md->id != NS_MD_SHAKE128 && c->md->id != NS_MD_SHAKE256)) return 0;
    return ns_md_out(c, out, outlen);
}
static inline int EVP_Digest(const void *d, size_t n, unsigned char *out, unsigned int *outlen, const EVP_MD *md, ENGINE *e) {
    EVP_MD_CTX c;
    memset(&c, 0, sizeof c);
    return EVP_DigestInit_ex(&c, md, e) && EVP_DigestUpdate(&c, d, n) && EVP_DigestFinal_ex(&c, out, outlen);
}

/* ---------------------------------------------------------------- ciphers */
typedef struct { int mode; int keylen; } EVP_CIPHER;   /* mode 1 = ECB, 2 = CTR */
static const EVP_CIPHER ns_c_tab[] = { {1, 16}, {1, 24}, {1, 32}, {2, 16}, {2, 32}, {2, 24} };
static inline const EVP_CIPHER *EVP_aes_128_ecb(void) { return &ns_c_tab[0]; }
static inline const EVP_CIPHER *EVP_aes_192_ecb(void) { return &ns_c_tab[1]; }
static inline const EVP_CIPHER *EVP_aes_256_ecb(void) { return &ns_c_tab[2]; }
static inline const EVP_CIPHER *EVP_aes_128_ctr(void) { return &ns_c_tab[3]; }
static inline const EVP_CIPHER *EVP_aes_256_ctr(void) { return &ns_c_tab[4]; }
static inline const EVP_CIPHER *EVP_aes_192_ctr(void) { return &ns_c_tab[5]; }

typedef struct {
    const EVP_CIPHER *c;
    unsigned char key[32];
    unsigned char iv[16];
    void *sch;            /* liboqs CTR schedule */
    unsigned long long pos; /* CTR: bytes of keystream already used */
    int enc;
} EVP_CIPHER_CTX;

static inline EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void) { return (EVP_CIPHER_CTX *)calloc(1, sizeof(EVP_CIPHER_CTX)); }
static inline void ns_c_wipe(EVP_CIPHER_CTX *x) {
    if (x->sch) {
        if (x->c && x->c->keylen == 16) OQS_AES128_free_schedule(x->sch); else OQS_AES256_free_schedule(x->sch);
    }
    memset(x, 0, sizeof *x);
}
static inline void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *x) { if (x) { ns_c_wipe(x); free(x); } }
static inline int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX *x) { if (x) ns_c_wipe(x); return 1; }
static inline int EVP_CIPHER_CTX_cleanup(EVP_CIPHER_CTX *x) { return EVP_CIPHER_CTX_reset(x); }
static inline void EVP_CIPHER_CTX_init(EVP_CIPHER_CTX *x) { memset(x, 0, sizeof *x); }
static inline int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *x, int pad) { (void)x; (void)pad; return 1; }
static inline int ns_c_init(EVP_CIPHER_CTX *x, const EVP_CIPHER *c, const unsigned char *key, const unsigned char *iv, int enc) {
    if (x == NULL) return 0;
    if (c != NULL) { ns_c_wipe(x); x->c = c; }
    if (x->c == NULL) return 0;
    x->enc = enc;
    if (key) {
        memcpy(x->key, key, (size_t)x->c->keylen);
        if (x->sch) {
            if (x->c->keylen == 16) OQS_AES128_free_schedule(x->sch); else OQS_AES256_free_schedule(x->sch);
            x->sch = NULL;
        }
        if (x->c->mode == 2 && x->c->keylen != 24) {
            if (x->c->keylen == 16) OQS_AES128_CTR_inc_init(x->key, &x->sch); else OQS_AES256_CTR_inc_init(x->key, &x->sch);
        }
    }
    if (iv) { memcpy(x->iv, iv, 16); x->pos = 0; }
    return 1;
}
static inline int EVP_EncryptInit_ex(EVP_CIPHER_CTX *x, const EVP_CIPHER *c, ENGINE *e, const unsigned char *key, const unsigned char *iv) {
    (void)e; return ns_c_init(x, c, key, iv, 1);
}
static inline int EVP_EncryptInit(EVP_CIPHER_CTX *x, const EVP_CIPHER *c, const unsigned char *key, const unsigned char *iv) {
    return ns_c_init(x, c, key, iv, 1);
}
static inline int ns_c_update(EVP_CIPHER_CTX *x, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    if (x == NULL || x->c == NULL || inl < 0) return 0;
    if (x->c->mode == 1) {
        if (!x->enc || (inl % 16) != 0) return 0;   /* ECB: encrypt only, whole blocks only (padding off) */
        if (x->c->keylen == 16) OQS_AES128_ECB_enc(in, (size_t)inl, x->key, out);
        else if (x->c->keylen == 24) OQS_AES192_ECB_enc(in, (size_t)inl, x->key, out);
        else OQS_AES256_ECB_enc(in, (size_t)inl, x->key, out);
    } else {
        /* Start at the block holding byte pos instead of regenerating the keystream from byte 0 (same output, linear cost). */
        size_t off = (size_t)(x->pos % 16), need = off + (size_t)inl, i;
        unsigned long long blk = x->pos / 16;
        unsigned char *ks;
        if (x->c->keylen == 24) {
            /* AES-192-CTR: keystream block j = AES192_ECB(key, iv + j), the sum a big-endian 128-bit counter. */
            size_t nb = (need + 15) / 16, j;
            unsigned char *ctr = (unsigned char *)malloc(nb ? nb * 16 : 16);
            if (ctr == NULL) abort();
            ks = (unsigned char *)malloc(nb ? nb * 16 : 16);
            if (ks == NULL) abort();
            for (j = 0; j < nb; j++) {
                unsigned long long carry = blk + (unsigned long long)j;
                int k;
                for (k = 15; k >= 0; k--) {
                    carry += x->iv[k];
                    ctr[j * 16 + (size_t)k] = (unsigned char)(carry & 0xff);
                    carry >>= 8;
                }
            }
            OQS_AES192_ECB_enc(ctr, nb * 16, x->key, ks);
            for (i = 0; i < (size_t)inl; i++) out[i] = in[i] ^ ks[off + i];
            memset(ks, 0, nb * 16); free(ks);
            memset(ctr, 0, nb * 16); free(ctr);
            x->pos += (unsigned long long)inl;
            if (outl) *outl = inl;
            return 1;
        }
        if (x->sch == NULL) return 0;
        {
            /* liboqs counts in the IV's last 32 bits (big-endian, mod 2^32): add pos/16 there. */
            unsigned char civ[16];
            unsigned int c32;
            memcpy(civ, x->iv, 16);
            c32 = ((unsigned int)civ[12] << 24 | (unsigned int)civ[13] << 16 | (unsigned int)civ[14] << 8 | civ[15]) +
                  (unsigned int)blk;
            civ[12] = (unsigned char)(c32 >> 24); civ[13] = (unsigned char)(c32 >> 16);
            civ[14] = (unsigned char)(c32 >> 8); civ[15] = (unsigned char)c32;
            ks = (unsigned char *)malloc(need ? need : 1);
            if (ks == NULL) abort();
            if (x->c->keylen == 16) OQS_AES128_CTR_inc_stream_iv(civ, 16, x->sch, ks, need);
            else OQS_AES256_CTR_inc_stream_iv(civ, 16, x->sch, ks, need);
        }
        for (i = 0; i < (size_t)inl; i++) out[i] = in[i] ^ ks[off + i];
        memset(ks, 0, need); free(ks);
        x->pos += (unsigned long long)inl;
    }
    if (outl) *outl = inl;
    return 1;
}
static inline int EVP_EncryptUpdate(EVP_CIPHER_CTX *x, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    return ns_c_update(x, out, outl, in, inl);
}
static inline int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *x, unsigned char *out, int *outl) { (void)x; (void)out; if (outl) *outl = 0; return 1; }
static inline int EVP_EncryptFinal(EVP_CIPHER_CTX *x, unsigned char *out, int *outl) { return EVP_EncryptFinal_ex(x, out, outl); }
/* CTR decryption is the same operation; ECB decryption is not available (liboqs has no AES decrypt). */
static inline int EVP_DecryptInit_ex(EVP_CIPHER_CTX *x, const EVP_CIPHER *c, ENGINE *e, const unsigned char *key, const unsigned char *iv) {
    (void)e;
    if (c != NULL && c->mode != 2) return 0;
    return ns_c_init(x, c, key, iv, 0);
}
static inline int EVP_DecryptUpdate(EVP_CIPHER_CTX *x, unsigned char *out, int *outl, const unsigned char *in, int inl) {
    if (x == NULL || x->c == NULL || x->c->mode != 2) return 0;
    return ns_c_update(x, out, outl, in, inl);
}
static inline int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *x, unsigned char *out, int *outl) { (void)x; (void)out; if (outl) *outl = 0; return 1; }
#endif
