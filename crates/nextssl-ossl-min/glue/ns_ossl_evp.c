/* NextSSL glue (NOT upstream code): the EVP calls that legacy NIST / SUPERCOP / CAESAR code uses, routed onto the
 * verbatim OpenSSL files in upstream/.
 *
 * This file contains NO cipher, hash or MAC arithmetic. Every transformation is a call into upstream:
 *   MD5 / SHA-1 / SHA-2     MD5_*, SHA1_*, SHA224_* ... SHA512_*   (crypto/md5, crypto/sha)
 *   SHA-3 / SHAKE           ossl_sha3_init / ossl_keccak_init / _absorb / _final / _squeeze   (crypto/sha/sha3.c)
 *   AES block               AES_set_*_key, AES_encrypt, AES_decrypt   (crypto/aes/aes_core.c)
 *   CBC / CTR / GCM         CRYPTO_cbc128_*, CRYPTO_ctr128_encrypt, CRYPTO_gcm128_*   (crypto/modes)
 *   HMAC                    HMAC_CTX_* (crypto/hmac/hmac.c), reached through EVP_Q_mac below
 * What lives here is bookkeeping only: which algorithm a context holds, the partial-block buffer, PKCS#7 padding
 * (as in OpenSSL's evp_enc.c) and the GCM tag handshake. Anything unsupported returns failure (0 / NULL); nothing
 * falls back to another algorithm and nothing is truncated. */
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include <openssl/modes.h>
#include <openssl/sha.h>

#include "internal/sha3.h"
#include "crypto/modes.h"

/* ====================================================================== digests */

enum { K_MD5 = 1, K_SHA1, K_SHA224, K_SHA256, K_SHA384, K_SHA512, K_SHA3, K_SHAKE };

/* LAYOUT COMPATIBILITY (qruov mgf.c): some upstream code declares OpenSSL 3.1's private `struct evp_md_st` /
 * `struct evp_md_ctx_st` itself and reads them. The leading members below are that struct's members, in order,
 * through `prov` (copied from openssl-3.1.0 crypto/evp/evp_local.h); `prov` stays NULL, so such code takes the
 * legacy (md_ctrl / final / md_data) path. NextSSL's own members follow. */
struct evp_md_st {
    int type;
    int pkey_type;
    int md_size;
    unsigned long flags;
    int origin;
    int (*init)(EVP_MD_CTX *ctx);
    int (*update)(EVP_MD_CTX *ctx, const void *data, size_t count);
    int (*final)(EVP_MD_CTX *ctx, unsigned char *md);
    int (*copy)(EVP_MD_CTX *to, const EVP_MD_CTX *from);
    int (*cleanup)(EVP_MD_CTX *ctx);
    int block_size;
    int ctx_size; /* how big does the ctx->md_data need to be */
    int (*md_ctrl)(EVP_MD_CTX *ctx, int cmd, int p1, void *p2);
    int name_id;
    char *type_name;
    const char *description;
    void *prov; /* OSSL_PROVIDER *: always NULL here */
    /* NextSSL members */
    const char *name;
    int kind;
    int size;  /* output bytes; 0 = no default length (SHAKE) */
    int block; /* block / sponge rate in bytes */
    int bits;  /* SHA-3 / SHAKE security parameter */
    int xof;
};

/* the 3.1 KECCAK1600_CTX that such code reads through md_data (internal/sha3.h of 3.1 minus `meth`; the mirror of
 * the 4.0 state in the context, refreshed whenever the XOF is finalised) */
typedef struct {
    uint64_t A[5][5];
    size_t block_size;
    size_t md_size;
    size_t num;
    unsigned char buf[KECCAK1600_WIDTH / 8 - 32];
    unsigned char pad;
} NS_KECCAK31;

static int ns_xof_ctrl(EVP_MD_CTX *ctx, int cmd, int p1, void *p2);
static int ns_xof_final(EVP_MD_CTX *ctx, unsigned char *md);

static const EVP_MD md_tab[] = {
    { .name = "MD5", .kind = K_MD5, .size = 16, .block = 64, .bits = 0, .xof = 0 },
    { .name = "SHA1", .kind = K_SHA1, .size = 20, .block = 64, .bits = 0, .xof = 0 },
    { .name = "SHA2-224", .kind = K_SHA224, .size = 28, .block = 64, .bits = 0, .xof = 0 },
    { .name = "SHA2-256", .kind = K_SHA256, .size = 32, .block = 64, .bits = 0, .xof = 0 },
    { .name = "SHA2-384", .kind = K_SHA384, .size = 48, .block = 128, .bits = 0, .xof = 0 },
    { .name = "SHA2-512", .kind = K_SHA512, .size = 64, .block = 128, .bits = 0, .xof = 0 },
    { .name = "SHA3-224", .kind = K_SHA3, .size = 28, .block = 144, .bits = 224, .xof = 0 },
    { .name = "SHA3-256", .kind = K_SHA3, .size = 32, .block = 136, .bits = 256, .xof = 0 },
    { .name = "SHA3-384", .kind = K_SHA3, .size = 48, .block = 104, .bits = 384, .xof = 0 },
    { .name = "SHA3-512", .kind = K_SHA3, .size = 64, .block = 72, .bits = 512, .xof = 0 },
    { .name = "SHAKE-128", .kind = K_SHAKE, .size = 0, .block = 168, .bits = 128, .xof = 1, .flags = 0x2 /* EVP_MD_FLAG_XOF */, .md_ctrl = ns_xof_ctrl, .final = ns_xof_final, .ctx_size = (int)sizeof(NS_KECCAK31) },
    { .name = "SHAKE-256", .kind = K_SHAKE, .size = 0, .block = 136, .bits = 256, .xof = 1, .flags = 0x2 /* EVP_MD_FLAG_XOF */, .md_ctrl = ns_xof_ctrl, .final = ns_xof_final, .ctx_size = (int)sizeof(NS_KECCAK31) },
};
#define MD_N ((int)(sizeof(md_tab) / sizeof(md_tab[0])))

const EVP_MD *EVP_md5(void) { return &md_tab[0]; }
const EVP_MD *EVP_sha1(void) { return &md_tab[1]; }
const EVP_MD *EVP_sha224(void) { return &md_tab[2]; }
const EVP_MD *EVP_sha256(void) { return &md_tab[3]; }
const EVP_MD *EVP_sha384(void) { return &md_tab[4]; }
const EVP_MD *EVP_sha512(void) { return &md_tab[5]; }
const EVP_MD *EVP_sha3_224(void) { return &md_tab[6]; }
const EVP_MD *EVP_sha3_256(void) { return &md_tab[7]; }
const EVP_MD *EVP_sha3_384(void) { return &md_tab[8]; }
const EVP_MD *EVP_sha3_512(void) { return &md_tab[9]; }
const EVP_MD *EVP_shake128(void) { return &md_tab[10]; }
const EVP_MD *EVP_shake256(void) { return &md_tab[11]; }

const char *EVP_MD_get0_name(const EVP_MD *md) { return md ? md->name : NULL; }
int EVP_MD_get_size(const EVP_MD *md) { return md ? md->size : -1; }
int EVP_MD_get_block_size(const EVP_MD *md) { return md ? md->block : -1; }
int EVP_MD_xof(const EVP_MD *md) { return md ? md->xof : 0; }

/* OpenSSL 3 also accepts the short names "SHA224" ... "SHA512" for "SHA2-224" ... "SHA2-512" */
static const struct { const char *alias; int idx; } md_alias[] = {
    { "SHA224", 2 }, { "SHA256", 3 }, { "SHA384", 4 }, { "SHA512", 5 }, { "SHA-224", 2 }, { "SHA-256", 3 },
    { "SHA-384", 4 }, { "SHA-512", 5 },
};

static const EVP_MD *md_by_name(const char *name)
{
    int i;

    if (name == NULL)
        return NULL;
    for (i = 0; i < MD_N; i++)
        if (strcmp(md_tab[i].name, name) == 0)
            return &md_tab[i];
    for (i = 0; i < (int)(sizeof(md_alias) / sizeof(md_alias[0])); i++)
        if (strcmp(md_alias[i].alias, name) == 0)
            return &md_tab[md_alias[i].idx];
    return NULL;
}

static PROV_SHA3_METHOD sha3_meth = { ossl_sha3_absorb_default, ossl_sha3_final_default, NULL };
static PROV_SHA3_METHOD shake_meth = { ossl_sha3_absorb_default, ossl_sha3_final_default,
    ossl_shake_squeeze_default };

enum { ST_ABSORB = 0, ST_FINAL = 1, ST_SQUEEZE = 2 };

struct evp_md_ctx_st {
    const EVP_MD *reqdigest; /* openssl-3.1.0 evp_local.h order through fetched_digest, then NextSSL members */
    const EVP_MD *digest;
    ENGINE *engine;
    unsigned long flags;
    void *md_data; /* points at shadow (3.1 KECCAK1600_CTX layout) */
    void *pctx;
    int (*update)(EVP_MD_CTX *ctx, const void *data, size_t count);
    void *algctx;
    EVP_MD *fetched_digest;
    int state;
    NS_KECCAK31 shadow;
    union {
        MD5_CTX m5;
        SHA_CTX s1;
        SHA256_CTX s256;
        SHA512_CTX s512;
        KECCAK1600_CTX k;
    } u;
};

static void ns_md_fix(EVP_MD_CTX *ctx)
{
    ctx->md_data = &ctx->shadow;
}

/* legacy XOF control: only EVP_MD_CTRL_XOF_LEN (0x3), as OpenSSL's m_sha3 shake_ctrl */
static int ns_xof_ctrl(EVP_MD_CTX *ctx, int cmd, int p1, void *p2)
{
    (void)p2;
    if (cmd != 0x3 || p1 < 0)
        return 0;
    ctx->shadow.md_size = (size_t)p1;
    return 1;
}

/* legacy final of a XOF: squeeze shadow.md_size bytes, then publish the sponge state in the 3.1-layout mirror so that
 * callers can keep squeezing with SHA3_squeeze(kctx->A, ...) */
static int ns_xof_final(EVP_MD_CTX *ctx, unsigned char *md)
{
    int ok = ossl_sha3_final(&ctx->u.k, md, ctx->shadow.md_size);

    memcpy(ctx->shadow.A, ctx->u.k.A, sizeof(ctx->shadow.A));
    ctx->shadow.block_size = ctx->u.k.block_size;
    return ok;
}

EVP_MD_CTX *EVP_MD_CTX_new(void)
{
    EVP_MD_CTX *c = (EVP_MD_CTX *)OPENSSL_zalloc(sizeof(EVP_MD_CTX));

    if (c != NULL)
        ns_md_fix(c);
    return c;
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx)
{
    if (ctx == NULL)
        return;
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

int EVP_MD_CTX_reset(EVP_MD_CTX *ctx)
{
    if (ctx == NULL)
        return 0;
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    ns_md_fix(ctx);
    return 1;
}

int EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in)
{
    if (out == NULL || in == NULL || in->digest == NULL)
        return 0;
    memcpy(out, in, sizeof(*out));
    ns_md_fix(out);
    return 1;
}

int EVP_MD_CTX_copy(EVP_MD_CTX *out, const EVP_MD_CTX *in)
{
    return EVP_MD_CTX_copy_ex(out, in);
}

EVP_MD_CTX *EVP_MD_CTX_dup(const EVP_MD_CTX *in)
{
    EVP_MD_CTX *c;

    if (in == NULL)
        return NULL;
    c = EVP_MD_CTX_new();
    if (c == NULL)
        return NULL;
    if (!EVP_MD_CTX_copy_ex(c, in)) {
        EVP_MD_CTX_free(c);
        return NULL;
    }
    return c;
}

void EVP_MD_CTX_set_flags(EVP_MD_CTX *ctx, int flags)
{
    if (ctx != NULL)
        ctx->flags |= flags;
}

const EVP_MD *EVP_MD_CTX_get0_md(const EVP_MD_CTX *ctx)
{
    return ctx ? ctx->digest : NULL;
}

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl)
{
    int ok = 0;

    if (ctx == NULL || impl != NULL)
        return 0;
    if (type == NULL)
        type = ctx->digest;
    if (type == NULL)
        return 0;
    ctx->digest = type;
    ctx->state = ST_ABSORB;
    ns_md_fix(ctx);
    ctx->shadow.md_size = 0;
    switch (type->kind) {
    case K_MD5:
        ok = MD5_Init(&ctx->u.m5);
        break;
    case K_SHA1:
        ok = SHA1_Init(&ctx->u.s1);
        break;
    case K_SHA224:
        ok = SHA224_Init(&ctx->u.s256);
        break;
    case K_SHA256:
        ok = SHA256_Init(&ctx->u.s256);
        break;
    case K_SHA384:
        ok = SHA384_Init(&ctx->u.s512);
        break;
    case K_SHA512:
        ok = SHA512_Init(&ctx->u.s512);
        break;
    case K_SHA3:
        ok = ossl_sha3_init(&ctx->u.k, 0x06, (size_t)type->bits);
        if (ok)
            ctx->u.k.meth = sha3_meth;
        break;
    case K_SHAKE:
        ok = ossl_keccak_init(&ctx->u.k, 0x1f, (size_t)type->bits, 0);
        if (ok)
            ctx->u.k.meth = shake_meth;
        break;
    default:
        ok = 0;
    }
    return ok == 1;
}

int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *type, const OSSL_PARAM *params)
{
    if (params != NULL)
        return 0; /* no OSSL_PARAM support: refuse instead of ignoring */
    return EVP_DigestInit_ex(ctx, type, NULL);
}

int EVP_DigestInit(EVP_MD_CTX *ctx, const EVP_MD *type)
{
    return EVP_DigestInit_ex(ctx, type, NULL);
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt)
{
    if (ctx == NULL || ctx->digest == NULL || ctx->state != ST_ABSORB)
        return 0;
    if (cnt == 0)
        return 1;
    if (d == NULL)
        return 0;
    switch (ctx->digest->kind) {
    case K_MD5:
        return MD5_Update(&ctx->u.m5, d, cnt);
    case K_SHA1:
        return SHA1_Update(&ctx->u.s1, d, cnt);
    case K_SHA224:
    case K_SHA256:
        return ctx->digest->kind == K_SHA224 ? SHA224_Update(&ctx->u.s256, d, cnt) : SHA256_Update(&ctx->u.s256, d, cnt);
    case K_SHA384:
        return SHA384_Update(&ctx->u.s512, d, cnt);
    case K_SHA512:
        return SHA512_Update(&ctx->u.s512, d, cnt);
    case K_SHA3:
    case K_SHAKE:
        return ossl_sha3_absorb(&ctx->u.k, (const unsigned char *)d, cnt);
    default:
        return 0;
    }
}

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s)
{
    int ok;

    if (ctx == NULL || ctx->digest == NULL || md == NULL || ctx->state != ST_ABSORB)
        return 0;
    if (ctx->digest->size <= 0)
        return 0; /* XOF without default length: use EVP_DigestFinalXOF */
    switch (ctx->digest->kind) {
    case K_MD5:
        ok = MD5_Final(md, &ctx->u.m5);
        break;
    case K_SHA1:
        ok = SHA1_Final(md, &ctx->u.s1);
        break;
    case K_SHA224:
        ok = SHA224_Final(md, &ctx->u.s256);
        break;
    case K_SHA256:
        ok = SHA256_Final(md, &ctx->u.s256);
        break;
    case K_SHA384:
        ok = SHA384_Final(md, &ctx->u.s512);
        break;
    case K_SHA512:
        ok = SHA512_Final(md, &ctx->u.s512);
        break;
    case K_SHA3:
        ok = ossl_sha3_final(&ctx->u.k, md, (size_t)ctx->digest->size);
        break;
    default:
        ok = 0;
    }
    if (ok != 1)
        return 0;
    ctx->state = ST_FINAL;
    if (s != NULL)
        *s = (unsigned int)ctx->digest->size;
    return 1;
}

int EVP_DigestFinal(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s)
{
    int ok = EVP_DigestFinal_ex(ctx, md, s);

    EVP_MD_CTX_reset(ctx);
    return ok;
}

int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *md, size_t len)
{
    if (ctx == NULL || ctx->digest == NULL || !ctx->digest->xof || ctx->state != ST_ABSORB)
        return 0;
    if (len != 0 && md == NULL)
        return 0;
    if (ossl_sha3_final(&ctx->u.k, md, len) != 1)
        return 0;
    ctx->state = ST_FINAL;
    return 1;
}

int EVP_DigestSqueeze(EVP_MD_CTX *ctx, unsigned char *md, size_t len)
{
    if (ctx == NULL || ctx->digest == NULL || !ctx->digest->xof || ctx->state == ST_FINAL)
        return 0;
    if (len != 0 && md == NULL)
        return 0;
    if (ossl_sha3_squeeze(&ctx->u.k, md, len) != 1)
        return 0;
    ctx->state = ST_SQUEEZE;
    return 1;
}

int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size, const EVP_MD *type,
    ENGINE *impl)
{
    EVP_MD_CTX c;
    int ok;

    memset(&c, 0, sizeof(c));
    ok = type != NULL && EVP_DigestInit_ex(&c, type, impl) && EVP_DigestUpdate(&c, data, count)
        && EVP_DigestFinal_ex(&c, md, size);
    OPENSSL_cleanse(&c, sizeof(c));
    return ok;
}

int EVP_Q_digest(OSSL_LIB_CTX *libctx, const char *name, const char *propq, const void *data, size_t datalen,
    unsigned char *md, size_t *mdlen)
{
    const EVP_MD *type = md_by_name(name);
    unsigned int l = 0;

    if (libctx != NULL || propq != NULL || type == NULL || md == NULL)
        return 0;
    if (!EVP_Digest(data, datalen, md, &l, type, NULL))
        return 0;
    if (mdlen != NULL)
        *mdlen = l;
    return 1;
}

/* ====================================================================== ciphers */

struct evp_cipher_st {
    int mode;
    int keylen;
    int ivlen;
    int blocksize;
};

#define CIPHER(mode, klen, ivl, bs) { mode, klen, ivl, bs }
static const EVP_CIPHER cipher_tab[] = {
    CIPHER(EVP_CIPH_ECB_MODE, 16, 0, 16), CIPHER(EVP_CIPH_ECB_MODE, 24, 0, 16), CIPHER(EVP_CIPH_ECB_MODE, 32, 0, 16),
    CIPHER(EVP_CIPH_CBC_MODE, 16, 16, 16), CIPHER(EVP_CIPH_CBC_MODE, 24, 16, 16), CIPHER(EVP_CIPH_CBC_MODE, 32, 16, 16),
    CIPHER(EVP_CIPH_CTR_MODE, 16, 16, 1), CIPHER(EVP_CIPH_CTR_MODE, 24, 16, 1), CIPHER(EVP_CIPH_CTR_MODE, 32, 16, 1),
    CIPHER(EVP_CIPH_GCM_MODE, 16, 12, 1), CIPHER(EVP_CIPH_GCM_MODE, 24, 12, 1), CIPHER(EVP_CIPH_GCM_MODE, 32, 12, 1),
};

const EVP_CIPHER *EVP_aes_128_ecb(void) { return &cipher_tab[0]; }
const EVP_CIPHER *EVP_aes_192_ecb(void) { return &cipher_tab[1]; }
const EVP_CIPHER *EVP_aes_256_ecb(void) { return &cipher_tab[2]; }
const EVP_CIPHER *EVP_aes_128_cbc(void) { return &cipher_tab[3]; }
const EVP_CIPHER *EVP_aes_192_cbc(void) { return &cipher_tab[4]; }
const EVP_CIPHER *EVP_aes_256_cbc(void) { return &cipher_tab[5]; }
const EVP_CIPHER *EVP_aes_128_ctr(void) { return &cipher_tab[6]; }
const EVP_CIPHER *EVP_aes_192_ctr(void) { return &cipher_tab[7]; }
const EVP_CIPHER *EVP_aes_256_ctr(void) { return &cipher_tab[8]; }
const EVP_CIPHER *EVP_aes_128_gcm(void) { return &cipher_tab[9]; }
const EVP_CIPHER *EVP_aes_192_gcm(void) { return &cipher_tab[10]; }
const EVP_CIPHER *EVP_aes_256_gcm(void) { return &cipher_tab[11]; }

/* block128_f wrappers (upstream's modes code wants a (in, out, const void *key) callback) */
static void ns_aes_enc(const unsigned char in[16], unsigned char out[16], const void *key)
{
    AES_encrypt(in, out, (const AES_KEY *)key);
}

static void ns_aes_dec(const unsigned char in[16], unsigned char out[16], const void *key)
{
    AES_decrypt(in, out, (const AES_KEY *)key);
}

struct evp_cipher_ctx_st {
    const EVP_CIPHER *cipher;
    int enc;
    int padding;
    int key_set;
    int iv_set;
    AES_KEY ks;
    unsigned char iv[16];  /* CBC/CTR running IV (CTR: counter block); GCM: the IV given to CRYPTO_gcm128_setiv */
    unsigned char buf[16]; /* ECB/CBC partial (or held-back) block */
    int buflen;
    unsigned char ecount[16]; /* CTR */
    unsigned int num;
    int ivlen;                  /* GCM IV length */
    int gcm_ready;              /* key and IV applied to gcm */
    int finalised;              /* GCM: Final done */
    unsigned char tag[16];      /* GCM */
    int taglen;
    int tag_ready;              /* encrypt: tag computed */
    int tag_set;                /* decrypt: expected tag given */
    struct gcm128_context gcm;
};

EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void)
{
    return (EVP_CIPHER_CTX *)OPENSSL_zalloc(sizeof(EVP_CIPHER_CTX));
}

void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx)
{
    if (ctx == NULL)
        return;
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

/* The context holds no heap data; only the GCM state points into its own key schedule. */
int EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX *out, const EVP_CIPHER_CTX *in)
{
    if (out == NULL || in == NULL || in->cipher == NULL)
        return 0;
    *out = *in;
    if (out->gcm.key == (const void *)&in->ks)
        out->gcm.key = &out->ks;
    return 1;
}

int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX *ctx)
{
    if (ctx == NULL)
        return 0;
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    return 1;
}

int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *ctx, int pad)
{
    if (ctx == NULL)
        return 0;
    ctx->padding = pad ? 1 : 0;
    return 1;
}

static int is_gcm(const EVP_CIPHER_CTX *c) { return c->cipher->mode == EVP_CIPH_GCM_MODE; }
static int is_block(const EVP_CIPHER_CTX *c)
{
    return c->cipher->mode == EVP_CIPH_ECB_MODE || c->cipher->mode == EVP_CIPH_CBC_MODE;
}

static int cipher_init(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
    const unsigned char *iv, int enc)
{
    if (ctx == NULL)
        return 0;
    if (cipher != NULL) {
        OPENSSL_cleanse(ctx, sizeof(*ctx));
        ctx->cipher = cipher;
        ctx->padding = 1;
        ctx->ivlen = cipher->ivlen;
        ctx->enc = enc < 0 ? 1 : (enc ? 1 : 0);
        /* OpenSSL semantics: a cipher initialised without an IV uses the all-zero IV (the context's IV buffer
         * starts zeroed), for CBC / CTR / CFB / OFB alike. Upstreams rely on it (LAC's pseudo_random_bytes calls
         * EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, seed, NULL)). Before this, Update refused to run and
         * left the output buffer untouched. GCM keeps requiring an explicit IV. */
        ctx->iv_set = !is_gcm(ctx);
    } else {
        if (ctx->cipher == NULL)
            return 0;
        if (enc >= 0 && (enc ? 1 : 0) != ctx->enc) {
            /* the AES key schedule depends on the direction for ECB/CBC: a new key is required */
            if (is_block(ctx) && ctx->key_set && key == NULL)
                return 0;
            ctx->enc = enc ? 1 : 0;
        }
    }
    if (key != NULL) {
        int bits = ctx->cipher->keylen * 8;
        int rc;

        if (is_block(ctx) && !ctx->enc)
            rc = AES_set_decrypt_key(key, bits, &ctx->ks);
        else
            rc = AES_set_encrypt_key(key, bits, &ctx->ks);
        if (rc != 0)
            return 0;
        ctx->key_set = 1;
        ctx->buflen = 0;
        if (is_gcm(ctx)) {
            CRYPTO_gcm128_init(&ctx->gcm, &ctx->ks, ns_aes_enc);
            ctx->gcm_ready = 0;
        }
    }
    if (iv != NULL && ctx->cipher->ivlen != 0) {
        if (is_gcm(ctx)) {
            memcpy(ctx->iv, iv, (size_t)ctx->ivlen);
        } else {
            memcpy(ctx->iv, iv, 16);
            ctx->num = 0;
            memset(ctx->ecount, 0, sizeof(ctx->ecount));
        }
        ctx->iv_set = 1;
        ctx->buflen = 0;
        if (is_gcm(ctx)) {
            ctx->gcm_ready = 0;
            ctx->finalised = 0;
            ctx->tag_ready = 0;
            ctx->tag_set = 0;
        }
    }
    if (is_gcm(ctx) && ctx->key_set && ctx->iv_set && !ctx->gcm_ready) {
        CRYPTO_gcm128_setiv(&ctx->gcm, ctx->iv, (size_t)ctx->ivlen);
        ctx->gcm_ready = 1;
    }
    return 1;
}

int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key,
    const unsigned char *iv)
{
    if (impl != NULL)
        return 0;
    return cipher_init(ctx, cipher, key, iv, 1);
}

int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
    const unsigned char *iv, const OSSL_PARAM *params)
{
    if (params != NULL)
        return 0;
    return cipher_init(ctx, cipher, key, iv, 1);
}

int EVP_EncryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv)
{
    return cipher_init(ctx, cipher, key, iv, 1);
}

int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key,
    const unsigned char *iv)
{
    if (impl != NULL)
        return 0;
    return cipher_init(ctx, cipher, key, iv, 0);
}

int EVP_DecryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key,
    const unsigned char *iv, const OSSL_PARAM *params)
{
    if (params != NULL)
        return 0;
    return cipher_init(ctx, cipher, key, iv, 0);
}

int EVP_DecryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv)
{
    return cipher_init(ctx, cipher, key, iv, 0);
}

int EVP_CipherInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, ENGINE *impl, const unsigned char *key,
    const unsigned char *iv, int enc)
{
    if (impl != NULL)
        return 0;
    return cipher_init(ctx, cipher, key, iv, enc);
}

/* len is a multiple of 16 */
static void block_run(EVP_CIPHER_CTX *c, const unsigned char *in, unsigned char *out, size_t len)
{
    if (c->cipher->mode == EVP_CIPH_ECB_MODE) {
        for (; len != 0; len -= 16, in += 16, out += 16) {
            if (c->enc)
                AES_encrypt(in, out, &c->ks);
            else
                AES_decrypt(in, out, &c->ks);
        }
    } else if (c->enc) {
        CRYPTO_cbc128_encrypt(in, out, len, &c->ks, c->iv, ns_aes_enc);
    } else {
        CRYPTO_cbc128_decrypt(in, out, len, &c->ks, c->iv, ns_aes_dec);
    }
}

static int cipher_update(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl)
{
    if (ctx == NULL || ctx->cipher == NULL || outl == NULL || inl < 0)
        return 0;
    *outl = 0;
    if (!ctx->key_set)
        return 0;
    if (inl != 0 && in == NULL)
        return 0;

    if (is_gcm(ctx)) {
        if (!ctx->gcm_ready || ctx->finalised)
            return 0;
        if (out == NULL) { /* additional authenticated data */
            if (CRYPTO_gcm128_aad(&ctx->gcm, in, (size_t)inl) != 0)
                return 0;
            *outl = inl;
            return 1;
        }
        if ((ctx->enc ? CRYPTO_gcm128_encrypt(&ctx->gcm, in, out, (size_t)inl)
                      : CRYPTO_gcm128_decrypt(&ctx->gcm, in, out, (size_t)inl))
            != 0)
            return 0;
        *outl = inl;
        return 1;
    }

    if (out == NULL && inl != 0)
        return 0;
    if (!ctx->iv_set && ctx->cipher->ivlen != 0)
        return 0;

    if (ctx->cipher->mode == EVP_CIPH_CTR_MODE) {
        if (inl != 0)
            CRYPTO_ctr128_encrypt(in, out, (size_t)inl, &ctx->ks, ctx->iv, ctx->ecount, &ctx->num, ns_aes_enc);
        *outl = inl;
        return 1;
    }

    /* ECB / CBC: whole blocks are processed at once; the rest waits in buf. When decrypting with padding the
     * last whole block is held back so Final can strip the padding. */
    {
        size_t total = (size_t)ctx->buflen + (size_t)inl;
        size_t nb = total / 16, rem = total % 16;
        size_t done = 0;

        if (ctx->padding && !ctx->enc && rem == 0 && nb > 0) {
            nb--;
            rem = 16;
        }
        if (nb == 0) {
            if (inl != 0)
                memcpy(ctx->buf + ctx->buflen, in, (size_t)inl);
            ctx->buflen += inl;
            return 1;
        }
        if (ctx->buflen != 0) {
            size_t need = 16 - (size_t)ctx->buflen;

            memcpy(ctx->buf + ctx->buflen, in, need);
            block_run(ctx, ctx->buf, out, 16);
            out += 16;
            in += need;
            inl -= (int)need;
            done += 16;
            nb--;
            ctx->buflen = 0;
        }
        if (nb != 0) {
            block_run(ctx, in, out, nb * 16);
            in += nb * 16;
            inl -= (int)(nb * 16);
            done += nb * 16;
        }
        if (inl != 0)
            memcpy(ctx->buf, in, (size_t)inl);
        ctx->buflen = inl;
        if (done > (size_t)INT_MAX)
            return 0;
        *outl = (int)done;
        return 1;
    }
}

int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl)
{
    if (ctx == NULL || !ctx->enc)
        return 0;
    return cipher_update(ctx, out, outl, in, inl);
}

int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl)
{
    if (ctx == NULL || ctx->enc)
        return 0;
    return cipher_update(ctx, out, outl, in, inl);
}

int EVP_CipherUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl, const unsigned char *in, int inl)
{
    return cipher_update(ctx, out, outl, in, inl);
}

static int cipher_final(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl)
{
    if (ctx == NULL || ctx->cipher == NULL || outl == NULL || !ctx->key_set)
        return 0;
    *outl = 0;

    if (is_gcm(ctx)) {
        if (!ctx->gcm_ready || ctx->finalised)
            return 0;
        if (ctx->enc) {
            CRYPTO_gcm128_tag(&ctx->gcm, ctx->tag, 16);
            ctx->taglen = 16;
            ctx->tag_ready = 1;
        } else {
            if (!ctx->tag_set)
                return 0;
            if (CRYPTO_gcm128_finish(&ctx->gcm, ctx->tag, (size_t)ctx->taglen) != 0)
                return 0; /* authentication failure */
        }
        ctx->finalised = 1;
        return 1;
    }
    if (ctx->cipher->mode == EVP_CIPH_CTR_MODE)
        return 1;

    if (ctx->enc) {
        if (ctx->padding) {
            int pad = 16 - ctx->buflen;

            if (out == NULL)
                return 0;
            memset(ctx->buf + ctx->buflen, pad, (size_t)pad);
            block_run(ctx, ctx->buf, out, 16);
            ctx->buflen = 0;
            *outl = 16;
            return 1;
        }
        return ctx->buflen == 0; /* partial block without padding is an error */
    }
    if (ctx->padding) {
        unsigned char tmp[16];
        unsigned int pad, diff = 0, i;

        if (ctx->buflen != 16 || out == NULL)
            return 0;
        block_run(ctx, ctx->buf, tmp, 16);
        ctx->buflen = 0;
        pad = tmp[15];
        if (pad == 0 || pad > 16) {
            OPENSSL_cleanse(tmp, sizeof(tmp));
            return 0;
        }
        for (i = 0; i < pad; i++)
            diff |= (unsigned int)(tmp[15 - i] ^ pad);
        if (diff != 0) {
            OPENSSL_cleanse(tmp, sizeof(tmp));
            return 0;
        }
        memcpy(out, tmp, 16 - pad);
        *outl = (int)(16 - pad);
        OPENSSL_cleanse(tmp, sizeof(tmp));
        return 1;
    }
    return ctx->buflen == 0;
}

int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl)
{
    if (ctx == NULL || !ctx->enc)
        return 0;
    return cipher_final(ctx, out, outl);
}

int EVP_EncryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl)
{
    return EVP_EncryptFinal_ex(ctx, out, outl);
}

int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl)
{
    if (ctx == NULL || ctx->enc)
        return 0;
    return cipher_final(ctx, outm, outl);
}

int EVP_DecryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl)
{
    return EVP_DecryptFinal_ex(ctx, outm, outl);
}

int EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *outl)
{
    return cipher_final(ctx, outm, outl);
}

int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr)
{
    if (ctx == NULL || ctx->cipher == NULL || !is_gcm(ctx))
        return -1; /* only GCM controls exist here */
    switch (type) {
    case EVP_CTRL_GCM_SET_IVLEN:
        if (arg < 1 || arg > 16 || ctx->iv_set)
            return 0;
        ctx->ivlen = arg;
        return 1;
    case EVP_CTRL_GCM_GET_TAG:
        if (!ctx->enc || !ctx->tag_ready || arg < 1 || arg > 16 || ptr == NULL)
            return 0;
        memcpy(ptr, ctx->tag, (size_t)arg);
        return 1;
    case EVP_CTRL_GCM_SET_TAG:
        if (ctx->enc || arg < 1 || arg > 16 || ptr == NULL)
            return 0;
        memcpy(ctx->tag, ptr, (size_t)arg);
        ctx->taglen = arg;
        ctx->tag_set = 1;
        return 1;
    default:
        return -1;
    }
}

/* ====================================================================== HMAC() entry point */

unsigned char *EVP_Q_mac(OSSL_LIB_CTX *libctx, const char *name, const char *propq, const char *subalg,
    const OSSL_PARAM *params, const void *key, size_t keylen, const unsigned char *data, size_t datalen,
    unsigned char *out, size_t outsize, size_t *outlen)
{
    static const unsigned char zero = 0;
    const EVP_MD *md;
    HMAC_CTX *h;
    unsigned int l = 0;
    int ok;

    if (libctx != NULL || propq != NULL || params != NULL || name == NULL || strcmp(name, "HMAC") != 0
        || out == NULL)
        return NULL;
    md = md_by_name(subalg);
    if (md == NULL || md->size <= 0 || outsize < (size_t)md->size || keylen > (size_t)INT_MAX)
        return NULL;
    if (key == NULL) {
        if (keylen != 0)
            return NULL;
        key = &zero;
    }
    if (datalen != 0 && data == NULL)
        return NULL;
    h = HMAC_CTX_new();
    if (h == NULL)
        return NULL;
    ok = HMAC_Init_ex(h, key, (int)keylen, md, NULL) && HMAC_Update(h, data, datalen) && HMAC_Final(h, out, &l);
    HMAC_CTX_free(h);
    if (!ok)
        return NULL;
    if (outlen != NULL)
        *outlen = l;
    return out;
}

/* openssl-1.1.1 / 3.1 prototype of SHA3_squeeze (four arguments), which callers that declare it themselves link against.
 * Same code: the verbatim 4.0 function (renamed ossl4_SHA3_squeeze by build.rs) with next = 0. */
/* verbatim 4.0 function (macro-renamed to ossl4_SHA3_squeeze by build.rs): five arguments */
void SHA3_squeeze(uint64_t A[5][5], unsigned char *out, size_t len, size_t r, int next);
#undef SHA3_squeeze
#define SHA3_squeeze nextssl_ossl_SHA3_squeeze /* NextSSL symbol prefix (include/openssl/nextssl_ossl_rename.h) */
void SHA3_squeeze(uint64_t A[5][5], unsigned char *out, size_t len, size_t r)
{
    ossl4_SHA3_squeeze(A, out, len, r, 0);
}

/* OSSL_PARAM_construct_size_t / _end: OpenSSL's crypto/params.c logic (a plain struct fill, no arithmetic). */
OSSL_PARAM OSSL_PARAM_construct_size_t(const char *key, size_t *buf)
{
    OSSL_PARAM p;

    p.key = key;
    p.data_type = OSSL_PARAM_UNSIGNED_INTEGER;
    p.data = buf;
    p.data_size = sizeof(size_t);
    p.return_size = (size_t)-1;
    return p;
}

OSSL_PARAM OSSL_PARAM_construct_end(void)
{
    OSSL_PARAM p = OSSL_PARAM_END;

    return p;
}

/* no provider parameters in the minimal build: refuse instead of ignoring */
int EVP_MD_CTX_set_params(EVP_MD_CTX *ctx, const OSSL_PARAM params[])
{
    (void)ctx;
    (void)params;
    return 0;
}
