/* NextSSL compat header (not upstream code): the minimal subset of the Linux kernel API that
 * crypto/michael_mic.c uses, so the unmodified kernel file builds as plain C in user space. */
#ifndef NSL_KERNEL_H
#define NSL_KERNEL_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint32_t __le32;

#define EINVAL 22
#define __init
#define __exit
#define THIS_MODULE ((void *)0)
#define subsys_initcall(fn)
#define module_exit(fn)
#define MODULE_LICENSE(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_AUTHOR(x)
#define MODULE_ALIAS_CRYPTO(x)

static inline u32 rol32(u32 w, unsigned int s) { return (w << (s & 31)) | (w >> ((32 - s) & 31)); }
static inline u32 ror32(u32 w, unsigned int s) { return (w >> (s & 31)) | (w << ((32 - s) & 31)); }

static inline u32 get_unaligned_le32(const void *p) {
    const u8 *b = (const u8 *)p;
    return (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}
static inline void put_unaligned_le32(u32 v, void *p) {
    u8 *b = (u8 *)p;
    b[0] = (u8)v; b[1] = (u8)(v >> 8); b[2] = (u8)(v >> 16); b[3] = (u8)(v >> 24);
}
/* `pending` holds raw little-endian bytes; convert on any host byte order. */
static inline u32 le32_to_cpu(__le32 v) {
    u8 b[4];
    memcpy(b, &v, 4);
    return get_unaligned_le32(b);
}

struct crypto_shash {
    union { u32 words[4]; unsigned long long align; } ctx;
};
struct shash_desc {
    struct crypto_shash *tfm;
    unsigned long long ctx[8];
};
struct shash_alg {
    unsigned int digestsize;
    int (*setkey)(struct crypto_shash *tfm, const u8 *key, unsigned int keylen);
    int (*init)(struct shash_desc *desc);
    int (*update)(struct shash_desc *desc, const u8 *data, unsigned int len);
    int (*final)(struct shash_desc *desc, u8 *out);
    unsigned int descsize;
    struct {
        const char *cra_name;
        const char *cra_driver_name;
        unsigned int cra_blocksize;
        unsigned int cra_ctxsize;
        void *cra_module;
    } base;
};
static inline void *shash_desc_ctx(struct shash_desc *desc) { return desc->ctx; }
static inline void *crypto_shash_ctx(struct crypto_shash *tfm) { return &tfm->ctx; }
static inline int crypto_register_shash(struct shash_alg *alg) { (void)alg; return 0; }
static inline void crypto_unregister_shash(struct shash_alg *alg) { (void)alg; }
#endif
