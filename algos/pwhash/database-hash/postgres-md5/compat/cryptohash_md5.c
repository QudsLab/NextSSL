/* NextSSL compat (not upstream, not crypto): PostgreSQL's src/common/cryptohash.c selects an MD5 backend (OpenSSL or its own
   md5.c) at build time. This file is that selector reduced to MD5 over PostgreSQL's own src/common/md5.c (pg_md5_init/
   update/final): the interface of common/cryptohash.h, one algorithm. Failures are reported through pg_cryptohash_error. */
#include "postgres_fe.h"
#include "common/cryptohash.h"
#include "common/md5.h"
#include "md5_int.h"

struct pg_cryptohash_ctx {
    pg_cryptohash_type type;
    pg_md5_ctx md5;
};

pg_cryptohash_ctx *pg_cryptohash_create(pg_cryptohash_type type) {
    pg_cryptohash_ctx *ctx;
    if (type != PG_MD5) return NULL;
    ctx = (pg_cryptohash_ctx *)malloc(sizeof *ctx);
    if (ctx == NULL) return NULL;
    memset(ctx, 0, sizeof *ctx);
    ctx->type = type;
    return ctx;
}
int pg_cryptohash_init(pg_cryptohash_ctx *ctx) {
    if (ctx == NULL) return -1;
    pg_md5_init(&ctx->md5);
    return 0;
}
int pg_cryptohash_update(pg_cryptohash_ctx *ctx, const uint8 *data, size_t len) {
    if (ctx == NULL) return -1;
    pg_md5_update(&ctx->md5, data, len);
    return 0;
}
int pg_cryptohash_final(pg_cryptohash_ctx *ctx, uint8 *dest, size_t len) {
    if (ctx == NULL || len < MD5_DIGEST_LENGTH) return -1;
    pg_md5_final(&ctx->md5, dest);
    return 0;
}
void pg_cryptohash_free(pg_cryptohash_ctx *ctx) {
    volatile unsigned char *v = (volatile unsigned char *)ctx;
    size_t i;
    if (ctx == NULL) return;
    for (i = 0; i < sizeof *ctx; i++) v[i] = 0;
    free(ctx);
}
const char *pg_cryptohash_error(pg_cryptohash_ctx *ctx) {
    return ctx == NULL ? "out of memory" : "cryptohash error";
}
