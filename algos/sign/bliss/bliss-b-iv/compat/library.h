/* NextSSL stand-in for strongSwan's library.h: only what the BLISS plugin and its hashers use. No crypto logic. */
#ifndef NEXTSSL_STRONGSWAN_LIBRARY_H_
#define NEXTSSL_STRONGSWAN_LIBRARY_H_

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef unsigned int u_int;
typedef unsigned char u_char;
typedef int credential_type_t;
#define CRED_PUBLIC_KEY 1
typedef struct enumerator_t enumerator_t;
#define DBG1(...)
#define DBG2(...)
#define DBG3(...)
#define DBG4(...)
#define DBG_LIB 0
#define DBG_UNUSED
#define TRUE true
#define FALSE false
#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define countof(a) (sizeof(a) / sizeof((a)[0]))

typedef struct { uint8_t *ptr; size_t len; } chunk_t;
extern chunk_t chunk_empty;
static inline chunk_t chunk_create(uint8_t *p, size_t n) { chunk_t c = { p, n }; return c; }
#define chunk_alloc(n) ({ size_t n_ = (n); chunk_create(n_ ? malloc(n_) : NULL, n_); })
#define chunk_alloca(n) ({ size_t n_ = (n); chunk_create(__builtin_alloca(n_), n_); })
static inline void memwipe(void *p, size_t n) { volatile uint8_t *v = p; while (n--) *v++ = 0; }
static inline void chunk_free(chunk_t *c) { free(c->ptr); *c = chunk_empty; }
static inline void chunk_clear(chunk_t *c) { if (c->ptr) { memwipe(c->ptr, c->len); } chunk_free(c); }
static inline chunk_t chunk_skip(chunk_t c, size_t n) {
	if (c.len > n) { c.ptr += n; c.len -= n; return c; }
	return chunk_empty;
}
static inline chunk_t chunk_clone(chunk_t c) {
	chunk_t d = chunk_alloc(c.len);
	if (d.len) { memcpy(d.ptr, c.ptr, c.len); }
	return d;
}
static inline bool chunk_equals(chunk_t a, chunk_t b) {
	return a.len == b.len && memcmp(a.ptr, b.ptr, a.len) == 0;
}
static inline uint32_t untoh32(const void *p) {
	const uint8_t *b = p;
	return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}
static inline uint64_t untoh64(const void *p) {
	const uint8_t *b = p;
	return (uint64_t)untoh32(b) << 32 | untoh32(b + 4);
}
static inline void htoun32(void *p, uint32_t v) {
	uint8_t *b = p;
	b[0] = v >> 24; b[1] = v >> 16; b[2] = v >> 8; b[3] = v;
}
static inline void htoun64(void *p, uint64_t v) {
	htoun32(p, v >> 32); htoun32((uint8_t *)p + 4, (uint32_t)v);
}
#define htobe32(v) nextssl_be32(v)
#define htobe64(v) nextssl_be64(v)
static inline uint32_t nextssl_be32(uint32_t v) { uint32_t r; htoun32(&r, v); return r; }
static inline uint64_t nextssl_be64(uint64_t v) { uint64_t r; htoun64(&r, v); return r; }

static inline size_t round_up(size_t size, size_t alignment) {
	size_t rest = size % alignment;
	return rest ? size + alignment - rest : size;
}
static inline void htoun16(void *p, uint16_t v) {
	uint8_t *b = p;
	b[0] = v >> 8; b[1] = v & 0xff;
}
static inline uint16_t untoh16(const void *p) {
	const uint8_t *b = p;
	return (uint16_t)(b[0] << 8 | b[1]);
}

typedef int refcount_t;
static inline void ref_get(refcount_t *r) { (*r)++; }
static inline bool ref_put(refcount_t *r) { return --(*r) == 0; }

/* object helpers of strongSwan (utils/utils/object.h) */
#define INIT(this, ...) ({ (this) = malloc(sizeof(*(this))); \
	*(this) = (__typeof__(*(this))){ __VA_ARGS__ }; (this); })
#define METHOD(iface, name, ret, this, ...) \
	static ret name(this, ##__VA_ARGS__); \
	static void *const _##name = (void *)name; \
	static ret name(this, ##__VA_ARGS__)
#define DESTROY_IF(obj) do { if (obj) { (obj)->destroy(obj); } } while (0)

/* enum names are only used by the (disabled) debug output */
typedef struct enum_name_t enum_name_t;
struct enum_name_t { int unused; };
#define ENUM_BEGIN(name, first, last, ...)
#define ENUM(name, first, last, ...) enum_name_t *name
#define ENUM_END(name, last)

typedef struct crypto_factory_t crypto_factory_t;
typedef struct settings_t settings_t;
typedef struct credential_factory_t credential_factory_t;
typedef struct library_t library_t;

#include <credentials/builder.h>
#include <credentials/cred_encoding.h>
#include <credentials/keys/private_key.h>
#include <credentials/keys/public_key.h>
#include <crypto/hashers/hasher.h>
#include <crypto/rngs/rng.h>
#include <crypto/xofs/xof.h>

struct crypto_factory_t {
	hasher_t *(*create_hasher)(crypto_factory_t *this, hash_algorithm_t alg);
	rng_t *(*create_rng)(crypto_factory_t *this, rng_quality_t quality);
	xof_t *(*create_xof)(crypto_factory_t *this, ext_out_function_t alg);
};
struct settings_t {
	int (*get_bool)(settings_t *this, const char *key, int def, ...);
};
/* key loading and PEM/DER encoding are not used: these members only have to compile */
struct credential_factory_t {
	void *(*create)(credential_factory_t *this, credential_type_t type, int subtype, ...);
};
struct library_t {
	crypto_factory_t *crypto;
	settings_t *settings;
	credential_factory_t *creds;
	cred_encoding_t *encoding;
	const char *ns;
};
extern library_t *lib;

#endif
