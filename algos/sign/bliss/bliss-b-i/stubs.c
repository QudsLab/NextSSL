/* strongSwan library services the BLISS plugin calls: factory, settings, randomness. Key
 * containers (ASN.1, PEM, fingerprints) are not offered, so those entry points do nothing. */
#include <library.h>
#include <asn1/asn1.h>
#include <asn1/oid.h>
#include <asn1/asn1_parser.h>
#include <crypto/xofs/xof_bitspender.h>
#include "mgf1_xof.h"
#include "sha1_hasher.h"
#include "sha2_hasher.h"
#include "shim_common.h"

chunk_t chunk_empty = { NULL, 0 };
enum_name_t *hash_algorithm_names, *signature_scheme_names, *ext_out_function_names, *key_type_names;

static _Thread_local nextssl_fill_fn fill;
static _Thread_local void *fill_ctx;
static _Thread_local int failed;
static _Thread_local int bliss_b;

void nextssl_bliss_context(nextssl_fill_fn f, void *ctx, int use_bliss_b)
{
	fill = f;
	fill_ctx = ctx;
	failed = 0;
	bliss_b = use_bliss_b;
}

int nextssl_bliss_rng_failed(void) { return failed; }

static bool rng_get_bytes(rng_t *this, size_t len, uint8_t *buffer)
{
	(void)this;
	if (!fill || fill(fill_ctx, buffer, len) != 0)
	{
		failed = 1;
		memset(buffer, 0, len);
		return false;
	}
	return true;
}
static void rng_destroy(rng_t *this) { (void)this; }
static rng_t rng = { .get_bytes = rng_get_bytes, .destroy = rng_destroy };

static hasher_t *create_hasher(crypto_factory_t *this, hash_algorithm_t alg)
{
	sha1_hasher_t *sha1;
	sha2_hasher_t *sha2;
	(void)this;
	if (alg == HASH_SHA1)
	{
		sha1 = sha1_hasher_create(alg);
		return sha1 ? &sha1->hasher_interface : NULL;
	}
	sha2 = sha2_hasher_create(alg);
	return sha2 ? &sha2->hasher_interface : NULL;
}
static rng_t *create_rng(crypto_factory_t *this, rng_quality_t quality)
{
	(void)this;
	(void)quality;
	return fill ? &rng : NULL;
}
static xof_t *create_xof(crypto_factory_t *this, ext_out_function_t alg)
{
	mgf1_xof_t *xof = mgf1_xof_create(alg);
	(void)this;
	return xof ? &xof->mgf1_interface.xof_interface : NULL;
}
static int get_bool(settings_t *this, const char *key, int def, ...)
{
	(void)this;
	(void)key;
	(void)def;
	return bliss_b;
}
static void clear_cache(cred_encoding_t *this, void *cache)
{
	(void)this;
	(void)cache;
}
static crypto_factory_t factory = { create_hasher, create_rng, create_xof };
static settings_t settings = { get_bool };
static cred_encoding_t encoding = { .clear_cache = clear_cache };
static library_t library = { &factory, &settings, NULL, &encoding, "" };
library_t *lib = &library;

/* Key containers are not offered: the upstream entry points that use them are never called. */
chunk_t asn1_wrap(asn1_t type, const char *mode, ...) { (void)type; (void)mode; return chunk_empty; }
chunk_t asn1_bitstring(const char *mode, chunk_t content) { (void)mode; (void)content; return chunk_empty; }
chunk_t asn1_build_known_oid(int n) { (void)n; return chunk_empty; }
int asn1_known_oid(chunk_t object) { (void)object; return OID_UNKNOWN; }
asn1_parser_t *asn1_parser_create(asn1Object_t const *objects, chunk_t blob) { (void)objects; (void)blob; return NULL; }
int asn1_parse_algorithmIdentifier(chunk_t blob, int level0, chunk_t *params) { (void)blob; (void)level0; (void)params; return OID_UNKNOWN; }
bool asn1_parse_simple_object(chunk_t *object, asn1_t type, u_int level0, const char *name) { (void)object; (void)type; (void)level0; (void)name; return false; }
bool private_key_equals(private_key_t *this, private_key_t *other) { return this == other; }
bool private_key_belongs_to(private_key_t *private, public_key_t *public) { (void)private; (void)public; return false; }
bool private_key_has_fingerprint(private_key_t *private, chunk_t fingerprint) { (void)private; (void)fingerprint; return false; }
bool public_key_equals(public_key_t *this, public_key_t *other) { return this == other; }
bool public_key_has_fingerprint(public_key_t *public, chunk_t fingerprint) { (void)public; (void)fingerprint; return false; }
