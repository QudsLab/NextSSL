#include <library.h>
typedef int (*nextssl_fill_fn)(void *ctx, uint8_t *out, size_t n);
#include "bliss_param_set.h"
static inline hash_algorithm_t nextssl_bliss_hash_of(const bliss_param_set_t *set)
{
	return set->strength > 160 ? HASH_SHA512 : set->strength > 128 ? HASH_SHA384 : HASH_SHA256;
}
