/* Includes the verbatim upstream file to reach its private struct: keys are moved as raw bytes
 * (s1 || s2 || A as 16-bit little endian), strongSwan's ASN.1 loader is not used. */
#include "upstream/plugins/bliss/bliss_private_key.c"
#include "shim_common.h"

static bool weights_ok(const bliss_param_set_t *set, const int8_t *v, int scale, int first)
{
	int i, one = 0, two = 0;
	for (i = 0; i < set->n; i++)
	{
		int c = v[i] - (i == 0 ? first : 0);
		if (c == scale || c == -scale) { one++; }
		else if (c == 2 * scale || c == -2 * scale) { two++; }
		else if (c != 0) { return false; }
	}
	return one == set->non_zero1 && two == set->non_zero2;
}

static bliss_private_key_t *gen(int id, ...)
{
	va_list args;
	bliss_private_key_t *key;
	va_start(args, id);
	key = bliss_private_key_gen(KEY_BLISS, args);
	va_end(args);
	return key;
}

/* out_sk: 4n bytes, out_pk: 2n bytes */
int nextssl_bliss_keygen(int id, uint8_t *out_pk, uint8_t *out_sk)
{
	private_bliss_private_key_t *this;
	bliss_private_key_t *key;
	int i, n;

	key = gen(id, BUILD_KEY_SIZE, (u_int)id, BUILD_END);
	if (!key) { return 0; }
	this = (private_bliss_private_key_t *)key;
	n = this->set->n;
	memcpy(out_sk, this->s1, n);
	memcpy(out_sk + n, this->s2, n);
	for (i = 0; i < n; i++)
	{
		out_pk[2 * i] = this->A[i] & 0xff;
		out_pk[2 * i + 1] = this->A[i] >> 8;
	}
	memcpy(out_sk + 2 * n, out_pk, 2 * n);
	key->key.destroy(&key->key);
	return 1;
}

/* returns the signature length, 0 on failure, -1 for a malformed key */
int nextssl_bliss_sign(int id, const uint8_t *sk, const uint8_t *msg, size_t msg_len,
					   uint8_t *sig, size_t sig_cap)
{
	private_bliss_private_key_t *this;
	chunk_t out = chunk_empty;
	int i, n, ret = 0;
	const bliss_param_set_t *set = bliss_param_set_get_by_id(id);

	if (!set) { return 0; }
	n = set->n;
	this = bliss_private_key_create_empty();
	this->set = set;
	this->s1 = malloc(n);
	this->s2 = malloc(n);
	this->A = malloc(n * sizeof(uint32_t));
	this->Ar = malloc(n * sizeof(uint32_t));
	memcpy(this->s1, sk, n);
	memcpy(this->s2, sk + n, n);
	for (i = 0; i < n; i++)
	{
		this->A[i] = sk[2 * n + 2 * i] | (uint32_t)sk[2 * n + 2 * i + 1] << 8;
		if (this->A[i] >= set->q) { ret = -1; }
		else { this->Ar[i] = ntt_fft_mreduce(this->A[i] * set->fft_params->r2, set->fft_params); }
	}
	/* f has the parameter set's weights; s2 = 2g + 1 with g of the same weights */
	if (!weights_ok(set, this->s1, 1, 0) || !weights_ok(set, this->s2, 2, 1)) { ret = -1; }
	if (ret == 0 && sign_bliss(this, nextssl_bliss_hash_of(set), chunk_create((uint8_t *)msg, msg_len), &out))
	{
		if (out.len <= sig_cap)
		{
			memcpy(sig, out.ptr, out.len);
			ret = (int)out.len;
		}
	}
	chunk_free(&out);
	this->public.key.destroy(&this->public.key);
	return ret;
}
