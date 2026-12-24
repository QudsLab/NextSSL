/* Includes the verbatim upstream file to build its public key from raw coefficients. */
#include "upstream/plugins/bliss/bliss_public_key.c"
#include "shim_common.h"

/* 1 valid, 0 invalid, -1 malformed key */
int nextssl_bliss_verify(int id, const uint8_t *pk, const uint8_t *msg, size_t msg_len,
						 const uint8_t *sig, size_t sig_len)
{
	private_bliss_public_key_t *this;
	bliss_signature_t *parsed;
	chunk_t signature = chunk_create((uint8_t *)sig, sig_len), again;
	int i, n, ret = 0;
	const bliss_param_set_t *set = bliss_param_set_get_by_id(id);

	if (!set) { return 0; }
	n = set->n;
	INIT(this, .set = set, .ref = 1, );
	this->A = malloc(n * sizeof(uint32_t));
	this->Ar = malloc(n * sizeof(uint32_t));
	for (i = 0; i < n; i++)
	{
		this->A[i] = pk[2 * i] | (uint32_t)pk[2 * i + 1] << 8;
		if (this->A[i] >= set->q) { ret = -1; }
		else { this->Ar[i] = ntt_fft_mreduce(this->A[i] * set->fft_params->r2, set->fft_params); }
	}
	if (ret == 0 && (parsed = bliss_signature_create_from_data(set, signature)) != NULL)
	{
		/* one encoding per signature: upstream's parser ignores trailing bytes */
		again = parsed->get_encoding(parsed);
		if (chunk_equals(again, signature))
		{
			ret = verify_bliss(this, nextssl_bliss_hash_of(set), chunk_create((uint8_t *)msg, msg_len), signature);
		}
		chunk_free(&again);
		parsed->destroy(parsed);
	}
	destroy(this);
	return ret;
}
