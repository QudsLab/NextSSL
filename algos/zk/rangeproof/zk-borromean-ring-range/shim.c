/* Wiring only: the calls of the upstream public API. All lengths are checked by glue.rs. */
#include <string.h>
#include <secp256k1.h>
#include <secp256k1_generator.h>
#include <secp256k1_rangeproof.h>

/* commitment = value*H + blind*G, 33 bytes. 1 on success. */
int rp_commit(unsigned char *out33, const unsigned char *blind32, unsigned long long value) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_pedersen_commitment c;
    int ok;
    if (ctx == NULL) return 0;
    ok = secp256k1_pedersen_commit(ctx, &c, blind32, value, secp256k1_generator_h)
        && secp256k1_pedersen_commitment_serialize(ctx, out33, &c);
    secp256k1_context_destroy(ctx);
    return ok;
}

/* Proof for [0, 2^bits). *plen: buffer size in, proof size out. 1 on success. */
int rp_prove(unsigned char *proof, size_t *plen, const unsigned char *commit33, const unsigned char *blind32,
             const unsigned char *nonce32, unsigned long long value, int bits) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_pedersen_commitment c;
    int ok;
    if (ctx == NULL) return 0;
    ok = secp256k1_pedersen_commitment_parse(ctx, &c, commit33)
        && secp256k1_rangeproof_sign(ctx, proof, plen, 0, &c, blind32, nonce32, 0, bits, value, NULL, 0, NULL, 0,
                                     secp256k1_generator_h);
    secp256k1_context_destroy(ctx);
    return ok;
}

/* 1 verified and *max filled, 0 rejected, -1 the commitment does not parse. */
int rp_verify(const unsigned char *commit33, const unsigned char *proof, size_t plen, unsigned long long *max) {
    secp256k1_pedersen_commitment c;
    uint64_t lo = 0, hi = 0;
    if (!secp256k1_pedersen_commitment_parse(secp256k1_context_static, &c, commit33)) return -1;
    if (!secp256k1_rangeproof_verify(secp256k1_context_static, &lo, &hi, &c, proof, plen, NULL, 0,
                                     secp256k1_generator_h)) return 0;
    *max = hi;
    return 1;
}
