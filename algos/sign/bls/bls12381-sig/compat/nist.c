/* NextSSL compat (not upstream code): BLS signatures of draft-irtf-cfrg-bls-signature (minimal public key size, basic scheme) as calls of blst; no arithmetic here. */
#include <string.h>
#include "blst.h"
#include "randombytes.h"
#include "api.h"
static const unsigned char DST[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";
#define DSTLEN (sizeof(DST) - 1)
static void wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) {
    unsigned char ikm[32];
    blst_scalar k;
    blst_p1 p;
    randombytes(ikm, sizeof ikm);
    blst_keygen(&k, ikm, sizeof ikm, NULL, 0);
    blst_bendian_from_scalar(sk, &k);
    blst_sk_to_pk_in_g1(&p, &k);
    blst_p1_compress(pk, &p);
    wipe(ikm, sizeof ikm);
    wipe(&k, sizeof k);
    return 0;
}
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk) {
    blst_scalar k;
    blst_p2 h, s;
    blst_scalar_from_bendian(&k, sk);
    if (!blst_sk_check(&k)) {
        wipe(&k, sizeof k);
        return -1;
    }
    blst_hash_to_g2(&h, m, (size_t)mlen, DST, DSTLEN, NULL, 0);
    blst_sign_pk_in_g1(&s, &h, &k);
    memmove(sm + 96, m, (size_t)mlen);
    blst_p2_compress(sm, &s);
    *smlen = mlen + 96;
    wipe(&k, sizeof k);
    return 0;
}
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long smlen, const unsigned char *pk) {
    blst_p1_affine p;
    blst_p2_affine s;
    *mlen = 0;
    if (smlen < 96) return -1;
    if (blst_p1_uncompress(&p, pk) != BLST_SUCCESS || blst_p1_affine_is_inf(&p) || !blst_p1_affine_in_g1(&p)) return -1;
    if (blst_p2_uncompress(&s, sm) != BLST_SUCCESS || !blst_p2_affine_in_g2(&s)) return -1;
    if (blst_core_verify_pk_in_g1(&p, &s, 1, sm + 96, (size_t)(smlen - 96), DST, DSTLEN, NULL, 0) != BLST_SUCCESS) return -1;
    memmove(m, sm + 96, (size_t)(smlen - 96));
    *mlen = smlen - 96;
    return 0;
}
