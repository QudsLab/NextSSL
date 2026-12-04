/* NextSSL wrapper (not upstream code). */
#include "api.h"
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) { return pq_eaglesign5_ref_keypair(pk, sk); }
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk) {
    size_t n = 0;
    int rc;
    if ((unsigned long long)(size_t)mlen != mlen) return -1;
    rc = pq_eaglesign5_ref(sm, &n, m, (size_t)mlen, sk);
    *smlen = n;
    return rc;
}
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long smlen, const unsigned char *pk) {
    size_t n = 0;
    int rc;
    if ((unsigned long long)(size_t)smlen != smlen) return -1;
    rc = pq_eaglesign5_ref_open(m, &n, sm, (size_t)smlen, pk);
    *mlen = n;
    return rc;
}
