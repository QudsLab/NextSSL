/* NextSSL shim (not crypto, not upstream): calls of wolfCrypt. */
#include <stddef.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/random.h>

#if defined(_MSC_VER)
#define NS_TLS __declspec(thread)
#else
#define NS_TLS _Thread_local
#endif
static NS_TLS const unsigned char *ns_p;
static NS_TLS size_t ns_left;
static NS_TLS int ns_fail;

/* the only random source wolfCrypt has in this build */
int ns_rand_block(unsigned char *out, unsigned int len) {
    if (len > ns_left) {
        ns_fail = 1;
        return -1;
    }
    memcpy(out, ns_p, len);
    ns_p += len;
    ns_left -= len;
    return 0;
}

static void ns_pool(const unsigned char *rnd, size_t n) {
    ns_p = rnd;
    ns_left = n;
    ns_fail = 0;
}
#include <wolfssl/wolfcrypt/eccsi.h>

#define NS_SK 96
#define NS_PK 64
#define NS_SIG 129

int shim_keygen(const unsigned char *rnd, size_t rndlen, unsigned char *sk, unsigned char *pk) {
    EccsiKey key;
    WC_RNG rng;
    word32 sksz = NS_SK, pksz = NS_PK;
    int rc = -1;
    ns_pool(rnd, rndlen);
    if (wc_InitRng(&rng) != 0) return -1;
    if (wc_InitEccsiKey(&key, NULL, INVALID_DEVID) == 0) {
        if (wc_MakeEccsiKey(&key, &rng) == 0 && wc_ExportEccsiKey(&key, sk, &sksz) == 0 && sksz == NS_SK &&
            wc_ExportEccsiPublicKey(&key, pk, &pksz, 1) == 0 && pksz == NS_PK && !ns_fail)
            rc = 0;
        wc_FreeEccsiKey(&key);
    }
    wc_FreeRng(&rng);
    ns_pool(NULL, 0);
    return rc;
}

/* issues a signing key for the identity from the KMS secret, then signs (RFC 6507) */
int shim_sign(const unsigned char *rnd, size_t rndlen, const unsigned char *sk, const unsigned char *id, size_t idlen,
              const unsigned char *msg, size_t msglen, unsigned char *sig) {
    EccsiKey key;
    WC_RNG rng;
    mp_int ssk;
    ecc_point *pvt = NULL;
    byte hs[WC_MAX_DIGEST_SIZE];
    byte hssz = 0;
    word32 sigsz = NS_SIG;
    int rc = -1;
    ns_pool(rnd, rndlen);
    if (wc_InitRng(&rng) != 0) return -1;
    if (wc_InitEccsiKey(&key, NULL, INVALID_DEVID) == 0) {
        if (mp_init(&ssk) == 0) {
            pvt = wc_ecc_new_point();
            if (pvt != NULL && wc_ImportEccsiKey(&key, sk, NS_SK) == 0 &&
                wc_MakeEccsiPair(&key, &rng, WC_HASH_TYPE_SHA256, id, (word32)idlen, &ssk, pvt) == 0 &&
                wc_HashEccsiId(&key, WC_HASH_TYPE_SHA256, id, (word32)idlen, pvt, hs, &hssz) == 0 &&
                wc_SetEccsiHash(&key, hs, hssz) == 0 && wc_SetEccsiPair(&key, &ssk, pvt) == 0 &&
                wc_SignEccsiHash(&key, &rng, WC_HASH_TYPE_SHA256, msg, (word32)msglen, sig, &sigsz) == 0 &&
                sigsz == NS_SIG && !ns_fail)
                rc = 0;
            wc_ecc_del_point(pvt);
            mp_forcezero(&ssk);
        }
        wc_FreeEccsiKey(&key);
    }
    wc_FreeRng(&rng);
    ns_pool(NULL, 0);
    return rc;
}

/* 1 = valid, 0 = invalid, -1 = malformed public key */
int shim_verify(const unsigned char *pk, const unsigned char *id, size_t idlen, const unsigned char *msg, size_t msglen,
                const unsigned char *sig) {
    EccsiKey key;
    ecc_point *pvt = NULL;
    byte hs[WC_MAX_DIGEST_SIZE];
    byte hssz = 0;
    int verified = 0;
    int rc = 0;
    if (wc_InitEccsiKey(&key, NULL, INVALID_DEVID) != 0) return -1;
    if (wc_ImportEccsiPublicKey(&key, pk, NS_PK, 0) != 0) {
        rc = -1;
    } else {
        pvt = wc_ecc_new_point();
        if (pvt != NULL && wc_DecodeEccsiPvtFromSig(&key, sig, NS_SIG, pvt) == 0 &&
            wc_HashEccsiId(&key, WC_HASH_TYPE_SHA256, id, (word32)idlen, pvt, hs, &hssz) == 0 &&
            wc_SetEccsiHash(&key, hs, hssz) == 0 &&
            wc_VerifyEccsiHash(&key, WC_HASH_TYPE_SHA256, msg, (word32)msglen, sig, NS_SIG, &verified) == 0 && verified)
            rc = 1;
        wc_ecc_del_point(pvt);
    }
    wc_FreeEccsiKey(&key);
    return rc;
}
