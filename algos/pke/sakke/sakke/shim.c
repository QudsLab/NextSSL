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
#include <wolfssl/wolfcrypt/sakke.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/memory.h>

#define NS_SK 384
#define NS_PK 256
#define NS_AUTH 257

int shim_keygen(const unsigned char *rnd, size_t rndlen, unsigned char *sk, unsigned char *pk) {
    SakkeKey key;
    WC_RNG rng;
    word32 sksz = NS_SK, pksz = NS_PK;
    int rc = -1;
    ns_pool(rnd, rndlen);
    if (wc_InitRng(&rng) != 0) return -1;
    if (wc_InitSakkeKey(&key, NULL, INVALID_DEVID) == 0) {
        if (wc_MakeSakkeKey(&key, &rng) == 0 && wc_ExportSakkeKey(&key, sk, &sksz) == 0 && sksz == NS_SK &&
            wc_ExportSakkePublicKey(&key, pk, &pksz, 1) == 0 && pksz == NS_PK && !ns_fail)
            rc = 0;
        wc_FreeSakkeKey(&key);
    }
    wc_FreeRng(&rng);
    ns_pool(NULL, 0);
    return rc;
}

/* ssv is masked in place; auth receives the encapsulation point */
int shim_encap(const unsigned char *pk, const unsigned char *id, size_t idlen, unsigned char *ssv, size_t ssvlen,
               unsigned char *auth) {
    SakkeKey key;
    word16 authsz = NS_AUTH;
    int rc = -1;
    if (wc_InitSakkeKey(&key, NULL, INVALID_DEVID) != 0) return -1;
    if (wc_ImportSakkePublicKey(&key, pk, NS_PK, 0) == 0 && wc_SetSakkeIdentity(&key, id, (word16)idlen) == 0 &&
        wc_MakeSakkeEncapsulatedSSV(&key, WC_HASH_TYPE_SHA256, ssv, (word16)ssvlen, auth, &authsz) == 0 &&
        authsz == NS_AUTH)
        rc = 0;
    wc_FreeSakkeKey(&key);
    return rc;
}

/* The Pke trait gives decryption no entropy source, but wolfCrypt blinds its secret scalar operations with random
 * octets. They are expanded here with wolfCrypt's SHA-512 from the secret key and the whole input: the result does not
 * depend on them, they differ for every input, and they are unpredictable without the key. */
static int ns_blinding(unsigned char *pool, size_t n, const unsigned char *sk, const unsigned char *id, size_t idlen,
                       const unsigned char *auth, const unsigned char *ssv, size_t ssvlen) {
    wc_Sha512 sha;
    unsigned char d[64];
    unsigned int block = 0;
    size_t off;
    int rc = wc_InitSha512(&sha);
    for (off = 0; rc == 0 && off < n; off += 64, block++) {
        unsigned char ctr[4];
        ctr[0] = (unsigned char)(block >> 24); ctr[1] = (unsigned char)(block >> 16);
        ctr[2] = (unsigned char)(block >> 8); ctr[3] = (unsigned char)block;
        rc = wc_Sha512Update(&sha, ctr, 4);
        if (rc == 0) rc = wc_Sha512Update(&sha, sk, NS_SK);
        if (rc == 0) rc = wc_Sha512Update(&sha, id, (word32)idlen);
        if (rc == 0) rc = wc_Sha512Update(&sha, auth, NS_AUTH);
        if (rc == 0) rc = wc_Sha512Update(&sha, ssv, (word32)ssvlen);
        if (rc == 0) rc = wc_Sha512Final(&sha, d);
        if (rc == 0) memcpy(pool + off, d, n - off < 64 ? n - off : 64);
    }
    wc_Sha512Free(&sha);
    return rc;
}

/* derives the receiver secret key of the identity from the master key, then recovers ssv (in place) */
int shim_decap(const unsigned char *sk, const unsigned char *id, size_t idlen, const unsigned char *auth,
               unsigned char *ssv, size_t ssvlen) {
    SakkeKey key;
    ecc_point *rsk = NULL;
    int rc = -1;
    unsigned char pool[4096];
    if (ns_blinding(pool, sizeof pool, sk, id, idlen, auth, ssv, ssvlen) != 0) return -1;
    if (wc_InitSakkeKey(&key, NULL, INVALID_DEVID) != 0) return -1;
    ns_pool(pool, sizeof pool);
    if (wc_ImportSakkeKey(&key, sk, NS_SK) == 0) {
        rsk = wc_ecc_new_point();
        if (rsk != NULL && wc_MakeSakkeRsk(&key, id, (word16)idlen, rsk) == 0 &&
            wc_SetSakkeRsk(&key, rsk, NULL, 0) == 0 && wc_SetSakkeIdentity(&key, id, (word16)idlen) == 0 &&
            wc_DeriveSakkeSSV(&key, WC_HASH_TYPE_SHA256, ssv, (word16)ssvlen, auth, NS_AUTH) == 0)
            rc = 0;
        wc_ecc_forcezero_point(rsk);
        wc_ecc_del_point(rsk);
    }
    wc_FreeSakkeKey(&key);
    ns_pool(NULL, 0);
    wc_ForceZero(pool, sizeof pool);
    return rc;
}
