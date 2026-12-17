/* Constant-time check of a product library (CommonSSL or TinySSL) through its C ABI, by the ctgrind / TIMECOP
 * method: the secret inputs are marked undefined for Valgrind's memcheck, so every branch or memory index that
 * depends on a secret is reported ("Conditional jump or move depends on uninitialised value(s)", "Use of
 * uninitialised value of size N"). Outputs are marked defined again before the harness looks at them.
 *
 *   cc -O1 -g -o ct_check tools/ct/ct_check.c -I<dist>/include -L<dist>/lib -l<product> -Wl,-rpath,<dist>/lib
 *   valgrind --error-exitcode=99 --track-origins=yes ./ct_check
 *
 * Operations checked (the secret is the key; the public inputs stay defined):
 *   AEAD seal under a secret key, MAC tag under a secret key, KEM decapsulation with a secret private key,
 *   signing with a secret private key. AEAD open and MAC verify are not checked: their result (accept or
 *   reject) depends on the key by definition, and memcheck cannot tell a declassified result from a leak.
 * Expected findings (tools/ct/expected.txt, docs/CONSTANT_TIME.md): values that are public but computed from a secret,
 * which memcheck cannot tell apart: ML-DSA's rho and its signing-loop round count, SLH-DSA's tree and leaf indices.
 *
 * Our code, not a cryptographic primitive: it only calls the library. Built and run by tools/ct/run.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "nextssl.h"

#define BIG (256 * 1024)

static uint8_t buf_a[BIG], buf_b[BIG], buf_c[BIG], buf_d[BIG];
static int failures;

static struct nextssl_in in(const uint8_t *p, size_t n) {
    struct nextssl_in x = {p, n};
    return x;
}

static struct nextssl_out out(uint8_t *p, size_t cap) {
    struct nextssl_out x = {p, cap, 0};
    return x;
}

static void secret(const void *p, size_t n) { VALGRIND_MAKE_MEM_UNDEFINED(p, n); }
static void public_(const void *p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }

static void report(const char *op, const char *alg, int rc) {
    /* The return code is computed from secret data too: declassify it before branching on it here. */
    public_(&rc, sizeof rc);
    printf("ct_check: %-6s %-28s rc=%d\n", op, alg, rc);
    if (rc != NEXTSSL_OK) failures++;
    fflush(stdout);
}

static void aead(const char *alg, size_t key_len, size_t nonce_len) {
    uint8_t key[64], nonce[32], pt[100], aad[13];
    memset(key, 0x42, key_len);
    memset(nonce, 0x24, nonce_len);
    memset(pt, 0x11, sizeof pt);
    memset(aad, 0x33, sizeof aad);
    struct nextssl_in k = in(key, key_len), n = in(nonce, nonce_len), a = in(aad, sizeof aad), m = in(pt, sizeof pt);
    struct nextssl_out o = out(buf_a, BIG);
    secret(key, key_len);
    int rc = nextssl_aead_seal(alg, NULL, &k, &n, &a, &m, &o);
    public_(buf_a, BIG);
    public_(&o, sizeof o);
    report("seal", alg, rc);
}

static void mac(const char *alg, size_t key_len) {
    uint8_t key[64], data[100];
    memset(key, 0x5a, key_len);
    memset(data, 0x01, sizeof data);
    struct nextssl_in k = in(key, key_len), d = in(data, sizeof data);
    struct nextssl_out o = out(buf_a, BIG);
    secret(key, key_len);
    int rc = nextssl_mac(alg, NULL, &k, &d, 0, &o);
    public_(buf_a, BIG);
    public_(&o, sizeof o);
    report("mac", alg, rc);
}

/* ML-KEM dk = dk_pke (384k bytes, secret) || ek (public) || H(ek) (public) || z (32 bytes, secret), FIPS 203.
 * Only the secret parts are poisoned: decapsulation checks H(ek) and expands A from ek's seed rho, both public. */
static void kem(const char *alg, size_t k) {
    struct nextssl_out pk = out(buf_a, BIG), sk = out(buf_b, BIG);
    int rc = nextssl_kem_keygen(alg, NULL, &pk, &sk);
    if (rc != NEXTSSL_OK) { report("keygen", alg, rc); return; }
    struct nextssl_in pki = in(buf_a, pk.len);
    struct nextssl_out ct = out(buf_c, BIG), ss = out(buf_d, 64);
    rc = nextssl_kem_encaps(alg, NULL, &pki, &ct, &ss);
    if (rc != NEXTSSL_OK) { report("encaps", alg, rc); return; }
    struct nextssl_in ski = in(buf_b, sk.len), cti = in(buf_c, ct.len);
    struct nextssl_out ss2 = out(buf_d, 64);
    secret(buf_b, 384 * k);
    secret(buf_b + sk.len - 32, 32);
    rc = nextssl_kem_decaps(alg, NULL, &ski, &cti, &ss2);
    public_(buf_d, 64);
    public_(&ss2, sizeof ss2);
    report("decaps", alg, rc);
}

static void sign(const char *alg) {
    struct nextssl_out pk = out(buf_a, BIG), sk = out(buf_b, BIG);
    int rc = nextssl_sign_keygen(alg, NULL, &pk, &sk);
    if (rc != NEXTSSL_OK) { report("keygen", alg, rc); return; }
    uint8_t msg[64];
    memset(msg, 0x77, sizeof msg);
    struct nextssl_in ski = in(buf_b, sk.len), m = in(msg, sizeof msg), c = in(NULL, 0);
    struct nextssl_out sig = out(buf_c, BIG);
    secret(buf_b, sk.len);
    rc = nextssl_sign_detached(alg, NULL, &ski, &m, &c, &sig);
    public_(buf_c, BIG);
    public_(&sig, sizeof sig);
    report("sign", alg, rc);
}

int main(int argc, char **argv) {
    /* argv[1]: product name, picks the algorithm list (both lists are subsets of the profiles' core ids). */
    const char *p = argc > 1 ? argv[1] : "tinyssl";
    aead("aes-256-gcm", 32, 12);
    aead("chacha20-poly1305", 32, 12);
    aead("xchacha20-poly1305", 32, 24);
    aead("aes-256-gcm-siv", 32, 12);
    aead("aegis256", 32, 32);
    aead("xaes-256-gcm", 32, 24);
    mac("hmac-sha512", 64);
    mac("kmac256", 32);
    kem("ml-kem-1024", 4);
    sign("ml-dsa-87");
    sign("slh-dsa-shake-256f");
    if (strcmp(p, "commonssl") == 0) {
        kem("ml-kem-768", 3);
        sign("ml-dsa-65");
        mac("hmac-sha3-512", 64);
    }
    printf("ct_check: done, %d operation(s) did not return NEXTSSL_OK\n", failures);
    return failures ? 1 : 0;
}
