/* NextSSL shim (not crypto): RFC 3657 Camellia key wrap = OpenSSL CRYPTO_128_wrap/unwrap (default IV A6A6..A6)
 * with OpenSSL's Camellia, both compiled here verbatim. The key schedule is wiped. */
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/camellia.h>
#include <openssl/modes.h>

/* The block functions with the exact type block128_f names (calling them through a cast is undefined in C). */
static void ns_enc(const unsigned char in[16], unsigned char out[16], const void *key) { Camellia_encrypt(in, out, key); }
static void ns_dec(const unsigned char in[16], unsigned char out[16], const void *key) { Camellia_decrypt(in, out, key); }

/* returns the output length, 0 on error (or a failed integrity check when unwrapping) */
size_t shim_kw(int wrap, const unsigned char *kek, int keklen, const unsigned char *in, size_t inlen, unsigned char *out) {
    CAMELLIA_KEY ks;
    size_t r;
    if (Camellia_set_key(kek, keklen * 8, &ks) != 0) return 0;
    r = wrap ? CRYPTO_128_wrap(&ks, NULL, out, in, inlen, ns_enc)
             : CRYPTO_128_unwrap(&ks, NULL, out, in, inlen, ns_dec);
    OPENSSL_cleanse(&ks, sizeof ks);
    return r;
}
