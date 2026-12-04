/* NextSSL compat (not upstream code): SUPERCOP's crypto_hash_sha3512, computed by EVP_sha3_512 of nextssl-ossl-min. */
#include <openssl/evp.h>
#include <stdlib.h>
#include "crypto_hash_sha3512.h"

int crypto_hash_sha3512(unsigned char *out, const unsigned char *in, unsigned long long inlen) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int len = 0;
    int ok = c != NULL && EVP_DigestInit_ex(c, EVP_sha3_512(), NULL) == 1 && EVP_DigestUpdate(c, in, (size_t)inlen) == 1 &&
             EVP_DigestFinal_ex(c, out, &len) == 1 && len == 64;
    EVP_MD_CTX_free(c);
    if (!ok) abort();
    return 0;
}
