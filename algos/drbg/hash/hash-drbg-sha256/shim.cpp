// NextSSL adapter (not upstream code): Crypto++ Hash_DRBG<SHA256> behind a C interface. Every C++ exception is caught;
// nothing unwinds into Rust. The namespace is renamed by the build.
#include <new>
#include "drbg.h"
#include "sha.h"

using namespace CryptoPP;
typedef Hash_DRBG<SHA256, 128 / 8, 440 / 8> D;

extern "C" void *nextssl__hash_drbg_sha256__new(const unsigned char *e, size_t elen, const unsigned char *n, size_t nlen, const unsigned char *s, size_t slen) {
    try {
        return new D(e, elen, n, nlen, s, slen);
    } catch (...) {
        return NULL;
    }
}

extern "C" int nextssl__hash_drbg_sha256__reseed(void *d, const unsigned char *e, size_t elen, const unsigned char *a, size_t alen) {
    try {
        static_cast<D *>(d)->IncorporateEntropy(e, elen, a, alen);
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__hash_drbg_sha256__generate(void *d, const unsigned char *a, size_t alen, unsigned char *out, size_t len) {
    try {
        static_cast<D *>(d)->GenerateBlock(a, alen, out, len);
        return 0;
    } catch (...) {
        return -1;
    }
}

// the state buffers are SecByteBlocks: Crypto++ wipes them on destruction
extern "C" void nextssl__hash_drbg_sha256__free(void *d) {
    delete static_cast<D *>(d);
}
