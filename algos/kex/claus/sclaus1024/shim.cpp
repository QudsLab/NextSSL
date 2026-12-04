// NextSSL adapter (not upstream code): the SUPERCOP functions with the caller's randomness and a public key range check.
// Every C++ exception is caught; nothing unwinds into Rust.
#include <cstddef>
#include <cstring>
#include "integer.h"
#include "crypto_dh.h"
#include "randombytes.h"

using namespace CryptoPP;

static thread_local const unsigned char *ns_p;
static thread_local size_t ns_left;
static thread_local int ns_fail;

extern "C" void randombytes(unsigned char *out, unsigned long long n) {
    if (n > ns_left) {
        ns_fail = 1;
        std::memset(out, 0, (size_t)n);
        return;
    }
    std::memcpy(out, ns_p, (size_t)n);
    ns_p += n;
    ns_left -= (size_t)n;
}

extern "C" int nextssl__sclaus1024__keypair(const unsigned char *seed, size_t seedlen, unsigned char *pk, unsigned char *sk) {
    try {
        ns_p = seed;
        ns_left = seedlen;
        ns_fail = 0;
        int rc = crypto_dh_keypair(pk, sk);
        ns_p = NULL;
        ns_left = 0;
        return rc != 0 || ns_fail ? -1 : 0;
    } catch (...) {
        return -1;
    }
}

extern "C" int nextssl__sclaus1024__agree(unsigned char *ss, const unsigned char *pk, const unsigned char *sk) {
    try {
        // the peer value must lie in [2, p - 2]
        static const Integer m("106711310550942323238863446954494903303206603796265590798875260590060843568007841918927773348877395895791048832517368787533445258799160241834659776192282820736018472427221910874308833884006430888272214561307777629540843737689598751552666502301405808925850579645658786877473119117134988654123934303586903124139");
        Integer y(pk, 128);
        if (y <= Integer::One() || y >= m - Integer::One()) return -1;
        return crypto_dh(ss, pk, sk) == 0 ? 0 : -1;
    } catch (...) {
        return -1;
    }
}
