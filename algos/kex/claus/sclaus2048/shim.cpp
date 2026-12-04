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

extern "C" int nextssl__sclaus2048__keypair(const unsigned char *seed, size_t seedlen, unsigned char *pk, unsigned char *sk) {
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

extern "C" int nextssl__sclaus2048__agree(unsigned char *ss, const unsigned char *pk, const unsigned char *sk) {
    try {
        // the peer value must lie in [2, p - 2]
        static const Integer m("29713764478289345286061944988849365232617828551051595225324451073688172262038939441804066161215638563476919696910802408997701961852433031349321797503873397797785974611512500824358635566101961803001776327225253113201564526966403657695281270710697204219498259757442292424717709968709314945180103396131418065251051288913989059816923251826814877835483623955686456105213758256581630893227157688044366474326591341850707747186976274567496137942519391844862973811219723570837845398840255348701406158201385687097480853988068889054793305094022709760441213584957025059956844168035624501636132792445680052418562560333470277131163");
        Integer y(pk, 256);
        if (y <= Integer::One() || y >= m - Integer::One()) return -1;
        return crypto_dh(ss, pk, sk) == 0 ? 0 : -1;
    } catch (...) {
        return -1;
    }
}
