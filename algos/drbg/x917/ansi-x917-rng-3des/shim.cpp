// NextSSL adapter (not upstream code): Crypto++ X917RNG over DES-EDE3 behind a C interface. Exceptions never leave.
#include <new>
#include "des.h"
#include "rng.h"

using namespace CryptoPP;

extern "C" void *nextssl__ansi_x917_rng_3des__new(const unsigned char *key, const unsigned char *seed, const unsigned char *dt) {
    try {
        // the generator owns the cipher
        return new X917RNG(new DES_EDE3::Encryption(key, 24), seed, dt);
    } catch (...) {
        return NULL;
    }
}

extern "C" int nextssl__ansi_x917_rng_3des__generate(void *d, unsigned char *out, size_t len) {
    try {
        static_cast<X917RNG *>(d)->GenerateBlock(out, len);
        return 0;
    } catch (...) {
        return -1;
    }
}

extern "C" void nextssl__ansi_x917_rng_3des__free(void *d) {
    delete static_cast<X917RNG *>(d);
}
