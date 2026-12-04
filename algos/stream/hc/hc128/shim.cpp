/* Generated shim (not crypto): extern "C" keystream entry that only calls Crypto++ HC128. */
#include <string.h>
#include "hc128.h"
#include "algparam.h"
#include "strciphr.h"

// Link support, not crypto: strciphr.h and algparam.h declare these template instantiations extern, and the
// translation unit that would instantiate them (dll.cpp) is not compiled; instantiating them here defines
// the vtables and members the HC128 object uses.
namespace CryptoPP {
#ifndef CRYPTOPP_MANUALLY_INSTANTIATE_TEMPLATES
template class AlgorithmParametersTemplate<ConstByteArrayParameter>;
template class AbstractPolicyHolder<AdditiveCipherAbstractPolicy, SymmetricCipher>;
template class AdditiveCipherTemplate<AbstractPolicyHolder<AdditiveCipherAbstractPolicy, SymmetricCipher> >;
#endif
}

extern "C" int shim_stream(unsigned char *out, unsigned long long len, const unsigned char *nonce,
                           const unsigned char *key) {
    try {
        CryptoPP::HC128::Encryption e;
        e.SetKeyWithIV(key, 16, nonce, 16);
        memset(out, 0, (size_t)len);
        e.ProcessData(out, out, (size_t)len);
        return 0;
    } catch (...) {
        return -1;
    }
}
