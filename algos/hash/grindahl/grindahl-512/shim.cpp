// NextSSL shim (not crypto): one-shot call of the upstream class.
#include <cstddef>
#include <cstring>
#include "Crypto/Grindahl512.h"

extern "C" int nextssl__grindahl_512__shim_hash(unsigned char *out, const unsigned char *input, unsigned long len) {
    if (len > 0x7fffffffUL) return -1;
    HashLibByteArray data;
    if (len) data.assign(input, input + len);
    Grindahl512 h;
    IHashResult r = h.ComputeBytes(data);
    HashLibByteArray d = r->GetBytes();
    if (d.size() != 64) return -1;
    std::memcpy(out, d.data(), d.size());
    return 0;
}
