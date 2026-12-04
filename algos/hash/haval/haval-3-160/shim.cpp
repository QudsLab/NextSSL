/* Generated shim (not crypto): one extern "C" entry point that instantiates the upstream header-only haval<3, 160>. */
#include <stddef.h>
#include "haval.hpp"

extern "C" int shim_hash(const unsigned char *data, size_t len, unsigned char *out) {
    using H = haval::haval<3, 160>;
    H h;
    h.start();
    h.update(data, len);
    h.end_to(out);
    return 0;
}
