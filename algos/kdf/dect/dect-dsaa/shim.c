/* NextSSL shim (not crypto): calls the algorithm through the upstream table. */
#include <stddef.h>
#include <stdint.h>
#include <dect/auth.h>

int shim_derive(const unsigned char *key, const unsigned char *rnd, unsigned char *out) {
    dect_dsaa_aalg.calc(key, rnd, out);
    return 0;
}
