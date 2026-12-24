/* NextSSL test harness (ours, not crypto, not upstream): XKCP's own unit test, compiled verbatim on native
 * targets (it needs stdio, time and rand; wasm builds get an empty file). shim_selftest() runs the selfTest
 * functions with the expected checksums copied from testKravatteModes.c; a mismatch makes UT_assert print and exit(1).
 * Only the glue's unit tests call it. */
#if !defined(__wasm__)
#include "config.h"
#include "KeccakSponge.c"
#include "UT.c"
#include "testKravatteModes.c"

int shim_selftest(void) {
    selfTestKravatte_SANE((const unsigned char *)"\x99\x93\x6b\x93\x37\xcb\x88\xb1\xe0\x97\xf6\x79\x98\xc4\xa6\x75");
    return 0;
}
#endif
