/* NextSSL test harness (ours, not crypto, not upstream): XKCP's own unit test, compiled verbatim on native
 * targets (it needs stdio, time and rand; wasm builds get an empty file). shim_selftest() runs the selfTest
 * functions with the expected checksums copied from testXoofffModes.c; a mismatch makes UT_assert print and exit(1).
 * Only the glue's unit tests call it. */
#if !defined(__wasm__)
#include "config.h"
#include "KeccakP-1600-reference.c"
#include "KeccakSponge.c"
#include "UT.c"
#include "testXoofffModes.c"

int shim_selftest(void) {
    selfTestXoofffWBC_AE((const unsigned char *)"\x45\x56\x9c\x96\x78\x20\x4b\xd4\xfb\xc0\xfe\xcb\x59\x6c\x85\x56");
    return 0;
}
#endif
