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
    selfTestXoofffSANE((const unsigned char *)"\xf7\xf5\xb8\x84\x08\x96\xf7\xa8\xb5\xfa\x83\x7f\xa0\x90\x0a\x05");
    return 0;
}
#endif
