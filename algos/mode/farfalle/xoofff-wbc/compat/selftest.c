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
    selfTestXoofffWBC((const unsigned char *)"\x96\x09\x5c\xeb\x82\xa4\x7c\x94\xfc\x90\x42\xd8\xb0\xe3\xc8\xe1");
    return 0;
}
#endif
