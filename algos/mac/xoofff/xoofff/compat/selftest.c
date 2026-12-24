/* NextSSL test harness (ours, not crypto, not upstream): XKCP's own unit test, compiled verbatim on native
 * targets (it needs stdio, time and rand; wasm builds get an empty file). shim_selftest() runs the selfTest
 * functions with the expected checksums copied from testXoofff.c; a mismatch makes UT_assert print and exit(1).
 * Only the glue's unit tests call it. */
#if !defined(__wasm__)
#include "config.h"
#include "KeccakP-1600-reference.c"
#include "KeccakSponge.c"
#include "UT.c"
#include "testXoofff.c"

int shim_selftest(void) {
    selfTestXoofff((const unsigned char *)"\xca\x8e\x19\x14\xb6\xe2\x8f\xeb\x5f\xcb\xd2\x7d\xc2\x39\x2b\xd5");
    return 0;
}
#endif
