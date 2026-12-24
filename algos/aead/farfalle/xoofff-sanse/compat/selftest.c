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
    selfTestXoofffSANSE((const unsigned char *)"\x06\xed\xf9\xa6\x70\xb3\xfe\x83\x34\x2c\xb4\x18\x75\x0d\xf2\xcc");
    return 0;
}
#endif
