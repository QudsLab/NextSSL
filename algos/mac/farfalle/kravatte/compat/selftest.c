/* NextSSL test harness (ours, not crypto, not upstream): XKCP's own unit test, compiled verbatim on native
 * targets (it needs stdio, time and rand; wasm builds get an empty file). shim_selftest() runs the selfTest
 * functions with the expected checksums copied from testKravatte.c; a mismatch makes UT_assert print and exit(1).
 * Only the glue's unit tests call it. */
#if !defined(__wasm__)
#include "config.h"
#include "KeccakSponge.c"
#include "UT.c"
#include "testKravatte.c"

int shim_selftest(void) {
    selfTestKravatte((const unsigned char *)"\xaa\xc1\xb7\x34\xff\x9b\xa3\x58\x6c\x7a\xc7\x57\x3a\x97\xdd\x13");
    return 0;
}
#endif
