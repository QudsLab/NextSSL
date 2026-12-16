/*
 * NextSSL: found before s2n-bignum's own header of this name. COFF has no .type and .size directives, so on Windows
 * the two macros that emit them become empty; everything else is s2n-bignum's header.
 */
#include "../upstream/include/_internal_s2n_bignum_x86.h"
#ifdef _WIN32
#undef S2N_BN_FUNCTION_TYPE_DIRECTIVE
#define S2N_BN_FUNCTION_TYPE_DIRECTIVE(name)
#undef S2N_BN_SIZE_DIRECTIVE
#define S2N_BN_SIZE_DIRECTIVE(name)
#endif
