/* NextSSL compat (not upstream code): XOP and the SSE sets below it, done by SIMDe in portable C on every target. */
#ifndef NS_X86INTRIN
#define NS_X86INTRIN
/* Windows x86_64 (clang-cl): SIMDe's portable unaligned loads keep 16-byte alignment under the MSVC record
 * layout (access violation, CI run 47835345055), so there the baseline SSE2 intrinsics are used; XOP stays
 * emulated. Every other target stays portable C. */
#if !(defined(_MSC_VER) && defined(_M_X64))
#define SIMDE_NO_NATIVE
#endif
#define SIMDE_FLOAT16_API SIMDE_FLOAT16_API_PORTABLE /* wasm32 has no _Float16 */
#define SIMDE_ENABLE_NATIVE_ALIASES
#include "x86/xop.h"
#endif
