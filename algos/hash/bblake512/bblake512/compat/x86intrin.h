/* NextSSL compat (not upstream code): XOP and the SSE sets below it, done by SIMDe in portable C on every target. */
#ifndef NS_X86INTRIN
#define NS_X86INTRIN
#define SIMDE_NO_NATIVE
#define SIMDE_FLOAT16_API SIMDE_FLOAT16_API_PORTABLE /* wasm32 has no _Float16 */
#define SIMDE_ENABLE_NATIVE_ALIASES
#include "x86/xop.h"
#endif
