/* NextSSL compat (not upstream), wasm32 only. common.h re-typedefs uint32_t as unsigned long, which clashes with wasi <stdint.h> (both 32 bit). */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define uint32_t nextssl_ulong_u32
