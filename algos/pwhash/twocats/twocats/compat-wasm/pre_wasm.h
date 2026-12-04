/* NextSSL compat (not upstream), wasm32 only. blake2.h combines #pragma pack with aligned typedefs, which current compilers reject. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define __attribute__(x)
