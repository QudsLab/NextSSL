#ifndef PARAMS_H
#define PARAMS_H

#include <stdint.h>

#define LIMBS 8

typedef struct uint { uint64_t c[LIMBS]; } uint_t;
typedef struct fp { uint64_t c[LIMBS]; } fp_t;
typedef struct proj { struct fp x, z; } proj_t;

#define NUM_PRIMES 74
#define MAX_EXPONENT 5 /* (2*5+1)^74 is roughly 2^256 */

#include "constants.h"

#endif
