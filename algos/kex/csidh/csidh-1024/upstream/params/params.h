#ifndef PARAMS_H
#define PARAMS_H

#include <stdint.h>

#define LIMBS 16

typedef struct uint { uint64_t c[LIMBS]; } uint_t;
typedef struct fp { uint64_t c[LIMBS]; } fp_t;
typedef struct proj { struct fp x, z; } proj_t;

#define NUM_PRIMES 130
#define MAX_EXPONENT 2 /* (2*2+1)^130 is > 2^300 */

#include "constants.h"

#endif
