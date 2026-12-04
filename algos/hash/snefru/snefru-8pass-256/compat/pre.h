/* ours, NOT upstream: force-included before every source of this crate.
 * The upstream declares `typedef unsigned long int word32` and says "word32 MUST be 32 bits"; `long` is 64 bit on LP64 targets.
 * The standard headers are pulled in first, then `long` is defined away (so `unsigned long int` becomes `unsigned int`, and
 * `long int` becomes `int`, both 32 bit on every supported target) for the upstream source only. shim.c does not use `long`. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <assert.h>
#include <errno.h>
#include <ctype.h>
#define long
