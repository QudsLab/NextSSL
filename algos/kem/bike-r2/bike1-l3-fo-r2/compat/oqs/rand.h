/* NextSSL compat (not upstream code): OQS_randombytes is the caller's entropy (shim.c). */
#include "randombytes.h"
#define OQS_randombytes(out, n) randombytes((out), (n))
