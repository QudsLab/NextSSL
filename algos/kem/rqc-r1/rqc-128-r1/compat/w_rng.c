/* NextSSL wrapper (not upstream code): the seed expander of rng.c is part of the scheme; its randombytes gets another name. */
#undef randombytes
#define randombytes ns_unused_randombytes
#include "rng.c"
