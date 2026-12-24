/* NextSSL compat: only the upstream demo main() (never called) seeds from getrandom. */
#include <stddef.h>
#define ssize_t long long
#define getrandom(p, n, f) ((void)(p), 0)
