/* NextSSL compat (not upstream code): the caller's entropy source */
#include <stdarg.h>
#include <stddef.h>
int RAND_bytes(unsigned char *out, int n);
