/* NextSSL compat (not upstream): only the never called print functions of src/sum.c use these. */
#include <stdint.h>
#define LONGEST_HUMAN_READABLE 63
#define human_ceiling 0
static inline char *human_readable(intmax_t n, char *buf, int opts, int from, int to) { (void)n; (void)opts; (void)from; (void)to; buf[0] = 0; return buf; }
