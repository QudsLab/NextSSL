/* NextSSL compat (not upstream code): stands in for the upstream's benchmark header. id2iso.c includes it for a timer
 * wrapper that the signing code does not call; no cycle counter or clock is read. */
#ifndef BENCH_H__
#define BENCH_H__
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
static inline int64_t cpucycles(void) { return 0; }
#endif
