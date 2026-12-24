#ifndef UINT_H
#define UINT_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "params.h"

extern const uint_t uint_0;
extern const uint_t uint_1;

bool uint_eq(uint_t const *x, uint_t const *y);

void uint_set(uint_t *x, uint64_t y);

size_t uint_len(uint_t const *x);
bool uint_bit(uint_t const *x, uint64_t k);

bool uint_add3(uint_t *x, uint_t const *y, uint_t const *z); /* returns carry */
bool uint_sub3(uint_t *x, uint_t const *y, uint_t const *z); /* returns borrow */

void uint_mul3_64(uint_t *x, uint_t const *y, uint64_t z);

void uint_random(uint_t *x, uint_t const *m); /* uniform in the interval [0;m) */

#endif
