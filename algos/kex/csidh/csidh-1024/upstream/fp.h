#ifndef FP_H
#define FP_H

#include <stdbool.h>

#include "params.h"

extern const fp_t fp_0;
extern const fp_t fp_1;

bool fp_eq(fp_t const *x, fp_t const *y);

void fp_set(fp_t *x, uint64_t y);

void fp_enc(fp_t *x, uint_t const *y); /* encode to Montgomery representation */
void fp_dec(uint_t *x, fp_t const *y); /* decode from Montgomery representation */

void fp_add2(fp_t *x, fp_t const *y);
void fp_sub2(fp_t *x, fp_t const *y);
void fp_mul2(fp_t *x, fp_t const *y);

void fp_add3(fp_t *x, fp_t const *y, fp_t const *z);
void fp_sub3(fp_t *x, fp_t const *y, fp_t const *z);
void fp_mul3(fp_t *x, fp_t const *y, fp_t const *z);

void fp_sq1(fp_t *x);
void fp_sq2(fp_t *x, fp_t const *y);
void fp_inv(fp_t *x);
bool fp_issquare(fp_t *x); /* destroys input! */

void fp_random(fp_t *x);

#endif
