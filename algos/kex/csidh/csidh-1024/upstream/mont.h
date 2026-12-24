#ifndef MONT_H
#define MONT_H

#include "params.h"

bool is_infinity(proj_t const *P);
bool is_affine(proj_t const *P);
void affinize(proj_t *P, proj_t *Q);

void xDBL(proj_t *Q, proj_t const *P, proj_t const *A);
void xADD(proj_t *S, proj_t const *P, proj_t const *Q, proj_t const *PQ);
void xDBLADD(proj_t *R, proj_t *S, proj_t const *P, proj_t const *Q, proj_t const *PQ, proj_t const *A);
void xMUL(proj_t *Q, proj_t const *A, proj_t const *P, uint_t const *k);

void xISOG(proj_t *A, proj_t *P, proj_t *K, uint64_t l, bool want_multiple);

bool is_twist(fp_t const *x, fp_t const *A);

#endif
