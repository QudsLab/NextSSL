/* NextSSL compat: no OpenMP autotuning. */
#ifndef NSL_JTR_OMP_AUTOTUNE_H
#define NSL_JTR_OMP_AUTOTUNE_H
#define omp_autotune(self, scale) ((void)(self), (void)(scale))
#endif
