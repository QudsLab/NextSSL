/* NextSSL compat (not upstream, not crypto). password.c references these from the 3.23 scramble, which this crate never
   calls. They abort, so a call can never return a wrong value. */
#include <stdlib.h>
#include "mariadb.h"
const char _dig_vec_upper[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
void my_rnd_init(struct my_rnd_struct *rand_st, ulong seed1, ulong seed2) { (void)rand_st; (void)seed1; (void)seed2; abort(); }
double my_rnd(struct my_rnd_struct *rand_st) { (void)rand_st; abort(); }
