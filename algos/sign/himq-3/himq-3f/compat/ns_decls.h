/* NextSSL compat (not upstream): declarations mq.c / sign.c rely on without including them. */
#include "gf256.h"
int exist_inv(unsigned char *Mat, int size);
void mult_fx(unsigned char *F, const unsigned char *In_Sign, unsigned char *Temp_Out);
void mult_invmatrix(unsigned char *T, const unsigned char *m, unsigned char *result, unsigned char size);
