/* NextSSL compat header (not upstream code): the upstream mixes C and C++ files that call each other (sign.c / sign_openHFE.c call
 * C++ functions; the C++ files call the C ones) but declares nothing with extern "C". Force-included into the C++ units BEHIND the
 * symbol-rename header, so both sides get C linkage and the same prefixed names. */
#ifdef __cplusplus
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config_HFE.h"
extern "C" {
#include "arch.h"
#include "bit.h"
#include "add.h"
#include "convMQS_gf2.h"
#include "evalMQnocst_gf2.h"
#include "printgf2x.h"
#include "sign_openHFE.h"
int sign_keypairHFE(UINT *pk, UINT *sk);
int signHFE(unsigned char *sm8, const unsigned char *m, size_t len, const UINT *sk);
void evaluateMQS_pk(vecm_gf2 c, cst_vecnv_gf2 m, cst_mqsnv_gf2m pk);
void evaluateMQS_pk_hybrid(vecm_gf2 c, cst_vecnv_gf2 m, cst_mqsnv_gf2m pk);
}
#endif
