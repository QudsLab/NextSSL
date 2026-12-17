/* NextSSL portability header (not upstream code): the four byte helpers umac.c uses from OpenSSH's misc.h. */
#ifndef NEXTSSL_UMAC_MISC_H
#define NEXTSSL_UMAC_MISC_H
#include "includes.h"
u_int32_t get_u32(const void *vp);
u_int32_t get_u32_le(const void *vp);
void put_u32(void *vp, u_int32_t v);
void put_u32_le(void *vp, u_int32_t v);
#endif
