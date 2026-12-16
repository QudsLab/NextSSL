/*
 * NextSSL wrapper around the Linux kernel's aes-gcm-vaes-avx512.S (included verbatim). On Windows, clang's COFF writer
 * needs every `.set` register alias to be a plain symbol at the end of the file; on ELF, the note says that the code
 * needs no executable stack (the kernel sets that at link time).
 */
#include "upstream/arch/x86/crypto/aes-gcm-vaes-avx512.S"
#ifdef _WIN32
.set AAD, 0
.set AADLEN, 0
.set AADLEN64, 0
.set AESKEYLEN, 0
.set AESKEYLEN64, 0
.set BSWAP_MASK, 0
.set BSWAP_MASK_XMM, 0
.set DATALEN, 0
.set DATALEN64, 0
.set DST, 0
.set GFPOLY, 0
.set GFPOLY_XMM, 0
.set GFPOLY_YMM, 0
.set GHASHDATA0, 0
.set GHASHDATA0_XMM, 0
.set GHASHDATA1, 0
.set GHASHDATA1_XMM, 0
.set GHASHDATA2, 0
.set GHASHDATA2_XMM, 0
.set GHASHDATA3, 0
.set GHASHTMP0, 0
.set GHASHTMP1, 0
.set GHASHTMP2, 0
.set GHASH_ACC, 0
.set GHASH_ACC_PTR, 0
.set GHASH_ACC_XMM, 0
.set HI, 0
.set HI_XMM, 0
.set H_CUR, 0
.set H_CUR_XMM, 0
.set H_CUR_YMM, 0
.set H_INC, 0
.set H_INC_XMM, 0
.set H_INC_YMM, 0
.set H_POW1, 0
.set H_POW1_XMM, 0
.set H_POW2, 0
.set H_POW3, 0
.set H_POW4, 0
.set KEY, 0
.set LE_CTR, 0
.set LE_CTR_INC, 0
.set LE_CTR_PTR, 0
.set LO, 0
.set LO_XMM, 0
.set MI, 0
.set MI_XMM, 0
.set POWERS_PTR, 0
.set RNDKEY, 0
.set RNDKEY0, 0
.set RNDKEYLAST, 0
.set RNDKEYLAST_PTR, 0
.set RNDKEY_M1, 0
.set RNDKEY_M2, 0
.set RNDKEY_M3, 0
.set RNDKEY_M4, 0
.set RNDKEY_M5, 0
.set RNDKEY_M6, 0
.set RNDKEY_M7, 0
.set RNDKEY_M8, 0
.set RNDKEY_M9, 0
.set SRC, 0
.set TAG, 0
.set TAGLEN, 0
.set TOTAL_AADLEN, 0
.set TOTAL_DATALEN, 0
#else
.section .note.GNU-stack,"",@progbits
#endif
