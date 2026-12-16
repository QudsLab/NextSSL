/*
 * NextSSL wrapper around the Linux kernel's aes-ctr-avx-x86_64.S (included verbatim). On Windows, clang's COFF writer
 * needs every `.set` register alias to be a plain symbol at the end of the file; on ELF, the note says that the code
 * needs no executable stack (the kernel sets that at link time).
 */
#include "upstream/lib/crypto/x86/aes-ctr-avx-x86_64.S"
#ifdef _WIN32
.set AESDATA0, 0
.set AESDATA0_XMM, 0
.set AESDATA1, 0
.set AESDATA1_XMM, 0
.set AESDATA2, 0
.set AESDATA3, 0
.set AESDATA4, 0
.set AESDATA5, 0
.set AESDATA6, 0
.set AESDATA7, 0
.set BSWAP_MASK, 0
.set DST, 0
.set KEY, 0
.set KEY32, 0
.set LEN, 0
.set LEN32, 0
.set LE_CTR, 0
.set LE_CTR_INC1, 0
.set LE_CTR_INC2, 0
.set LE_CTR_PTR, 0
.set LE_CTR_XMM, 0
.set RNDKEY, 0
.set RNDKEY0, 0
.set RNDKEYLAST, 0
.set RNDKEYLAST_PTR, 0
.set SRC, 0
.set XCTR_CTR, 0
.set XCTR_IV, 0
.set XCTR_IV_PTR, 0
.set V0, 0
.set V1, 0
.set V2, 0
.set V3, 0
.set V4, 0
.set V5, 0
.set V6, 0
.set V7, 0
.set V8, 0
.set V9, 0
.set V10, 0
.set V11, 0
.set V12, 0
.set V13, 0
.set V14, 0
.set V15, 0
#else
.section .note.GNU-stack,"",@progbits
#endif
