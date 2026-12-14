/*
 * NextSSL glue for OpenSSL's SHA-3 (crypto/sha/sha3.c over the x86_64 assembly keccak1600-x86_64.pl) (not
 * cryptographic code). The Rust side mirrors KECCAK1600_CTX (include/internal/sha3.h); this function lets its
 * tests check the size. Every global here and in the assembly is renamed by build.rs to nextssl__shake128_ossl__<name>.
 */
#include <stddef.h>
#include "internal/sha3.h"

size_t nextssl_keccak_ctx_size(void)
{
    return sizeof(KECCAK1600_CTX);
}
