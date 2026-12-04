/* NextSSL wrapper (not upstream code): compiles the verbatim SUPERCOP hash/sha256 code (hash.c) under the name crypto_hash_sha256. */
#define NS_SUP_NAME crypto_hash_sha256
#define NS_SUP_PFX(x) crypto_hash_sha256_##x
#include "crypto_hash_sha256.h"
/* This crate's own upstream/ref/crypto_hash.h (NTRU hashing API) shadows the SUPERCOP crypto_hash.h that hash.c includes, so the name mapping is done here. */
#define crypto_hash crypto_hash_sha256
#include "upstream/support/hash_sha256/hash.c"
