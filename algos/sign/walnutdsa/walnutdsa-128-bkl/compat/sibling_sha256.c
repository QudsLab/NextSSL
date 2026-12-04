/* NextSSL wrapper (not upstream code): builds SUPERCOP crypto_hash/sha256/openssl/hash.c as crypto_hash_sha256. */
#define crypto_hash crypto_hash_sha256
#include "hash.c"
