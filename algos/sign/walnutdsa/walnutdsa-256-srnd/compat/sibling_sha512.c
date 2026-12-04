/* NextSSL wrapper (not upstream code): builds SUPERCOP crypto_hash/sha512/openssl/hash.c as crypto_hash_sha512. */
#define crypto_hash crypto_hash_sha512
#include "hash.c"
