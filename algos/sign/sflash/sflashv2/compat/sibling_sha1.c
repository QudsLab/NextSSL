/* NextSSL wrapper (not upstream code): builds SUPERCOP crypto_hash/sha1/openssl/hash.c as crypto_hash_sha1. */
#define crypto_hash crypto_hash_sha1
#include "hash.c"
