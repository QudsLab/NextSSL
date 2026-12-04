/* NextSSL wrapper (not upstream code): builds SUPERCOP crypto_hash/sha512/openssl/hash.c as crypto_hash_sha512. */
#define crypto_hash crypto_hash_sha512
#define crypto_hash_BYTES 64
#include "../upstream/sibling/sha512/hash.c"
