/* NextSSL compat header (not upstream code): COLM calls OpenSSL's low-level AES API including the inverse cipher
 * (AES_set_decrypt_key, AES_decrypt), which the shared liboqs-based shim cannot provide (liboqs has no AES decryption).
 * The same API is implemented by upstream/aescore/aes_core.c (OpenSSL's rijndael-alg-fst.c, public domain, taken
 * verbatim from the SUPERCOP CLOC package), so this header forwards to that package's aes.h. */
#ifndef NS_OPENSSL_AES_H
#define NS_OPENSSL_AES_H
#include "../../upstream/aescore/aes.h"
#define AES_ENCRYPT 1
#define AES_BLOCK_SIZE 16
#endif
