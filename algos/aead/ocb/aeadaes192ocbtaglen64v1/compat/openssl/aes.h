/* NextSSL compat header (not upstream code): the CAESAR OCB reference code includes <openssl/aes.h>.
   NextSSL ships no OpenSSL; the AES comes from upstream/aes/ (SUPERCOP crypto_aead/aes128poetv2aes128/ref,
   OpenSSL's aes_core.c with renamed entry points). This header only maps the OpenSSL names onto those. */
#ifndef NS_COMPAT_OPENSSL_AES_H
#define NS_COMPAT_OPENSSL_AES_H
#include "../../upstream/aes/aes.h"
#define AES_set_encrypt_key aes_expand_enc_key
#define AES_set_decrypt_key aes_expand_dec_key
#define AES_encrypt aes_encrypt
#define AES_decrypt aes_decrypt
#endif
