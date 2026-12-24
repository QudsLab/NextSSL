# ORIGIN: lrw-aes

- repository: https://github.com/libtom/libtomcrypt
- commit: 6c6d5104de66f3ca0dfd7b68540ef86869982b07
- license: Unlicense (LICENSE)
- files: src/headers/tomcrypt.h, src/headers/tomcrypt_argchk.h, src/headers/tomcrypt_cfg.h, src/headers/tomcrypt_cipher.h, src/headers/tomcrypt_custom.h, src/headers/tomcrypt_hash.h, src/headers/tomcrypt_mac.h, src/headers/tomcrypt_macros.h, src/headers/tomcrypt_math.h, src/headers/tomcrypt_misc.h, src/headers/tomcrypt_pk.h, src/headers/tomcrypt_pkcs.h, src/headers/tomcrypt_private.h, src/headers/tomcrypt_prng.h, src/misc/zeromem.c, src/ciphers/aes/aes.c, src/ciphers/aes/aes_tab.c, src/ciphers/aes/aes_desc.c, src/misc/crypt/crypt_argchk.c, src/misc/crypt/crypt_cipher_descriptor.c, src/misc/crypt/crypt_cipher_is_valid.c, src/misc/crypt/crypt_find_cipher.c, src/misc/crypt/crypt_register_cipher.c, src/modes/ecb/ecb_start.c, src/modes/ecb/ecb_encrypt.c, src/modes/ecb/ecb_decrypt.c, src/modes/ecb/ecb_done.c, src/encauth/gcm/gcm_gf_mult.c, src/modes/lrw/lrw_decrypt.c, src/modes/lrw/lrw_done.c, src/modes/lrw/lrw_encrypt.c, src/modes/lrw/lrw_getiv.c, src/modes/lrw/lrw_process.c, src/modes/lrw/lrw_setiv.c, src/modes/lrw/lrw_start.c; byte-identical (the headers, AES and descriptor files are the same files as in
  algos/aead/ocb3/aes-128-ocb3/upstream, same commit).
