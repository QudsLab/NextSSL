# ORIGIN: srtp-aes-cm

- repository: https://github.com/cisco/libsrtp
- commit: 234c6060f1403df72be9dab62c4c5a227e340bf4
- license: BSD-3-Clause (LICENSE)
- files: crypto/include/aes.h, crypto/include/aes_gcm.h, crypto/include/aes_icm.h, crypto/include/aes_icm_ext.h, crypto/include/alloc.h, crypto/include/auth.h, crypto/include/cipher.h, crypto/include/cipher_priv.h, crypto/include/cipher_types.h, crypto/include/crypto_backend.h, crypto/include/crypto_kernel.h, crypto/include/crypto_types.h, crypto/include/datatypes.h, crypto/include/err.h, crypto/include/hmac.h, crypto/include/key.h, crypto/include/nss_fips.h, crypto/include/null_auth.h, crypto/include/null_cipher.h, crypto/include/rdb.h, crypto/include/rdbx.h, crypto/include/sha1.h, crypto/cipher/cipher_test_cases.h, include/srtp.h, crypto/cipher/aes_icm.c, crypto/cipher/aes.c, crypto/math/datatypes.c, crypto/kernel/err.c, crypto/kernel/alloc.c, crypto/cipher/cipher_test_cases.c; byte-identical.
- not copied: config.h (configure output); compat/config.h is ours (feature macros and the htons/ntohl byte
  swaps that libsrtp otherwise takes from the socket headers).
