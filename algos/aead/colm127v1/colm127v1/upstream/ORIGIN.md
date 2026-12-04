# ORIGIN: colm127v1

- package: SUPERCOP crypto_aead/colm127v1
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288
- copied verbatim from crypto_aead/colm127v1/ref of the extracted tarball (plus cryptoint/ support headers from the same tree)
- license: unknown (per-implementation notices kept in upstream/ where present)

## aescore support files

upstream/aescore/{aes.h,aes_core.c,aes_locl.h} are verbatim from SUPERCOP crypto_aead/aes128n12clocv1/ref (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288; copied from algos/aead/aes128n12cloc/aes128n12clocv1/upstream/ref): OpenSSL's rijndael-alg-fst.c with an OpenSSL-compatible API (AES_set_encrypt_key, AES_set_decrypt_key, AES_encrypt, AES_decrypt), placed in the public domain by its authors. COLM needs the inverse cipher; the shared liboqs shim has none. compat/openssl/aes.h (NextSSL) forwards to it.
