# ORIGIN: ronald4096

- SUPERCOP https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz sha256 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288, crypto_sign/ronald4096/openssl, byte-identical
- https://github.com/openssl/openssl tag OpenSSL_1_0_2 commit 4ac0329582829f5378d8078c8d314ad37db87736, byte-identical (public headers placed under include/openssl)
- crypto/rsa/rsa_crpt.c: same commit, byte-identical (git blob 5c416b53fab0e660dd7065e080700f3de611c348); the import had left it out, so RSA_size and the RSA_*_encrypt/decrypt entry points were undefined.
