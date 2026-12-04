# ORIGIN: aeadaes256ocbtaglen96v1

- package: SUPERCOP crypto_aead/aeadaes256ocbtaglen96v1, implementation `ref`
- source URL: https://bench.cr.yp.to/supercop/supercop-20261018.tar.xz
- sha256 of the tarball: 9a44c3e619632d140cbad436f5cebbea5f2b8d6efe752946c3e367c4c2ac8288 (re-verified 2026-11-28 on the local copy D:\Dev\kat_work\trip3\supercop-20261018.tar.xz)
- upstream/ref/api.h, upstream/ref/encrypt.c: copied verbatim from supercop-20261018/crypto_aead/aeadaes256ocbtaglen96v1/ref/ (no edit)
- upstream/aes/aes.c, upstream/aes/aes.h: copied verbatim from supercop-20261018/crypto_aead/aes128poetv2aes128/ref/ (the AES the CAESAR OCB code needs in place of <openssl/aes.h>)
- designers (SUPERCOP): Ted Krovetz, Phillip Rogaway
- license: Unlicense for ref/ (header of encrypt.c); aes/ carries its own notices (aes.c public domain, aes.h old OpenSSL licence); all collected in upstream/LICENSE
- patents: Phillip Rogaway holds patents relevant to OCB, free grant at http://www.cs.ucdavis.edu/~rogaway/ocb/grant.htm (a patent licence, not a copyright licence)
- the six aeadaes*ocbtaglen{64,96}v1 ref/encrypt.c files in SUPERCOP are byte-identical; only api.h (key and tag size) differs
